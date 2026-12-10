"""Unified dashboard tests.

Two things are being guarded. First, that every route works and the read-only
guarantee holds. Second -- and this is the one that actually bites in a
single-file UI with no build step -- that the HTML and the JavaScript agree
about element ids, and that the API and the JS agree about field names.
Nothing else catches a renamed key; the page just silently renders blanks.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from soc_core.mappers import ips, labctl, ops

flask = pytest.importorskip("flask", reason="dashboard extra not installed")

STATIC = Path(__file__).resolve().parents[1] / "soc_core" / "dashboard" / "static" / "index.html"


@pytest.fixture
def client(tmp_path, sample_ips_log, sample_access_log, monkeypatch):
    db = str(tmp_path / "dash.db")
    from soc_core.store import EventStore

    with EventStore(db) as store:
        store.insert_many(ips.map_file(sample_ips_log))
        store.insert_many(labctl.map_file(sample_access_log, target="juice-shop"))
        store.insert_ops_many(ops.map_file(sample_ips_log))

    import soc_core.dashboard.app as app_module

    monkeypatch.setattr(app_module, "DB_PATH", db)
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


ROUTES = [
    "/", "/api/filters", "/api/stats", "/api/events", "/api/correlations",
    "/api/attack-matrix", "/api/health", "/api/ops",
]


@pytest.mark.parametrize("route", ROUTES)
def test_route_responds(client, route):
    assert client.get(route).status_code == 200


def test_dashboard_is_read_only(client):
    """No route may mutate anything. A console that displays live attack
    payloads must not also be a control plane for the systems under attack."""
    import soc_core.dashboard.app as app_module

    for rule in app_module.app.url_map.iter_rules():
        assert rule.methods <= {"GET", "HEAD", "OPTIONS"}, f"{rule} accepts writes"


def test_feed_and_stats_agree_on_every_filter(client):
    """The bug this pins: the first version of stats() accepted only a time
    window while query() accepted the full filter set, so selecting a sensor
    filtered the table and left every chart showing unfiltered totals -- with
    nothing on screen admitting the two disagreed."""
    for query in ["", "source=ips", "source=labctl&alerts_only=1",
                  "attack_class=sqli", "src_ip=198.51.100.23"]:
        feed = client.get(f"/api/events?limit=500&{query}").get_json()
        stats = client.get(f"/api/stats?{query}").get_json()
        assert len(feed) == stats["total_events"], f"disagreement on {query!r}"


def test_summary_shape_matches_what_the_ui_reads(client):
    """Every field the feed renderer touches must exist on the summary."""
    event = client.get("/api/events?limit=1").get_json()[0]
    required = {
        "uid", "time", "source", "severity", "severity_id", "src_ip",
        "attack_class", "technique", "is_alert", "disposition", "rule",
        "method", "path", "message",
    }
    assert required <= set(event)


def test_drilldown_returns_full_ocsf(client):
    uid = client.get("/api/events?limit=1").get_json()[0]["uid"]
    full = client.get(f"/api/event/{uid}").get_json()
    assert full["metadata"]["uid"] == uid
    assert "class_name" in full and "raw_data" in full


def test_drilldown_404s_on_unknown_uid(client):
    assert client.get("/api/event/nope").status_code == 404


def test_health_reports_both_sensors_and_the_block_failure(client):
    health = client.get("/api/health").get_json()
    sensors = {s["sensor"]: s for s in health["sensors"]}
    assert set(sensors) == {"ips", "labctl"}
    assert sensors["ips"]["block_failures"] == 1
    assert sensors["ips"]["restarts"] == 1
    assert any(e["kind"] == "block_failure" for e in health["recent_errors"])


def test_ops_events_never_reach_the_event_counts(client):
    """The reason ops_events is a separate table: sensor housekeeping must
    not inflate 'total events' or 'total alerts'."""
    stats = client.get("/api/stats").get_json()
    assert stats["total_events"] == 22          # 12 access + 10 detections
    assert client.get("/api/ops").get_json()    # ops records exist
    assert len(client.get("/api/ops").get_json()) == 2


def test_attack_matrix_exposes_uncovered_techniques(client):
    """The matrix renders the full taxonomy, not only what fired. An empty
    cell means either the rule set doesn't cover it or nobody tried it --
    both are findings."""
    matrix = client.get("/api/attack-matrix").get_json()
    observed = {o["technique_uid"] for o in matrix["observed"]}
    declared = {t["technique_uid"] for t in matrix["taxonomy"]}
    assert observed < declared, "sample corpus should not cover every technique"
    assert declared - observed  # there is something to show as uncovered


def test_stream_announces_a_cursor(client):
    """A reconnecting client must be able to tell a quiet stream from a dead
    one, so the stream opens with an explicit hello rather than silence."""
    response = client.get("/api/stream", buffered=False)
    chunk = next(response.response).decode()
    assert chunk.startswith("event: hello")
    assert "cursor" in json.loads(chunk.split("data: ", 1)[1])
    response.close()


# --------------------------------------------------------------------------
# static-asset consistency
# --------------------------------------------------------------------------

def test_every_selector_in_the_js_exists_in_the_html():
    """No build step means no compiler to catch a renamed id. This is the
    substitute: every $('#foo') must resolve to an id="foo" in the markup."""
    html = STATIC.read_text(encoding="utf-8")
    selectors = set(re.findall(r"""\$\('#([\w-]+)'\)""", html))
    ids = set(re.findall(r'''id="([\w-]+)"''', html))
    assert selectors <= ids, f"selectors with no matching element: {sorted(selectors - ids)}"


def test_ui_only_loads_the_one_approved_cdn_script():
    """Same Chart.js build both per-sensor dashboards already pin. A console
    that renders attacker-controlled strings should not be pulling in
    arbitrary third-party script."""
    html = STATIC.read_text(encoding="utf-8")
    external = re.findall(r'<script src="(https?://[^"]+)"', html)
    assert external == [
        "https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"
    ]


def test_ui_escapes_rendered_values():
    """Attack payloads are hostile strings by definition and land in the feed
    verbatim. The renderer must escape them."""
    html = STATIC.read_text(encoding="utf-8")
    assert "const esc =" in html
    assert html.count("esc(") > 25, "values are being interpolated unescaped"


# ---------------------------------------------------------------------------
# Query-string handling: refuse, do not guess
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("query,reason", [
    ("limit=-1", "reached SQLite as LIMIT -1, which means no limit, so one "
                 "request serialized the entire store"),
    ("limit=99999", "no ceiling existed"),
    ("limit=abc", "silently became the default"),
    ("min_severity=abc", "returned UNFILTERED rows as though a filter had "
                         "been applied"),
    ("window=abc", "same"),
    ("offset=-9999999999999999999999", "raised OverflowError at SQLite's "
                                       "bind and escaped as a 500"),
])
def test_bad_query_values_are_refused(client, query, reason):
    """A filter value the endpoint cannot honour must be a 400, not a default.

    `_filters()` says two endpoints disagreeing about the filter is "worse
    than having no filters at all". Returning unfiltered rows for
    `min_severity=abc` is the same failure reached through the argument
    parser instead.
    """
    response = client.get(f"/api/events?{query}")
    assert response.status_code == 400, (
        f"{query} -> {response.status_code}: {reason}")
    assert "error" in response.get_json()


def test_a_valid_limit_is_honoured_and_capped(client):
    assert client.get("/api/events?limit=5").status_code == 200
    assert client.get(f"/api/events?limit={1000}").status_code == 200
    assert client.get(f"/api/events?limit={1001}").status_code == 400
