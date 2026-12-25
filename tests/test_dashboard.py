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
    yield app_module.app.test_client()

    # The app keeps one store per serving thread instead of reopening one per
    # request (see `_store()`), and the test client runs in this thread. Close
    # it here so no test leaves an open handle on another test's tmp_path.
    cached = getattr(app_module._THREAD_STATE, "store", None)
    if cached is not None:
        cached.close()
        del app_module._THREAD_STATE.store


ROUTES = [
    "/", "/api/filters", "/api/stats", "/api/overview", "/api/events", "/api/correlations",
    "/api/attack-matrix", "/api/attackers", "/api/geo", "/api/activity?source=ips", "/api/source?src_ip=198.51.100.23", "/api/health", "/api/ops",
    "/healthz", "/readyz", "/metrics",
]


def test_the_overview_window_is_in_minutes(client):
    view = client.get("/api/overview?window=60").get_json()
    assert view["bucket_seconds"] == 60 and len(view["timeline"]) == 61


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
                  "attack_class=sqli", "src_ip=198.51.100.23", "dst_port=80",
                  "blocks_only=1", "kinds=high", "kinds=other,scans"]:
        feed = client.get(f"/api/events?limit=500&{query}").get_json()
        stats = client.get(f"/api/stats?{query}").get_json()
        assert len(feed) == stats["total_events"], f"disagreement on {query!r}"
        assert len(feed) == sum(b["total"] for b in stats["timeline"])


def test_a_bar_of_the_chart_and_the_list_behind_it_agree(client):
    view = client.get("/api/overview").get_json()
    step = view["bucket_seconds"] * 1000
    full = [bar for bar in view["timeline"][:-1] if bar["high"] or bar["other"] or bar["scans"]]
    assert full
    for bar in full:
        period = f"since_ms={max(bar['bucket_ms'], view['since_ms'])}&until_ms={bar['bucket_ms'] + step - 1}"
        for kinds in (["high"], ["other", "scans"], ["high", "other", "scans"]):
            rows = client.get(f"/api/events?limit=500&kinds={','.join(kinds)}&{period}").get_json()
            assert len(rows) == sum(bar[kind] for kind in kinds)


def test_pages_do_not_move_when_events_come_in(client, sample_ips_log):
    first = client.get("/api/events?limit=5")
    newest = first.headers["X-Newest-Row"]
    before = client.get("/api/events?limit=5&offset=5").get_json()
    _ingest_more(20, sample_ips_log)
    after = client.get(f"/api/events?limit=5&offset=5&up_to_row={newest}").get_json()
    assert [e["uid"] for e in after] == [e["uid"] for e in before]
    assert client.get("/api/events?limit=5&offset=5").get_json() != before


def test_summary_shape_matches_what_the_ui_reads(client):
    """Every field the feed renderer touches must exist on the summary."""
    event = client.get("/api/events?limit=1").get_json()[0]
    required = {
        "uid", "time", "source", "severity", "severity_id", "src_ip",
        "attack_class", "technique", "is_alert", "disposition", "rule",
        "method", "path", "status", "message",
    }
    assert required <= set(event)


def test_paths_and_statuses_reach_the_ui(client):
    """The labctl sample log holds requests, the IPS one holds none."""
    labctl = client.get("/api/events?limit=500&source=labctl").get_json()
    assert all(isinstance(e["status"], int) and e["http_status"] == e["status"]
               for e in labctl)

    top = client.get("/api/stats?source=labctl").get_json()["top_paths"]
    assert top and all("?" not in row["path"] for row in top)
    assert client.get("/api/stats?source=ips").get_json()["top_paths"] == []


def test_a_blocked_alert_is_marked(client):
    """The sample log blocks two of its eight alerts."""
    alerts = client.get("/api/events?limit=500&source=ips&alerts_only=1").get_json()
    assert len(alerts) == 8
    blocked = [e for e in alerts if e["blocked"]]
    assert len(blocked) == 2
    summary = client.get(f"/api/event/{blocked[0]['uid']}?summary=1").get_json()["summary"]
    assert summary["blocked"]
    assert any(f["label"] == "Block log line" for f in summary["facts"])


def test_an_exact_period_wins_over_the_window(client):
    """What a click on a bar of a chart asks for."""
    at = client.get("/api/events?limit=1").get_json()[0]["time_ms"]
    exact = client.get(f"/api/events?since_ms={at}&until_ms={at}&window=1").get_json()
    assert exact and {e["time_ms"] for e in exact} == {at}
    assert client.get("/api/events?since_ms=yesterday").status_code == 400


def test_events_of_one_port_and_the_blocks(client):
    on_80 = client.get("/api/events?limit=500&dst_port=80").get_json()
    assert on_80 and {e["dst_port"] for e in on_80} == {80}
    blocks = client.get("/api/events?blocks_only=1").get_json()
    assert len(blocks) == client.get("/api/overview").get_json()["ips"]["blocked"] == 2
    assert client.get("/api/events?dst_port=70000").status_code == 400


def test_attackers(client):
    found = client.get("/api/attackers?sort=high").get_json()
    high = [row["high"] for row in found["attackers"]]
    assert high == sorted(high, reverse=True) and found["total"] == len(high)
    assert all(row["place"] for row in found["attackers"])
    assert client.get("/api/attackers?sort=src_ip").status_code == 400


def test_activity_covers_every_event_of_one_sensor(client):
    chart = client.get("/api/activity?source=ips").get_json()["timeline"]
    stats = client.get("/api/stats?source=ips").get_json()
    assert sum(bar["events"] for bar in chart) == stats["total_events"] > 0
    for kind, n in stats["alert_counts"].items():
        assert sum(bar[kind] for bar in chart) == n
    assert client.get("/api/activity").status_code == 400
    # The samples are older than an hour, and the range is in minutes.
    hour = client.get("/api/activity?source=ips&window=60").get_json()
    assert hour["bucket_seconds"] == 60
    assert sum(bar["events"] for bar in hour["timeline"]) == 0


def test_every_high_alert_is_in_the_matrix(client):
    cells = client.get("/api/attack-matrix").get_json()["observed"]
    high = client.get("/api/stats").get_json()["alert_counts"]["high"]
    assert sum(cell["high"] for cell in cells) == high > 0


def test_address_search(client):
    found = client.get("/api/addresses?q=198.51").get_json()
    assert found[0]["src_ip"] == "198.51.100.23"
    assert client.get("/api/addresses?q=nobody").get_json() == []
    assert client.get("/api/addresses?q=%20").status_code == 400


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
# /api/stream: bounded, and honest about being bounded
# --------------------------------------------------------------------------

def _ingest_more(count, sample_ips_log):
    """Add `count` fresh events to the store the client is pointed at."""
    import soc_core.dashboard.app as app_module
    from soc_core.store import EventStore

    template = list(ips.map_file(sample_ips_log))
    batch = []
    for i in range(count):
        event = json.loads(json.dumps(template[i % len(template)]))
        event["metadata"]["uid"] = f"stream-probe-{i}"
        batch.append(event)
    with EventStore(app_module.DB_PATH) as store:
        store.insert_many(batch)


def _open_stream(client, monkeypatch, **overrides):
    """A started stream, its first chunk, and its chunk iterator."""
    import soc_core.dashboard.app as app_module

    monkeypatch.setenv("SOC_DASHBOARD_POLL", "0")
    for name, value in overrides.items():
        monkeypatch.setattr(app_module, name, value)
    response = client.get("/api/stream", buffered=False)
    assert response.status_code == 200
    stream = response.response
    hello = next(stream).decode()
    assert hello.startswith("event: hello")
    return response, stream


def test_the_stream_reports_how_far_behind_it_is(client, sample_ips_log, monkeypatch):
    """The stream is a bounded sample and must say so on the wire.

    It polls once a second and took 200 events per poll, advancing the
    cursor only to the last row it returned. Against this project's own
    benchmarked ingest rate of 39,121 events/sec that is 200/sec delivered
    and an unbounded lag, with the dot in the header still reading "live"
    and the docstring still claiming it pushed "each newly ingested event".
    Bounding delivery is fine; not telling the client is not.
    """
    response, stream = _open_stream(client, monkeypatch,
                                    STREAM_BATCH=1, STREAM_MAX_BACKLOG=10 ** 9)
    try:
        _ingest_more(6, sample_ips_log)
        lag = None
        for _ in range(40):
            chunk = next(stream).decode()
            if chunk.startswith("event: lag"):
                lag = json.loads(chunk.split("data: ", 1)[1])
                break
    finally:
        response.close()

    assert lag is not None, (
        "the stream fell behind and never said so; a client has no way to "
        "know the feed is not the whole story")
    assert lag["behind"] >= 1, lag
    assert lag["dropped"] == 0, "nothing was skipped at this backlog setting"


def test_the_stream_skips_forward_rather_than_drifting_and_counts_what_it_skipped(
        client, sample_ips_log, monkeypatch):
    """Past the backlog ceiling the feed must stay current, and admit it.

    The old cursor advanced by at most one batch per poll, so once ingest
    outran delivery the feed showed older and older events forever. Jumping
    to the head keeps it current; the skipped count is what makes that
    honest, and the client refetches /api/events on it.
    """
    response, stream = _open_stream(client, monkeypatch,
                                    STREAM_BATCH=1, STREAM_MAX_BACKLOG=0)
    try:
        _ingest_more(6, sample_ips_log)
        lag = None
        for _ in range(40):
            chunk = next(stream).decode()
            if chunk.startswith("event: lag"):
                lag = json.loads(chunk.split("data: ", 1)[1])
                break
    finally:
        response.close()

    assert lag is not None and lag["dropped"] >= 1, lag
    assert lag["behind"] == 0, "after skipping to the head nothing is pending"


def test_the_stream_closes_itself_instead_of_looping_forever(client, monkeypatch):
    """`while True:` on an unauthenticated endpoint held a thread and a
    SQLite connection for as long as a tab stayed open, with no cap on
    either. The stream now ends on its own; EventSource reconnects."""
    response, stream = _open_stream(client, monkeypatch, STREAM_SECONDS=0.0)
    chunks = []
    try:
        for chunk in stream:
            chunks.append(chunk.decode())
            if len(chunks) >= 50:
                break
    finally:
        response.close()

    assert len(chunks) < 50, (
        "the stream never ended; it is still an unbounded loop")
    assert any(c.startswith("event: bye") for c in chunks), chunks


def test_the_stream_refuses_more_clients_than_it_can_hold(client, monkeypatch):
    import soc_core.dashboard.app as app_module

    first, stream = _open_stream(client, monkeypatch, MAX_STREAM_CLIENTS=1)
    refused = client.get("/api/stream")
    assert refused.status_code == 503, (
        "an unauthenticated endpoint that spawns a thread per request needs "
        "a ceiling")
    assert refused.get_json()["limit"] == 1

    first.close()
    assert app_module._stream_clients == 0, (
        "the slot was not released when the client went away, so the cap "
        "becomes a permanent lockout")

    again, _ = _open_stream(client, monkeypatch, MAX_STREAM_CLIENTS=1)
    again.close()
    assert app_module._stream_clients == 0


# --------------------------------------------------------------------------
# One store per thread, not one per request
# --------------------------------------------------------------------------

def test_a_burst_of_requests_opens_the_store_once(client, monkeypatch):
    """`EventStore.__init__` replays schema.sql and commits -- a write
    transaction, 2.53 ms against 0.02 ms for a bare connect, serialising
    against the ingest writer under WAL. A fresh store was opened for every
    GET, twice on /api/stats, and the page's own refresh fires five
    requests at once: about 15 ms of a 57.8 ms refresh spent re-creating
    indexes that already existed."""
    import threading

    import soc_core.dashboard.app as app_module

    opened = []
    real_store = app_module.EventStore

    class CountingStore(real_store):
        def __init__(self, path):
            opened.append(path)
            super().__init__(path)

    monkeypatch.setattr(app_module, "EventStore", CountingStore)
    # A clean slate for this thread, so the count covers only these requests.
    monkeypatch.setattr(app_module, "_THREAD_STATE", threading.local())

    for route in ["/api/filters", "/api/stats", "/api/events",
                  "/api/health", "/api/ops", "/api/correlations"]:
        assert client.get(route).status_code == 200, route

    assert len(opened) == 1, (
        f"the store was opened {len(opened)} times for 6 GETs; each open is "
        f"a schema replay in a write transaction")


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


def test_ui_loads_no_script_from_another_origin():
    """Chart.js is vendored, so there is nothing third-party to load.

    This test used to assert the exact CDN URL was present, which made an
    unpinned third-party script the *required* state -- a console that
    renders live attacker-controlled strings fetching code from someone
    else's server, and the test enforcing it.

    Pinning it by hash was the first attempt and it was worse: the hash was
    written from memory rather than computed, and a wrong hash blocks the
    script. `refresh()` calls drawTimeline() before the feed, health, matrix
    and top-sources render, so the whole chain rejects and the page goes
    blank with no error an operator would see.

    Vendoring settles it: no egress, no hash to get wrong, and the
    dashboard works beside a honeypot on a box with no outbound access.
    """
    html = STATIC.read_text(encoding="utf-8")
    external = re.findall(r'<script src="(https?://[^"]+)"', html)
    assert external == [], (
        f"external script(s) reintroduced: {external}. Vendor it under "
        f"static/vendor/ instead, or pin it by a hash you have computed.")

    assert 'src="/static/vendor/chart.umd.js"' in html, (
        "the vendored Chart.js reference is gone; the charts will not render")


def test_the_vendored_chart_js_is_present_and_intact():
    """A vendored file that is missing or truncated fails the same way a
    blocked CDN script does, so the reference alone is not enough."""
    import hashlib

    vendored = STATIC.parent / "static" / "vendor" / "chart.umd.js" \
        if STATIC.name != "index.html" else STATIC.parent / "vendor" / "chart.umd.js"
    assert vendored.is_file(), f"vendored Chart.js missing at {vendored}"
    blob = vendored.read_bytes()
    assert len(blob) > 100_000, f"vendored Chart.js looks truncated: {len(blob)} bytes"
    assert b"Chart.js v4.4.1" in blob[:400], "vendored file is not Chart.js 4.4.1"
    # Pinned so a silent swap of the vendored file is visible in a diff and
    # in CI, which is the protection the integrity attribute was reaching for.
    digest = hashlib.sha384(blob).hexdigest()
    assert digest == "76e83e2717c1be494441d278018b81040212714cf46d537bdf1a72dbbde0700c078dbdea2347d79ae60d68d7ddc98246", \
        f"vendored Chart.js changed; recompute and update this hash: {digest}"


def test_ui_escapes_rendered_values():
    """Attack payloads are hostile strings by definition and land in the feed
    verbatim. The renderer must escape them."""
    html = STATIC.read_text(encoding="utf-8")

    # The escaper is EXECUTED, not pattern-matched.
    #
    # Two previous versions of this test were source greps. The first
    # asserted `"const esc =" in html`. The second parsed the character
    # class out and checked the entity strings appeared nearby -- and its
    # docstring claimed it executed the function, which was simply untrue.
    # Mutation testing defeated it three ways: a no-op callback with the old
    # map left behind in a comment, swapped `<`/`>` mappings, and a deleted
    # entry whose entity still appeared in a trailing comment. It also
    # FAILED on a strictly safer rewrite. A test that passes on an XSS and
    # fails on a hardening is worse than no test.
    #
    # Running it needs a JS engine. node is a declared build dependency of
    # dashboard-ui, so it is present wherever this project is developed; the
    # test skips rather than lying if it is not.
    import html as html_mod
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the escaper")

    match = re.search(r"const esc = .*?;\n", html, re.S)
    assert match, "esc() is no longer declared in a form that can be extracted"

    probes = [
        "<img src=x onerror=alert(1)>",
        '"><script>alert(1)</script>',
        "' onmouseover='alert(1)",
        "a & b",
        "</td><td>",
    ]
    script = (
        match.group(0)
        + "const out = " + json.dumps(probes) + ".map(esc);\n"
        + "process.stdout.write(JSON.stringify(out));\n"
    )
    result = subprocess.run([node, "-e", script], capture_output=True, text=True,
                            timeout=30)
    assert result.returncode == 0, f"esc() failed to run: {result.stderr}"
    escaped = json.loads(result.stdout)

    for raw, safe in zip(probes, escaped):
        for char, entity in [("<", "&lt;"), (">", "&gt;"), ('"', "&quot;"),
                             ("'", "&#39;")]:
            assert char not in safe, (
                f"esc({raw!r}) returned {safe!r}, which still contains {char!r} "
                f"-- that is an injection, not an escape")
    # Ampersand handling is checked by decoding rather than by stripping a
    # fixed list of named entities. Stripping rejected a numeric-entity
    # escaper (`&#60;`), which is strictly safer than the named one -- a
    # test that fails on a hardening is as bad as one that passes on a bug.
    bare_amp = subprocess.run(
        [node, "-e", match.group(0) + "process.stdout.write(esc('&'));"],
        capture_output=True, text=True, timeout=30)
    assert bare_amp.stdout != "&", "esc('&') returns a bare ampersand"
    assert html_mod.unescape(bare_amp.stdout) == "&", (
        f"esc('&') = {bare_amp.stdout!r} does not decode back to '&'")

    # Round-trip: the escaped form must decode back to the original, which
    # catches a mapping that is merely *different* rather than correct --
    # swapping `<` and `>` passes every "no raw angle bracket" check.
    for raw, safe in zip(probes, escaped):
        assert html_mod.unescape(safe) == raw, (
            f"esc({raw!r}) = {safe!r} does not decode back: the mapping is "
            f"wrong, not just lossy")


# --------------------------------------------------------------------------
# The pure render helpers, executed under node
#
# Everything in this section runs the real functions out of index.html rather
# than grepping for them, for the reason recorded above
# test_ui_escapes_rendered_values: a source grep passed against a no-op
# escaper and failed against a hardened one. The helpers are fenced between
# two markers in the page precisely so they can be extracted and executed.
# --------------------------------------------------------------------------

PURE_BEGIN = "// BEGIN-PURE-RENDER-HELPERS"
PURE_END = "// END-PURE-RENDER-HELPERS"


def _pure_helpers() -> str:
    """The DOM-free part of the page's renderer, as executable JavaScript."""
    html = STATIC.read_text(encoding="utf-8")
    assert PURE_BEGIN in html and PURE_END in html, (
        f"the {PURE_BEGIN} / {PURE_END} markers are gone from index.html; "
        f"the renderer can no longer be executed by these tests")
    return html[html.index(PURE_BEGIN):html.index(PURE_END)]


def _node(script: str) -> str:
    """Run a snippet and return its stdout, or fail with node's stderr."""
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is required to execute the page's renderer")
    result = subprocess.run([node, "-e", script], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 0, (
        f"the renderer threw instead of rendering: {result.stderr.strip()}")
    return result.stdout


def _eval(expression: str) -> object:
    """Evaluate one expression against the real helpers and return its value."""
    script = (_pure_helpers()
              + f"\nprocess.stdout.write(JSON.stringify({expression}));\n")
    return json.loads(_node(script))


HOSTILE = '"><img src=x onerror=alert(1)>'


def test_an_out_of_range_timestamp_does_not_break_the_feed():
    """One stored event with an absurd time used to freeze the whole feed.

    `fmtTime` was `new Date(ms).toISOString()`, and toISOString throws
    RangeError outside +-8.64e15 ms. A honeypot record with
    `time_ms: 10**18` maps, validates and stores cleanly -- the OCSF
    validator checks only that `time` is an int -- so one such record made
    `feedRow` throw, which made `renderFeed` throw, which is called from
    both `refresh()` and every SSE push. The table froze at its last state
    and nothing on the page said why.
    """
    values = [10 ** 18, -(10 ** 18), 8.64e15 + 1, float("nan"),
              None, "not a time", 1764547200000]
    rendered = _eval("[1e18, -1e18, 8.64e15 + 1, NaN, null, 'not a time',"
                     " 1764547200000].map(fmtTime)")
    assert len(rendered) == len(values)
    assert all(isinstance(r, str) for r in rendered), rendered
    assert rendered[-1] == "00:00:00", rendered[-1]
    assert rendered[:-1] == ["-"] * (len(values) - 1), (
        f"an unrenderable timestamp must render as a dash, got {rendered[:-1]}")

    # The chart axis had the same unguarded toISOString call.
    assert _eval("[timeLabel(1e18, 60), timeLabel(1764547200000, 60)]") \
        == ["-", "00:00"]

    # And the row itself must render, because that is the failure that was
    # actually observed: a whole frozen table from one bad field.
    row = _node(_pure_helpers() + "\nprocess.stdout.write(feedRow("
                "{time: 1e18, uid: 'u1', source: 'honeypot',"
                " severity: 'High', severity_id: 4, message: 'x'}));\n")
    assert "<tr" in row and 'data-uid="u1"' in row


def test_feed_rows_escape_every_field_they_interpolate():
    """A hostile value in any feed field must come out inert.

    `class="sev-${e.severity_id}"` was interpolated raw into a quoted
    attribute. That the value happens to come from the taxonomy today is
    not a guarantee anything enforces, and the distance between a latent
    injection and a live one is one schema change.
    """
    event = {
        "uid": HOSTILE, "time": 1764547200000, "source": HOSTILE,
        "severity": HOSTILE, "severity_id": HOSTILE, "src_ip": HOSTILE,
        "attack_class": HOSTILE, "technique": HOSTILE, "rule": HOSTILE,
        "message": HOSTILE, "disposition": HOSTILE, "method": HOSTILE,
        "path": HOSTILE, "status": HOSTILE,
    }
    row = _node(_pure_helpers() + "\nprocess.stdout.write(feedRow("
                + json.dumps(event) + "));\n")

    # Checked by parsing the result rather than by substring: the payload
    # *should* appear in the output, escaped, as text. The question is
    # whether it became markup, and only a parser answers that.
    from html.parser import HTMLParser

    class Shape(HTMLParser):
        def __init__(self):
            super().__init__()
            self.tags, self.attrs, self.text = [], [], []

        def handle_starttag(self, tag, attrs):
            self.tags.append(tag)
            self.attrs.extend(attrs)

        def handle_data(self, data):
            self.text.append(data)

    shape = Shape()
    shape.feed(row)

    assert set(shape.tags) <= {"tr", "td", "span"}, (
        f"a hostile field introduced tags: {sorted(set(shape.tags))}\n{row}")
    for name, value in shape.attrs:
        assert not name.startswith("on"), (
            f"a hostile field introduced the event handler {name!r}\n{row}")
        assert not (value or "").strip().lower().startswith(
            ("javascript:", "data:")), f"executable attribute value: {name}={value!r}"
    assert any(HOSTILE in chunk for chunk in shape.text), (
        f"the payload should still be visible as text, escaped:\n{row}")

    # The severity class attribute must be empty rather than carrying the
    # payload -- the allowlist in sevClass() is what makes that true.
    assert '<td class="">' in row, (
        f"a non-numeric severity_id leaked into a class attribute:\n{row}")


def test_feed_rows_show_the_status_under_its_own_heading():
    html = STATIC.read_text(encoding="utf-8")
    head = html[:html.index('<tbody id="feed">')].rsplit("<thead>", 1)[1]
    headings = re.findall(r"<th>(.*?)</th>", head)

    for event, shown in (({"status": 404}, "404"), ({"status": None}, "-")):
        row = _node(_pure_helpers() + "\nprocess.stdout.write(feedRow("
                    + json.dumps(event) + "));\n")
        cells = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
        assert len(cells) == len(headings)
        assert cells[headings.index("status")] == shown


def test_the_severity_class_comes_from_an_allowlist():
    assert _eval("[1,2,3,4,5].map(sevClass)") == [
        "sev-1", "sev-2", "sev-3", "sev-4", "sev-5"]
    assert _eval("[0, 6, 99, 1.5, null, undefined, '<script>',"
                 " '1\\\" onload=\\\"x'].map(sevClass)") == [""] * 8


def test_counts_render_as_numbers_or_as_a_dash():
    """`${s.events}`, `${r.alerts}`, `${n}` and the stat cards were raw."""
    assert _eval("[0, 5, -3, '7', 1e3].map(num)") == ["0", "5", "-3", "7", "1000"]
    assert _eval("[NaN, undefined, 'abc', {}, '<img src=x>'].map(num)") \
        == ["-"] * 5
    for value in _eval(f"[num({json.dumps(HOSTILE)})]"):
        assert "<" not in value and '"' not in value


def test_every_interpolation_site_in_the_page_is_accounted_for():
    """A ratchet over the enumeration, not a substitute for executing it.

    The executed tests above cover the helpers; this one makes sure a new
    `${...}` cannot be added to the page without going through one of them.
    Anything not wrapped in an escaping helper has to be listed here, with
    the reason it is safe, or the test fails.
    """
    html = STATIC.read_text(encoding="utf-8")
    script = html[html.index("<script>\nconst $"):]
    # Comment lines are dropped first: several of them quote the very
    # interpolations that were fixed, which would otherwise be reported as
    # live sites.
    script = "\n".join(line for line in script.splitlines()
                       if not line.lstrip().startswith("//"))

    def interpolations(src: str) -> list[str]:
        """Every `${...}`, matched by counting braces rather than by regex.

        A regex cannot pair the braces of a nested template, and the page
        has three nested `.map()` calls that build their own templates.
        """
        found, i = [], 0
        while True:
            start = src.find("${", i)
            if start < 0:
                return found
            depth, k = 1, start + 2
            while k < len(src) and depth:
                depth += (src[k] == "{") - (src[k] == "}")
                k += 1
            found.append(src[start + 2:k - 1])
            i = k

    safe_calls = ("esc(", "num(", "sevClass(", "fmtTime(", "fmtDateTime(",
                  "timeLabel(", "bucketLabel(", "lagLabel(")
    # Interpolations that are safe for a reason other than escaping: each is
    # a literal chosen by the expression itself, a fragment assembled from
    # pieces already escaped above it, or a value that only ever reaches
    # textContent.
    allowed_raw = {
        "cls", "c", "s.alerts ? 'sev-4' : 'mono-dim'",   # literal class names
        "p.alerts ? 'sev-4' : 'mono-dim'",
        "outcome", "silent",                             # escaped upstream
        "e.method", "e.path||''",                        # go through esc(detail)
        "feedRows.length",                               # textContent
    }

    # An href is the one context where esc() is not enough: it leaves
    # `javascript:` and `data:` URLs working. The page builds none from data;
    # one that does needs a scheme allowlist.
    hrefs = re.findall(r'href="\$\{([^}]*)\}"', script)
    assert not hrefs, f"href built from data: {hrefs}"

    offenders = []
    queue = interpolations(script)
    while queue:
        expression = queue.pop().strip()
        if "`" in expression:
            # A nested template. Judge its own interpolation sites, not the
            # expression that builds it.
            queue.extend(interpolations(expression))
            continue
        if expression.startswith(safe_calls) or expression in allowed_raw:
            continue
        offenders.append(expression)
    assert not offenders, (
        f"interpolated without an escaping helper: {offenders}. Wrap each in "
        f"esc()/num()/sevClass(), or add it to allowed_raw with the "
        f"reason it is safe.")


def test_the_external_script_is_pinned_by_hash():
    """Any script loaded from another origin must be pinned by hash.

    Currently vacuous by construction: Chart.js is vendored under
    static/vendor/, so there are no external scripts to pin. That is
    deliberate -- a console rendering live attacker-controlled strings
    should not be fetching code from a third party, and a hash that cannot
    be verified offline is worse than no CDN at all. The test stays as a
    ratchet: reintroducing a CDN script without a real hash fails here.
    """
    html = STATIC.read_text(encoding="utf-8")
    for line in html.splitlines():
        if "https://" in line and "<script" in line:
            block = html[html.index(line):html.index(line) + 400]
            assert re.search(r'integrity="sha(256|384|512)-[A-Za-z0-9+/=]{20,}"', block), (
                f"external script not pinned with a real hash: {line.strip()[:80]}. "
                f'A substring check passes on integrity="", which browsers ignore.')
            assert "crossorigin=" in block, "integrity does not apply without crossorigin"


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
    ("until_ms=abc", "same"),
    ("kinds=high,low", "same"),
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


def test_the_package_ships_every_static_file_the_dashboard_needs():
    """`dashboard/static/*` does not cross a directory separator.

    That glob packaged `index.html` and nothing below it, so a
    `pip install` shipped a dashboard with no React bundle (UI_BUILT false,
    falling back to the legacy page) and no vendored Chart.js -- meaning
    the fallback page then 404'd its own chart library and rendered every
    panel blank. Both directories were invisible to the wheel.

    Evaluated with `glob(recursive=True)` against the real package tree,
    which is what setuptools itself uses to expand package-data. An earlier
    version of this test used `fnmatch`, whose `*` crosses `/` and whose
    `**` is not special -- the wrong oracle in both directions. It also
    imported tomllib, which does not exist on 3.10, one of the two versions
    in the CI matrix.
    """
    import glob as globmod
    import re

    # parents[2] is the package, parents[3] is the repository root.
    package = STATIC.parents[2]
    root = STATIC.parents[3]
    text = (root / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r"^soc_core\s*=\s*\[(.*?)\]", text, re.M | re.S)
    assert match, "could not find the soc_core package-data entry"
    patterns = re.findall(r'"([^"]+)"', match.group(1))

    packaged = set()
    for pattern in patterns:
        # as_posix: glob answers with backslashes on Windows.
        packaged.update(Path(p).as_posix() for p in globmod.glob(
            pattern, root_dir=str(package), recursive=True))

    required = [
        "dashboard/static/index.html",
        "dashboard/static/vendor/chart.umd.js",
        "store/schema.sql",
    ]
    missing = [r for r in required if r not in packaged]
    assert not missing, (
        f"these exist on disk but would not be packaged: {missing}. "
        f"package-data patterns are {patterns}; a bare `*` does not cross "
        f"a directory separator.")

    # The built React bundle is gitignored, so it may legitimately be
    # absent. If it is present it must be packaged, because UI_BUILT is
    # computed from it and a half-shipped UI falls back silently.
    built_ui = package / "dashboard" / "static" / "ui" / "index.html"
    if built_ui.is_file():
        assert "dashboard/static/ui/index.html" in packaged, (
            "the built React UI is on disk but would not be packaged")


# ---------------------------------------------------------------------------
# Authentication
#
# The property under test is not "a token exists" but "there is no
# configuration in which this serves event data to the network without one".
# Every route was open, on every bind, and the module docstring called that
# "localhost only" because the default bind happened to be 127.0.0.1.
# ---------------------------------------------------------------------------

TOKEN = "s3cret-dashboard-token-do-not-log"

#: Routes that must answer without a credential, forever. A liveness probe
#: that 401s is a liveness probe a load balancer cannot use.
OPEN_ROUTES = ["/healthz", "/readyz"]

#: Everything a credential must gate. /metrics is in here on purpose: a
#: scrape is an inventory of what the sensors have seen.
CLOSED_ROUTES = ["/", "/api/events", "/api/stats", "/api/health", "/metrics"]


@pytest.fixture
def tokened(client, monkeypatch):
    """The same client, with a token configured on the app."""
    import soc_core.dashboard.app as app_module

    monkeypatch.setattr(app_module, "AUTH_TOKEN", TOKEN)
    return client


@pytest.mark.parametrize("host", [
    "0.0.0.0", "::", "192.168.1.50", "10.0.0.4", "[2001:db8::1]",
    "dashboard.internal.example",
])
def test_a_reachable_bind_without_a_token_refuses_to_start(host):
    """Not a warning, not a log line: a refusal.

    The dashboard renders live attacker-controlled strings and every route
    was readable by anyone who could reach the port. A warning's failure
    mode is that it scrolls past and the listener stays up.
    """
    import soc_core.dashboard.app as app_module

    with pytest.raises(app_module.InsecureBindError):
        app_module.check_bind(host, "")
    # With a token the same bind is fine -- the rule is about the pairing.
    app_module.check_bind(host, TOKEN)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.5", "::1", "localhost"])
def test_loopback_needs_no_token(host):
    """A single-operator homelab gains nothing from a secret that only its
    own machine could ever present, so the default is friction-free."""
    import soc_core.dashboard.app as app_module

    app_module.check_bind(host, "")


def test_a_hostname_is_not_treated_as_loopback():
    """`is_loopback` must not resolve names. A name that points at
    127.0.0.1 today is a record somebody else may control tomorrow."""
    import soc_core.dashboard.app as app_module

    assert app_module.is_loopback("127.0.0.1")
    assert not app_module.is_loopback("localhost.evil.example")
    assert not app_module.is_loopback("0.0.0.0")
    assert not app_module.is_loopback("")


def test_main_does_not_open_the_listener_when_the_bind_is_refused(monkeypatch):
    """The check has to happen before `app.run`, not after it."""
    import soc_core.dashboard.app as app_module

    ran = []
    monkeypatch.setattr(app_module, "HOST", "0.0.0.0")
    monkeypatch.setattr(app_module, "AUTH_TOKEN", "")
    monkeypatch.setattr(app_module.app, "run",
                        lambda **kwargs: ran.append(kwargs))

    with pytest.raises(app_module.InsecureBindError):
        app_module.main()
    assert ran == [], "the listener opened despite the refusal"


@pytest.mark.parametrize("route", CLOSED_ROUTES)
def test_a_missing_or_wrong_token_is_rejected(tokened, route):
    assert tokened.get(route).status_code == 401, f"{route} served with no token"
    wrong = tokened.get(route, headers={"Authorization": "Bearer wrong"})
    assert wrong.status_code == 401
    # A prefix of the real token must not pass either: that is what a
    # non-constant-time comparison would leak, one byte at a time.
    prefix = tokened.get(route, headers={"Authorization": f"Bearer {TOKEN[:10]}"})
    assert prefix.status_code == 401
    assert tokened.get(
        route, headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    # The other spelling, for proxies that strip Authorization.
    assert tokened.get(route, headers={"X-Auth-Token": TOKEN}).status_code == 200


def test_a_401_advertises_the_scheme(tokened):
    response = tokened.get("/api/events")
    assert response.headers.get("WWW-Authenticate", "").startswith("Bearer ")


def test_a_token_in_the_query_string_is_not_accepted(tokened):
    """Query strings are written to proxy access logs and browser history,
    which is how a shared secret stops being one."""
    assert tokened.get(f"/api/events?token={TOKEN}").status_code == 401


@pytest.mark.parametrize("route", OPEN_ROUTES)
def test_the_probes_stay_reachable_without_a_token(tokened, route):
    assert tokened.get(route).status_code == 200


def test_without_a_token_only_loopback_peers_are_served(client):
    """Under a WSGI server the bind address is the server's, so `check_bind`
    never sees it. The same rule is then enforced per request: no token
    configured means loopback clients only."""
    import soc_core.dashboard.app as app_module

    assert app_module.AUTH_TOKEN == "", "this test assumes no token configured"
    assert client.get("/api/events").status_code == 200       # loopback peer

    remote = client.get("/api/events",
                        environ_base={"REMOTE_ADDR": "203.0.113.9"})
    assert remote.status_code == 403, (
        "an unauthenticated non-loopback client was served event data")
    # The probes are still answerable, so a load balancer can tell the
    # process is alive even in this misconfiguration.
    assert client.get("/healthz",
                      environ_base={"REMOTE_ADDR": "203.0.113.9"}).status_code == 200


def test_the_token_never_reaches_a_log_line_or_a_response_body(tokened):
    """The credential must not come back out anywhere.

    Three places it could: the refusal body (echoing what was presented or
    what was expected), a log line about the rejection, and a log line about
    the *successful* request. Captured at DEBUG, which is where a
    well-meaning debug line would be.
    """
    import io

    from soc_core import logging as soc_logging

    buffer = io.StringIO()
    soc_logging.configure(level="DEBUG", stream=buffer)
    try:
        bodies = [
            tokened.get("/api/events").get_data(as_text=True),
            tokened.get("/api/events",
                        headers={"Authorization": f"Bearer {TOKEN}xx"}
                        ).get_data(as_text=True),
            tokened.get("/metrics",
                        headers={"Authorization": f"Bearer {TOKEN}"}
                        ).get_data(as_text=True),
        ]
    finally:
        soc_logging.reset()

    logged = buffer.getvalue()
    assert TOKEN not in logged, f"the token was logged:\n{logged}"
    assert f"{TOKEN}xx" not in logged, (
        f"a presented credential was logged verbatim:\n{logged}")
    for body in bodies:
        assert TOKEN not in body, f"the token came back in a response body: {body}"
    # The rejection still has to be visible to an operator, or the control
    # is unobservable.
    assert "rejected an unauthenticated request" in logged, logged


# ---------------------------------------------------------------------------
# /healthz and /readyz: distinct questions
# ---------------------------------------------------------------------------

def test_liveness_does_not_depend_on_the_store(client, monkeypatch):
    """Conflating the two is a restart loop.

    Liveness answers "kill and restart this process"; a database that is
    briefly locked, or missing, is not something a restart fixes. Point the
    app at an unopenable store: /healthz must still be 200 and /readyz must
    be 503.
    """
    import soc_core.dashboard.app as app_module

    cached = getattr(app_module._THREAD_STATE, "store", None)
    if cached is not None:
        cached.close()
        del app_module._THREAD_STATE.store
    monkeypatch.setattr(app_module, "DB_PATH", "/nonexistent-dir/nope.db")

    alive = client.get("/healthz")
    assert alive.status_code == 200, (
        "liveness failed because the store did; that is a restart loop")
    assert alive.get_json()["status"] == "ok"

    ready = client.get("/readyz")
    assert ready.status_code == 503, "readiness passed with no reachable store"
    assert ready.get_json()["checks"]["store"]["ok"] is False


def test_readiness_fails_when_the_schema_is_not_the_one_this_build_knows(
        client, monkeypatch):
    """A store stamped a generation this build does not understand means
    reading columns whose meaning may have changed. Serve nothing."""
    import soc_core.dashboard.app as app_module

    assert client.get("/readyz").status_code == 200
    monkeypatch.setattr(app_module, "SCHEMA_VERSION", 99)
    response = client.get("/readyz")
    assert response.status_code == 503
    body = response.get_json()
    assert body["checks"]["schema"]["ok"] is False
    assert body["checks"]["schema"]["expected"] == 99


@pytest.mark.parametrize("route", ["/healthz", "/readyz"])
def test_the_probes_say_something_a_human_can_read(client, route):
    """A bare status code tells the operator reading it by hand nothing."""
    body = client.get(route).get_json()
    assert body["status"]
    assert len(body["detail"]) > 20, body


def test_the_probes_leak_no_store_internals(client, monkeypatch):
    """Both are served without a credential, so neither may carry the store
    path, an event count, or a raw exception message."""
    import soc_core.dashboard.app as app_module

    for route in ["/healthz", "/readyz"]:
        response = client.get(route)
        assert response.status_code == 200, f"{route} does not answer"
        text = response.get_data(as_text=True)
        assert app_module.DB_PATH not in text, f"{route} exposes the store path"

    cached = getattr(app_module._THREAD_STATE, "store", None)
    if cached is not None:
        cached.close()
        del app_module._THREAD_STATE.store
    monkeypatch.setattr(app_module, "DB_PATH", "/nonexistent-dir/secret-name.db")
    text = client.get("/readyz").get_data(as_text=True)
    assert "secret-name" not in text, (
        f"a store path reached an unauthenticated error body: {text}")


# ---------------------------------------------------------------------------
# /metrics
# ---------------------------------------------------------------------------

def _parse_exposition(text: str) -> dict:
    """Parse Prometheus text exposition, strictly enough to catch mistakes.

    Returns {family: {"help": str, "type": str, "samples": [(labels, value)]}}
    and asserts the structural rules of the format as it goes: HELP and TYPE
    appear at most once per family and before its samples, a sample's labels
    parse, and its value is a float.
    """
    import re as _re

    families: dict = {}
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("# HELP "):
            name, _, help_text = line[len("# HELP "):].partition(" ")
            entry = families.setdefault(name, {"help": None, "type": None,
                                               "samples": []})
            assert entry["help"] is None, f"duplicate HELP for {name}"
            assert not entry["samples"], f"HELP after a sample for {name}"
            entry["help"] = help_text
            continue
        if line.startswith("# TYPE "):
            name, _, kind = line[len("# TYPE "):].partition(" ")
            entry = families.setdefault(name, {"help": None, "type": None,
                                               "samples": []})
            assert entry["type"] is None, f"duplicate TYPE for {name}"
            assert not entry["samples"], f"TYPE after a sample for {name}"
            assert kind in ("counter", "gauge", "histogram", "summary",
                            "untyped"), f"{name}: unknown type {kind!r}"
            entry["type"] = kind
            continue
        assert not line.startswith("#"), f"unrecognised comment line: {line}"

        match = _re.fullmatch(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*)\})? (\S+)',
                              line)
        assert match, f"not a valid sample line: {line!r}"
        name, _, labelset, value = match.groups()
        float(value)
        labels = {}
        if labelset:
            for pair in _re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"',
                                    labelset):
                labels[pair[0]] = pair[1]
            assert labels, f"labels did not parse: {line!r}"
        families.setdefault(name, {"help": None, "type": None, "samples": []})
        families[name]["samples"].append((labels, float(value)))
    return families


def test_metrics_is_valid_prometheus_text_exposition(client):
    """Checked against the documented text exposition format: one HELP and
    one TYPE per family, before its samples; parseable sample lines;
    counters named `_total`; the 0.0.4 content type; a trailing newline."""
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.headers["Content-Type"] == \
        "text/plain; version=0.0.4; charset=utf-8"
    body = response.get_data(as_text=True)
    assert body.endswith("\n") and not body.endswith("\n\n")

    families = _parse_exposition(body)
    assert families, "no metrics exposed"
    for name, entry in families.items():
        assert entry["help"], f"{name} has no HELP"
        assert entry["type"], f"{name} has no TYPE"
        if entry["type"] == "counter":
            assert name.endswith("_total"), (
                f"{name} is a counter but is not named _total")


def test_metrics_exposes_what_an_operator_alerts_on(client):
    """Each of these is a page someone would get woken up by."""
    families = _parse_exposition(client.get("/metrics").get_data(as_text=True))
    required = {
        "soc_events_ingested_total",
        "soc_alerts_total",
        "soc_sensor_last_seen_age_seconds",
        "soc_sensor_up",
        "soc_store_size_bytes",
        "soc_stream_clients",
        "soc_stream_dropped_events_total",
    }
    missing = required - set(families)
    assert not missing, f"not exposed: {sorted(missing)}"

    # The numbers have to be the real ones, not placeholders.
    stats = client.get("/api/stats").get_json()
    assert families["soc_events_ingested_total"]["samples"][0][1] \
        == stats["total_events"]
    assert families["soc_alerts_total"]["samples"][0][1] == stats["total_alerts"]
    assert families["soc_store_size_bytes"]["samples"][0][1] > 0

    # Per sensor, labelled by sensor, and an age rather than a timestamp:
    # an alert rule should not have to do clock arithmetic.
    ages = dict((labels["sensor"], value) for labels, value
                in families["soc_sensor_last_seen_age_seconds"]["samples"])
    assert set(ages) == {"ips", "labctl"}, ages
    assert all(age >= 0 for age in ages.values()), ages


def test_metrics_and_health_agree_on_when_a_sensor_was_last_seen(client):
    """The age came from the newest detection alone, so a sensor that worked
    and had nothing to report looked dead to an alert on this number."""
    import time

    import soc_core.dashboard.app as app_module
    from soc_core.store import EventStore

    with EventStore(app_module.DB_PATH) as store:
        store.insert_ops({
            "uid": "heartbeat-now", "time_ms": int(time.time() * 1000) - 5_000,
            "source": "ips", "level": "INFO", "kind": "heartbeat",
            "src_ip": None, "message": "sniffing", "raw": "",
        })
    families = _parse_exposition(client.get("/metrics").get_data(as_text=True))
    ages = {
        labels["sensor"]: value for labels, value in
        families["soc_sensor_last_seen_age_seconds"]["samples"]
    }
    silent = {s["sensor"]: s["silent_seconds"]
              for s in client.get("/api/health").get_json()["sensors"]}
    assert ages["ips"] < 60
    assert ages.keys() == silent.keys()
    for sensor, age in ages.items():
        assert abs(age - silent[sensor]) < 5, sensor


def test_metrics_show_a_sensor_the_vps_reports_as_dead(client):
    """The report itself is fresh, so the age stays low."""
    import time

    import soc_core.dashboard.app as app_module
    from soc_core.mappers import vps
    from soc_core.store import EventStore

    def up():
        families = _parse_exposition(client.get("/metrics").get_data(as_text=True))
        return {labels["sensor"]: value for labels, value
                in families["soc_sensor_up"]["samples"]}

    now = int(time.time() * 1000)
    with EventStore(app_module.DB_PATH) as store:
        store.insert_ops(vps.record("ips", "INFO", "check", "working", now - 60_000))
        assert up()["ips"] == 1
        store.insert_ops(vps.record("ips", "ERROR", "check", "service not running", now))
    assert up()["ips"] == 0


@pytest.mark.parametrize("status, up", [
    ("healthy", 1), ("quiet", 1), ("degraded", 1),
    ("down", 0), ("stale", 0), ("unreachable", 0), ("unknown", 0),
])
def test_metrics_up_for_every_status(client, monkeypatch, status, up):
    from soc_core.store import EventStore

    real = EventStore.sensor_health
    monkeypatch.setattr(EventStore, "sensor_health", lambda self, *a, **kw: [
        {**entry, "status": status} for entry in real(self, *a, **kw)])
    families = _parse_exposition(client.get("/metrics").get_data(as_text=True))
    samples = families["soc_sensor_up"]["samples"]
    assert samples and {value for _, value in samples} == {up}


def test_metrics_uses_no_attacker_controlled_label(client):
    """An unbounded label is a denial of service against the scraper.

    `src_ip` is the obvious and wrong choice: the store exists to accumulate
    distinct source addresses, so one label value per address is one time
    series per address, kept by the backend forever. A scan from a /16 mints
    65,536 of them. Per-source breakdowns belong in /api/stats, which bounds
    them with LIMIT 10.
    """
    body = client.get("/metrics").get_data(as_text=True)
    families = _parse_exposition(body)

    names = {name for entry in families.values()
             for labels, _ in entry["samples"] for name in labels}
    assert names <= {"sensor"}, (
        f"labels other than the operator-configured sensor name: "
        f"{sorted(names - {'sensor'})}")

    # And the values themselves: no address from the corpus may appear
    # anywhere in the body, as a label or otherwise.
    observed_ips = {s["src_ip"] for s in
                    client.get("/api/stats").get_json()["top_sources"]}
    assert observed_ips, "the sample corpus should contain source addresses"
    for ip in observed_ips:
        assert ip not in body, (
            f"{ip} is exposed in /metrics; that is one time series per "
            f"attacker-chosen address")


def test_metric_label_values_are_escaped(client):
    """A sensor name is operator-configured, not hostile -- but an
    unescaped quote in a label value does not render as a weird name, it
    makes the whole scrape unparseable."""
    import soc_core.dashboard.app as app_module

    out: list = []
    app_module._metric(out, "soc_probe", "A probe.", "gauge", [
        ({"sensor": 'quote"name'}, 1),
        ({"sensor": "back\\slash"}, 2),
        ({"sensor": "two\nlines"}, 3),
    ])
    families = _parse_exposition("\n".join(out) + "\n")
    values = [labels["sensor"] for labels, _ in families["soc_probe"]["samples"]]
    assert values == ['quote\\"name', "back\\\\slash", "two\\nlines"], values


def test_metrics_counts_stream_clients_and_dropped_events(
        client, sample_ips_log, monkeypatch):
    """Both are per-process facts no store query can answer, and both are
    things to alert on: a client count pinned at the cap means tabs nobody
    closed, and a rising drop count means the feed is not the whole story.
    """
    import soc_core.dashboard.app as app_module

    monkeypatch.setattr(app_module, "_stream_dropped_total", 0)

    def gauge(name):
        families = _parse_exposition(
            client.get("/metrics").get_data(as_text=True))
        return families[name]["samples"][0][1]

    assert gauge("soc_stream_clients") == 0
    assert gauge("soc_stream_dropped_events_total") == 0

    response, stream = _open_stream(client, monkeypatch,
                                    STREAM_BATCH=1, STREAM_MAX_BACKLOG=0)
    try:
        assert gauge("soc_stream_clients") == 1, (
            "an open stream is not counted, so a leaked slot is invisible")
        _ingest_more(6, sample_ips_log)
        for _ in range(40):
            if next(stream).decode().startswith("event: lag"):
                break
    finally:
        response.close()

    assert gauge("soc_stream_dropped_events_total") >= 1, (
        "events were skipped to keep the feed current and nothing recorded it")
    assert gauge("soc_stream_clients") == 0


# --------------------------------------------------------------------------
# Totals the charts read
# --------------------------------------------------------------------------

def _honeypot_events(count: int, port: int = 23) -> list[dict]:
    """`count` connections, each from its own documentation address."""
    from soc_core.mappers.honeypot import map_record

    return [map_record({
        "service": "telnet", "src_ip": f"203.0.113.{i + 1}", "src_port": 40000 + i,
        "dst_port": port, "time_ms": 1796000000000 + i, "duration_ms": 10,
        "bytes_received": 0, "bytes_captured": 0, "truncated": False,
        "payload": "", "payload_hex": "", "credentials": [["root", "x"]],
        "detail": {"phase": "login"},
    }) for i in range(count)]


def test_unique_sources_and_ports_count_every_event(client):
    """The honeypot page used the length of `top_sources`, which stops at
    ten, and counted ports over the newest 200 events."""
    import soc_core.dashboard.app as app_module

    app_module._store().insert_many(
        _honeypot_events(230) + _honeypot_events(5, port=445))
    stats = client.get("/api/stats?source=honeypot").get_json()
    assert stats["unique_sources"] == 230
    assert [(p["port"], p["events"]) for p in stats["top_ports"]] == [(23, 230), (445, 5)]
    assert len(stats["top_sources"]) == 10


@pytest.mark.parametrize("query", [
    "", "source=honeypot", "min_severity=4", "alerts_only=1", "src_ip=203.0.113.1"])
def test_every_alert_is_counted_as_one_of_three_kinds(client, query):
    import soc_core.dashboard.app as app_module

    import soc_core.taxonomy as taxonomy
    from soc_core.ocsf.detection_finding import build_detection_finding

    app_module._store().insert_many(_honeypot_events(20) + [
        build_detection_finding(
            time_ms=1796000000000, finding_uid=attack, title=attack, severity_id=3,
            source="honeypot", src_ip="203.0.113.1", attack=taxonomy.BY_UID[attack])
        for attack in ("scanner", "network_discovery", "xss")])
    stats = client.get(f"/api/stats?{query}").get_json()
    alerts = client.get(f"/api/events?limit=500&alerts_only=1&{query}").get_json()
    high = [a for a in alerts if a["severity_id"] >= 4]
    scans = [a for a in alerts if a["severity_id"] < 4
             and a["attack_class"] in ("scanner", "network_discovery")]
    assert high or scans
    assert stats["alert_counts"] == {
        "high": len(high), "scans": len(scans),
        "other": len(alerts) - len(high) - len(scans)}
    assert sum(stats["alert_counts"].values()) == stats["total_alerts"]


def test_the_time_range_reaches_every_view(client):
    """The bundled logs are months old, so an hour holds only what is new."""
    import time

    import soc_core.dashboard.app as app_module

    fresh = _honeypot_events(3)
    for event in fresh:
        event["time"] = int(time.time() * 1000) - 60_000
    app_module._store().insert_many(fresh)

    def get(path):
        return client.get(path).get_json()

    ten_years = 10 * 525_600
    assert get("/api/stats?window=60")["total_events"] == 3
    assert len(get("/api/events?window=60")) == 3
    assert sum(c["n"] for c in get("/api/attack-matrix?window=60")["observed"]) == 3
    assert len(get("/api/attack-matrix")["observed"]) > 1
    assert get("/api/correlations?window=60") == []
    assert get(f"/api/correlations?window={ten_years}")

    before = {s["sensor"]: s for s in get("/api/health")["sensors"]}
    for sensor in get("/api/health?window=60")["sensors"]:
        old = before[sensor["sensor"]]
        assert sensor["events"] == (3 if sensor["sensor"] == "honeypot" else 0)
        if sensor["sensor"] != "honeypot":
            assert old["events"] and not sensor["alerts"] and not sensor["errors"]
        # The range is about the counts. A dead sensor is dead in every range.
        for key in ("last_event_ms", "last_ops_ms"):
            assert sensor[key] == old[key]


@pytest.mark.parametrize("path", ["attack-matrix", "attackers", "correlations", "health"])
def test_a_bad_time_range_is_refused(client, path):
    assert client.get(f"/api/{path}?window=soon").status_code == 400
    assert client.get(f"/api/{path}?window=0").status_code == 400


@pytest.mark.parametrize("query", ["", "source=ips", "alerts_only=1"])
def test_the_map_accounts_for_every_event(client, query):
    """Addresses with no country are listed beside the map, not dropped."""
    geo = client.get(f"/api/geo?{query}").get_json()
    stats = client.get(f"/api/stats?{query}").get_json()
    rows = geo["countries"] + geo["scopes"]
    assert sum(r["events"] for r in rows) == stats["total_events"]
    assert sum(r["alerts"] for r in rows) == stats["total_alerts"]
    assert sum(r["high"] for r in rows) == stats["alert_counts"]["high"] > 0


def test_the_map_gets_countries_when_there_is_a_database(client, monkeypatch):
    """The map asked /api/stats for a `geo` block that no code produced."""
    from soc_core import geoip

    # Only documentation addresses are allowed in here, and those have no
    # country, so one of them is given one.
    real = geoip.locate
    monkeypatch.setattr(geoip, "locate", lambda address: (
        geoip.Location("NL", "Netherlands", mappable=True)
        if address == "198.51.100.23" else real(address)))
    events = client.get("/api/stats?src_ip=198.51.100.23").get_json()["total_events"]
    geo = client.get("/api/geo").get_json()
    assert events > 0
    assert [(c["code"], c["name"], c["events"]) for c in geo["countries"]] == [
        ("NL", "Netherlands", events)]
    assert "documentation" in [s["code"] for s in geo["scopes"]]

    # A country opens its attackers, and so does a kind of address with none.
    everyone = client.get("/api/attackers").get_json()
    dutch = client.get("/api/attackers?country=NL").get_json()
    others = client.get("/api/attackers?country=documentation").get_json()
    assert (dutch["country"], [r["src_ip"] for r in dutch["attackers"]]) == (
        "Netherlands", ["198.51.100.23"])
    assert (others["country"], everyone["country"]) == ("Documentation", None)
    assert dutch["total"] + others["total"] == everyone["total"]
    assert client.get("/api/attackers?country=ZZ").get_json()["attackers"] == []
    # The samples are older than an hour. The country keeps its name.
    hour = client.get("/api/attackers?country=NL&window=60").get_json()
    assert (hour["country"], hour["attackers"]) == ("Netherlands", [])


def test_countries_are_ranked_by_alerts(monkeypatch):
    from soc_core import geoip

    monkeypatch.setattr(geoip, "locate", lambda address: geoip.Location(
        *{"192.0.2.1": ("NL", "Netherlands"), "192.0.2.2": ("FR", "France")}[address], mappable=True))
    ranked = geoip.by_country([("192.0.2.1", 900, 1, 0), ("192.0.2.2", 5, 4, 2)])["countries"]
    assert [(c["code"], c["events"], c["alerts"], c["high"]) for c in ranked] == [
        ("FR", 5, 4, 2), ("NL", 900, 1, 0)]
