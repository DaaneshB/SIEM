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
        "path": HOSTILE,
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


def test_sensor_link_hrefs_are_restricted_to_a_scheme_allowlist():
    """esc() is the wrong tool for an href.

    `<a href="${esc(url)}">` was the sensor-links markup. HTML-entity
    escaping leaves `javascript:alert(1)` and `data:text/html,...`
    completely intact -- the browser decodes the entities and then runs the
    scheme. Only an allowlist stops that.
    """
    hostile = [
        "javascript:alert(1)",
        "JaVaScRiPt:alert(1)",
        "  javascript:alert(1)",
        "java\nscript:alert(1)",
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "//evil.example/console",
        "/\\evil.example/console",
        HOSTILE,
    ]
    got = _eval(f"{json.dumps(hostile)}.map(safeUrl)")
    for raw, out in zip(hostile, got):
        assert out == "#", f"safeUrl({raw!r}) returned {out!r}, which still navigates"

    allowed = ["http://127.0.0.1:5000/", "https://soc.example/ips/", "/legacy", "/"]
    assert _eval(f"{json.dumps(allowed)}.map(safeUrl)") == allowed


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

    safe_calls = ("esc(", "num(", "sevClass(", "safeUrl(", "fmtTime(",
                  "timeLabel(", "bucketLabel(", "lagLabel(")
    # Interpolations that are safe for a reason other than escaping: each is
    # a literal chosen by the expression itself, a fragment assembled from
    # pieces already escaped above it, or a value that only ever reaches
    # textContent.
    allowed_raw = {
        "cls", "c", "s.alerts ? 'sev-4' : 'mono-dim'",   # literal class names
        "outcome", "silent",                             # escaped upstream
        "e.method", "e.path||''",                        # go through esc(detail)
        "feedRows.length",                               # textContent
    }

    # An href is the one context where esc() is not enough, so it is pinned
    # separately: the site, not just the helper, has to use safeUrl().
    hrefs = re.findall(r'href="\$\{([^}]*)\}"', script)
    assert hrefs, "no interpolated href found; has the markup moved?"
    assert all(h.strip().startswith("safeUrl(") for h in hrefs), (
        f"href interpolated through something other than safeUrl(): {hrefs}. "
        f"Entity-escaping leaves javascript: and data: URLs working.")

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
        f"esc()/num()/sevClass()/safeUrl(), or add it to allowed_raw with the "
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
        packaged.update(
            globmod.glob(pattern, root_dir=str(package), recursive=True))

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
