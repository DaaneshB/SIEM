"""Flask app serving the unified SOC dashboard.

    python -m soc_core.dashboard.app      # http://127.0.0.1:5100

Three properties inherited deliberately from the two per-sensor dashboards,
because they were right there:

  * **Read-only at the HTTP surface.** Every route is a GET that observes the store. There is no
    endpoint that can start a target, install a firewall rule, or change a
    detection rule. A console that displays live attack payloads must not
    also be a control plane for the things being attacked.
  * **Localhost only.** It never opens an unauthenticated listener to the
    network.
  * **Server-side aggregation.** The numbers are computed once, in SQL, in one
    auditable place -- not recomputed per client in the browser.

What is new: it reads the *store*, not a log file. That is the whole point.
Tailing a file caps you at one sensor and one format; querying the store means
both sensors, arbitrary filters, and cross-sensor correlation.

Port 5100, not 5000, so it can run alongside either per-sensor dashboard
without a collision.

One caveat on "read-only": every route is a GET and nothing here mutates an
event, but opening a store is not free. It used to be much worse --
`EventStore.__init__` replayed `schema.sql` and committed on every open, so
each GET took a brief write transaction to re-create tables and indexes that
already existed, and under WAL that serialised against the ingest writer.
The store now probes `PRAGMA user_version` and `sqlite_master` first and
writes only when something is actually missing, so a reopen of a current
store takes no write transaction at all: 0.12 ms against 0.011 ms for a bare
connect, down from 2.5 ms.

This app still holds one store per serving thread rather than one per
request (see `_store()`), which is worth the ~0.11 ms it saves but is now
mostly about keeping one connection per thread rather than about avoiding a
replay.

"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Optional

from flask import Flask, Response, jsonify, request, send_from_directory

from soc_core import taxonomy
from soc_core.store import EventStore

DB_PATH = os.environ.get("SOC_STORE_PATH", "soc_events.db")
PORT = int(os.environ.get("SOC_DASHBOARD_PORT", "5100"))
STALE_AFTER = int(os.environ.get("SOC_SENSOR_STALE_SECONDS", "300"))

app = Flask(__name__, static_folder="static")

# The compiled React UI, if `npm run build` has been run in dashboard-ui/.
# Resolved once at import rather than per request: a missing bundle is a
# deployment fact, not something that changes between two page loads.
UI_DIR = os.path.join(app.static_folder, "ui")
UI_BUILT = os.path.isfile(os.path.join(UI_DIR, "index.html"))


#: One store per serving thread. Not shared between threads: `sqlite3`
#: connections are created with `check_same_thread=True` and raise if used
#: from another thread, so a process-wide store is not an option from here.
_THREAD_STATE = threading.local()


def _store() -> EventStore:
    """The store for the calling thread, opened once and reused.

    Opening a store is cheaper than it was -- the schema is probed rather
    than replayed, so a reopen costs 0.12 ms against 0.011 ms for a bare
    connect, not the 2.5 ms write transaction it used to be. Caching per
    thread is still worth it: the dashboard's own refresh fires six requests
    at once and several routes used to open a store each.

    The stronger reason to cache is the one-connection-per-thread property.
    `sqlite3` connections are created with `check_same_thread=True`, so a
    process-wide store is not reachable from here; a thread-local one is the
    widest scope that is safe.

    Not pooled or reference-counted: a thread's store lives as long as the
    thread does, and is closed by the connection's own finalizer when the
    thread's locals are released.

    The store is re-opened if `DB_PATH` has changed since it was created,
    which is what makes the module importable twice in one process -- and
    what lets the tests point it at a temporary database.
    """
    store: Optional[EventStore] = getattr(_THREAD_STATE, "store", None)
    if store is not None:
        if store.path == DB_PATH:
            return store
        store.close()
    store = EventStore(DB_PATH)
    _THREAD_STATE.store = store
    return store


class BadRequest(Exception):
    """A query-string value this endpoint will not guess at."""


@app.errorhandler(BadRequest)
def _bad_request(exc: BadRequest):
    return jsonify({"error": str(exc)}), 400


#: Hard ceiling on how many events one response may carry.
#:
#: There was none. `limit=-1` reached SQLite as `LIMIT -1`, which means no
#: limit at all, so a single request serialized the entire store into one
#: response.
MAX_LIMIT = 1000


def _int_arg(name: str, default: Optional[int] = None,
             minimum: Optional[int] = None,
             maximum: Optional[int] = None) -> Optional[int]:
    """Parse one integer query parameter, or refuse the request.

    It used to swallow `ValueError` and return the default, so
    `min_severity=abc` produced the *unfiltered* rows while looking like a
    filter had been applied -- which `_filters()` calls worse than having no
    filters at all, reached here through the argument parser rather than
    through two endpoints disagreeing.

    `OverflowError` is caught too, because an integer wider than eight bytes
    parses happily in Python and then raises at SQLite's bind, which escaped
    as a 500 with a traceback.
    """
    raw = request.args.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise BadRequest(f"{name!r} must be an integer, got {raw!r}")
    if minimum is not None and value < minimum:
        raise BadRequest(f"{name!r} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise BadRequest(f"{name!r} must be <= {maximum}, got {value}")
    # SQLite binds 8-byte integers. Anything wider is rejected here rather
    # than at bind time, where it became a 500.
    if not (-(2 ** 63) <= value < 2 ** 63):
        raise BadRequest(f"{name!r} is out of range: {value}")
    return value


def _filters() -> dict[str, Any]:
    """Query-string filters, shared by /api/events and /api/stats.

    Both endpoints must honour the same filters or the feed and the charts
    would disagree about what the user is looking at -- which is worse than
    having no filters at all.
    """
    window_minutes = _int_arg("window", minimum=1)
    since_ms = None
    if window_minutes:
        since_ms = int(time.time() * 1000) - window_minutes * 60_000

    return {
        "source": request.args.get("source") or None,
        "attack_class": request.args.get("attack_class") or None,
        "src_ip": request.args.get("src_ip") or None,
        "min_severity": _int_arg("min_severity", minimum=1, maximum=99),
        "alerts_only": request.args.get("alerts_only") == "1",
        "since_ms": since_ms,
    }


@app.route("/")
def index() -> Response:
    """The React UI when it has been built, the single-file page otherwise.

    Falling back rather than erroring is deliberate: the dashboard is the
    first thing a new clone is told to start, and a 404 at the root because
    Node was never installed would read as "the collector is broken". The
    legacy page needs no build step and stays reachable at /legacy either
    way, so there is always something to look at.
    """
    if UI_BUILT:
        return send_from_directory(UI_DIR, "index.html")
    return send_from_directory(app.static_folder, "index.html")


@app.route("/legacy")
def legacy_index() -> Response:
    """The pre-React single-file dashboard, kept reachable."""
    return send_from_directory(app.static_folder, "index.html")


@app.route("/assets/<path:name>")
def ui_asset(name: str) -> Response:
    """Hashed JS/CSS chunks emitted by Vite.

    Vite writes absolute /assets/... URLs into index.html, so these cannot be
    served from Flask's /static prefix without rewriting the build. The route
    is narrow on purpose -- send_from_directory refuses traversal outside the
    directory it is given, and nothing but build output lives here.
    """
    if not UI_BUILT:
        return Response("UI not built", status=404, mimetype="text/plain")
    return send_from_directory(os.path.join(UI_DIR, "assets"), name)


@app.route("/api/events")
def api_events():
    """Filtered event feed, newest first."""
    store = _store()
    events = store.query(
        limit=_int_arg("limit", 100, minimum=1, maximum=MAX_LIMIT) or 100,
        offset=_int_arg("offset", 0, minimum=0) or 0,
        **_filters())
    return jsonify([_summarize(e) for e in events])


@app.route("/api/event/<uid>")
def api_event(uid: str):
    """The full OCSF document for one event.

    The feed shows a summary; this is the drill-down. Returning raw OCSF
    rather than a prettified projection is intentional -- being able to point
    at the actual schema-conformant document is the demo.
    """
    store = _store()
    event = store.get(uid)
    if event is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(event)


@app.route("/api/stats")
def api_stats():
    filters = _filters()
    store = _store()
    stats = store.stats(**filters)
    # Same filters as the feed and the aggregates -- see _build_where().
    # bucket=None means "pick from the span" -- see auto_bucket_seconds().
    bucket = _int_arg("bucket", minimum=1)
    stats["timeline"] = store.timeline(bucket_seconds=bucket, **filters)
    stats["bucket_seconds"] = (
        stats["timeline"][0]["bucket_seconds"] if stats["timeline"] else 60
    )
    return jsonify(stats)


@app.route("/api/correlations")
def api_correlations():
    store = _store()
    return jsonify(store.correlate_by_source_ip(
        window_seconds=_int_arg("window_seconds", 60, minimum=1) or 60
    ))


@app.route("/api/attack-matrix")
def api_attack_matrix():
    """Observed ATT&CK coverage, plus the full taxonomy for empty cells.

    The UI needs both: `observed` says what fired, `taxonomy` says what *could*
    fire. A technique in the taxonomy with no observations is a real finding --
    either the rule set doesn't cover it or nobody has tried it yet.
    """
    store = _store()
    observed = store.attack_matrix()
    return jsonify({
        "observed": observed,
        "taxonomy": [
            {
                "uid": c.uid,
                "label": c.label,
                "technique_uid": c.technique_uid,
                "technique_name": c.technique_name,
                "tactic_uid": c.tactic_uid,
                "tactic_name": c.tactic_name,
                "severity_id": c.severity_id,
            }
            for c in taxonomy.all_classes()
            if c.uid != taxonomy.UNKNOWN_UID
        ],
    })


@app.route("/api/health")
def api_health():
    store = _store()
    return jsonify({
        "sensors": store.sensor_health(stale_after_seconds=STALE_AFTER),
        "recent_errors": store.ops_events(level="ERROR", limit=10),
        "stale_after_seconds": STALE_AFTER,
    })


@app.route("/api/ops")
def api_ops():
    store = _store()
    return jsonify(store.ops_events(
        source=request.args.get("source") or None,
        level=request.args.get("level") or None,
        limit=_int_arg("limit", 50, minimum=1, maximum=MAX_LIMIT) or 50,
    ))


#: Where each sensor's own dashboard lives, if it is running. Surfaced so the
#: unified view can link out to the per-sensor console rather than pretending
#: it is the only one -- the Week 2 decision was to keep all three, and three
#: dashboards nobody can navigate between is not really three dashboards.
SENSOR_DASHBOARDS = {
    "ips": os.environ.get("SOC_IPS_DASHBOARD_URL", "http://127.0.0.1:5000/"),
    "labctl": os.environ.get("SOC_LABCTL_DASHBOARD_URL", "http://127.0.0.1:5000/"),
}


@app.route("/api/filters")
def api_filters():
    store = _store()
    return jsonify({
        "sources": store.distinct_values("source"),
        "attack_classes": store.distinct_values("attack_class"),
        "store_path": DB_PATH,
        "total_events": store.count(),
        "sensor_dashboards": SENSOR_DASHBOARDS,
    })


#: Most events one poll of the stream may deliver.
#:
#: At the ingest rate this project benchmarks -- 39,121 events/sec -- a batch
#: of 200 once per second is not a live feed, it is a 0.5% sample with an
#: unbounded queue behind it. The batch stays bounded, because the browser
#: cannot render 39k rows/sec either; what changed is that the shortfall is
#: now measured and reported instead of accumulating silently.
STREAM_BATCH = int(os.environ.get("SOC_DASHBOARD_STREAM_BATCH", "200"))

#: Backlog at which the stream stops trying to catch up and skips to the head.
#:
#: Without this the cursor only ever advances by STREAM_BATCH per poll, so
#: once ingest outruns delivery the stream falls permanently behind and shows
#: older and older events while claiming to be live. Skipping forward keeps
#: the feed current; the events skipped are reported as `dropped` and are
#: still in the store, where /api/events will fetch them.
STREAM_MAX_BACKLOG = int(os.environ.get("SOC_DASHBOARD_STREAM_BACKLOG", "2000"))

#: Concurrent streams one process will serve.
#:
#: /api/stream is unauthenticated and each open stream holds a thread and a
#: SQLite connection for as long as the tab is open. There was no cap: a
#: handful of forgotten tabs, or one script, exhausted both.
MAX_STREAM_CLIENTS = int(os.environ.get("SOC_DASHBOARD_STREAM_CLIENTS", "8"))

#: Lifetime of one stream, in seconds, after which the server closes it.
#:
#: EventSource reconnects on its own, so this costs the client nothing and
#: bounds how long a thread and a connection can be held by a tab nobody is
#: looking at.
STREAM_SECONDS = float(os.environ.get("SOC_DASHBOARD_STREAM_SECONDS", "3600"))

_stream_lock = threading.Lock()
_stream_clients = 0


@app.route("/api/stream")
def api_stream():
    """Server-sent events: a bounded, self-reporting sample of new events.

    Polls the store's rowid cursor rather than tailing a file, so it picks up
    events from *every* sensor writing to the store -- including ones added
    later -- with no change here. SSE (not WebSockets) because the flow is
    one-directional, runs over plain HTTP, and reconnects automatically.

    It does **not** push every newly ingested event, which is what this
    docstring used to claim. One poll per second delivering STREAM_BATCH
    events caps delivery at 200/sec against a benchmarked ingest rate of
    39,121/sec. The old loop advanced the cursor only to the last row it
    returned, so the gap became a permanent, invisible lag.

    What it guarantees instead, and says on the wire:

      * events are delivered in ingest order, at most STREAM_BATCH per poll;
      * after each poll a `lag` event carries `behind` (events ingested but
        not yet delivered) and `dropped` (events deliberately skipped),
        whenever either is non-zero or has just returned to zero;
      * past STREAM_MAX_BACKLOG the cursor jumps to the head so the feed
        stays current, counting what it skipped;
      * the stream closes itself after STREAM_SECONDS with a `bye`.

    Nothing is lost, only not streamed: /api/events reads the same store.
    """
    global _stream_clients
    poll_interval = float(os.environ.get("SOC_DASHBOARD_POLL", "1.0"))

    with _stream_lock:
        if _stream_clients >= MAX_STREAM_CLIENTS:
            # A refusal the client can act on, rather than a ninth thread.
            return Response(
                json.dumps({"error": "too many concurrent streams",
                            "limit": MAX_STREAM_CLIENTS}),
                status=503,
                mimetype="application/json",
                headers={"Retry-After": "5"},
            )
        _stream_clients += 1

    # Releasing the slot is wired to the response, not only to the
    # generator's `finally`: a generator that is closed before it is ever
    # started does not run `finally`, and a client that disconnects during
    # the headers does exactly that. `call_on_close` fires either way.
    # Both paths call this, so it is idempotent.
    released = threading.Event()

    def _release() -> None:
        global _stream_clients
        if released.is_set():
            return
        released.set()
        with _stream_lock:
            _stream_clients -= 1

    def generate():
        try:
            store = _store()
            cursor = store.max_rowid()
            # Announce the starting cursor and the limits this stream
            # actually operates under, so a reconnecting client can tell a
            # quiet stream from a broken one and knows it is sampled.
            yield "event: hello\ndata: " + json.dumps({
                "cursor": cursor,
                "batch": STREAM_BATCH,
                "max_backlog": STREAM_MAX_BACKLOG,
                "lifetime_seconds": STREAM_SECONDS,
            }) + "\n\n"

            deadline = time.monotonic() + STREAM_SECONDS
            dropped = 0
            reported: Optional[tuple[int, int]] = None

            while time.monotonic() < deadline:
                events, cursor = store.newer_than(cursor, limit=STREAM_BATCH)
                for event in events:
                    yield f"data: {json.dumps(_summarize(event))}\n\n"

                head = store.max_rowid()
                behind = max(head - cursor, 0)
                if behind > STREAM_MAX_BACKLOG:
                    dropped += behind
                    cursor = head
                    behind = 0

                state = (behind, dropped)
                # Emitted on change only, and never as an opening (0, 0):
                # a lag event every second saying "not behind" is noise the
                # client would learn to ignore.
                if state != reported and (behind or dropped or reported is not None):
                    yield "event: lag\ndata: " + json.dumps(
                        {"behind": behind, "dropped": dropped}) + "\n\n"
                    reported = state

                if not events:
                    yield ": keepalive\n\n"
                time.sleep(poll_interval)

            yield "event: bye\ndata: " + json.dumps(
                {"reason": "lifetime", "cursor": cursor, "dropped": dropped}) + "\n\n"
        finally:
            _release()

    response = Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
    response.call_on_close(_release)
    return response


def _summarize(event: dict[str, Any]) -> dict[str, Any]:
    """Flatten an OCSF event to what the feed row needs.

    The browser gets a small flat object rather than the full nested document:
    a 30-event feed of complete OCSF events is a large payload to re-render on
    every update, and the drill-down endpoint serves the full document when
    it's actually wanted.
    """
    attack_class = next(
        (e["value"] for e in event.get("enrichments", []) if e.get("name") == "attack_class"),
        None,
    )
    attacks = event.get("attacks") or (event.get("finding_info") or {}).get("attacks") or []
    http_request = event.get("http_request") or {}

    return {
        "uid": event.get("metadata", {}).get("uid"),
        "time": event.get("time"),
        "source": event.get("metadata", {}).get("log_provider"),
        "class_name": event.get("class_name"),
        "class_uid": event.get("class_uid"),
        "severity": event.get("severity"),
        "severity_id": event.get("severity_id"),
        "src_ip": (event.get("src_endpoint") or {}).get("ip"),
        "dst_port": (event.get("dst_endpoint") or {}).get("port"),
        "method": http_request.get("http_method"),
        "path": (http_request.get("url") or {}).get("path"),
        "status": (event.get("http_response") or {}).get("code"),
        "attack_class": attack_class,
        "technique": (attacks[0].get("technique") or {}).get("uid") if attacks else None,
        "rule": ((event.get("finding_info") or {}).get("analytic") or {}).get("name"),
        "action": event.get("action"),
        "disposition": event.get("disposition"),
        "is_alert": bool(event.get("is_alert")),
        "message": event.get("message"),
    }


def main() -> None:
    print(f"unified SOC dashboard  ->  http://127.0.0.1:{PORT}")
    print(f"store: {DB_PATH}")
    app.run(host="127.0.0.1", port=PORT, debug=False, threaded=True)


if __name__ == "__main__":
    main()
