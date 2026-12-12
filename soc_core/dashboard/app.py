"""Flask app serving the unified SOC dashboard.

    python -m soc_core.dashboard.app      # http://127.0.0.1:5100

Three properties inherited deliberately from the two per-sensor dashboards,
because they were right there:

  * **Read-only.** Every route is a GET that observes the store. There is no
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
"""
from __future__ import annotations

import json
import os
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


def _store() -> EventStore:
    """A fresh connection per request.

    SQLite connections are not safe to share across threads, and Flask is
    threaded here so the SSE stream doesn't block the API. Opening per request
    is cheap for SQLite and removes a whole class of concurrency bug.
    """
    return EventStore(DB_PATH)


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
    with _store() as store:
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
    with _store() as store:
        event = store.get(uid)
    if event is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(event)


@app.route("/api/stats")
def api_stats():
    filters = _filters()
    with _store() as store:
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
    with _store() as store:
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
    with _store() as store:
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
    with _store() as store:
        return jsonify({
            "sensors": store.sensor_health(stale_after_seconds=STALE_AFTER),
            "recent_errors": store.ops_events(level="ERROR", limit=10),
            "stale_after_seconds": STALE_AFTER,
        })


@app.route("/api/ops")
def api_ops():
    with _store() as store:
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
    with _store() as store:
        return jsonify({
            "sources": store.distinct_values("source"),
            "attack_classes": store.distinct_values("attack_class"),
            "store_path": DB_PATH,
            "total_events": store.count(),
            "sensor_dashboards": SENSOR_DASHBOARDS,
        })


@app.route("/api/stream")
def api_stream():
    """Server-sent events: push each newly ingested event.

    Polls the store's rowid cursor rather than tailing a file, so it picks up
    events from *every* sensor writing to the store -- including ones added
    later -- with no change here. SSE (not WebSockets) because the flow is
    one-directional, runs over plain HTTP, and reconnects automatically.
    """
    poll_interval = float(os.environ.get("SOC_DASHBOARD_POLL", "1.0"))

    def generate():
        with _store() as store:
            cursor = store.max_rowid()
            # Announce the starting cursor so a reconnecting client can tell
            # a quiet stream from a broken one.
            yield f"event: hello\ndata: {json.dumps({'cursor': cursor})}\n\n"
            while True:
                events, cursor = store.newer_than(cursor, limit=200)
                for event in events:
                    yield f"data: {json.dumps(_summarize(event))}\n\n"
                if not events:
                    yield ": keepalive\n\n"
                time.sleep(poll_interval)

    return Response(
        generate(),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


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
