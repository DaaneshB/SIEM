"""Flask app serving the unified SOC dashboard.

    python -m soc_core.dashboard.app      # http://127.0.0.1:5100

Three properties are deliberate:

  * **Read-only at the HTTP surface.** Every route is a GET that observes the store. There is no
    endpoint that can start a target, install a firewall rule, or change a
    detection rule. A console that displays live attack payloads must not
    also be a control plane for the things being attacked.
  * **Localhost by default, and never unauthenticated off localhost.** The
    default bind is 127.0.0.1 and needs no token; binding anywhere else
    without `SOC_DASHBOARD_TOKEN` refuses to start. See "Authentication"
    below -- this used to say "localhost only", which was true of the
    default bind and of nothing else.
  * **Server-side aggregation.** The numbers are computed once, in SQL, in one
    auditable place -- not recomputed per client in the browser.

Authentication, and why the default is what it is
-------------------------------------------------

A shared bearer token, not user accounts: there are no users here, no
sessions, and nothing to authorise differently per person. A token is the
whole of what the threat model needs, and anything larger would be unbacked
machinery.

**When it is required follows the bind address, not a flag.** On
`127.0.0.1` a token is optional, because a single-operator homelab gains
nothing from typing a secret to reach a console only its own machine can
open. Bind anywhere else and a token becomes mandatory -- `main()` raises
`InsecureBindError` and the process does not start. A flag someone has to
remember is exactly the control that gets forgotten on the deployment where
it mattered; the bind address cannot be forgotten, because it is the thing
being chosen.

Under a WSGI server we do not see the bind address, so the same rule is
enforced per request instead: with no token configured, a request whose
peer is not a loopback address is refused with 403. That is a weaker check
in the same direction -- it cannot refuse to start, but it will not serve.

What stays open: `/healthz` and `/readyz`. A liveness probe that needs a
credential is a liveness probe a load balancer cannot use, and neither
endpoint discloses event data, store paths or counts.

The token is compared with `hmac.compare_digest`, is never written to a log
line or an error body, and is read from a header only -- never a query
string, which lands in proxy access logs. It is a bearer credential sent in
clear text: it is only a secret if this app sits behind TLS, which it does
not terminate itself. Run it behind a TLS-terminating reverse proxy when it
is reachable off the host.

**What the token does not do, stated plainly.** With one configured, the
browser UI does not work on its own: a page loaded from `/` cannot attach
an Authorization header to its own `fetch` calls without first being given
the token, and `EventSource` cannot send headers at all, so /api/stream is
unreachable from a browser this way. The supported shape for a token
deployment is therefore a reverse proxy that terminates TLS, authenticates
the operator however that proxy does it, and injects the header on the way
through -- or `curl -H` for the API. A browser-facing login would mean
cookies and sessions, which is the machinery this design deliberately does
not have. Nothing here pretends otherwise.

What is new: it reads the *store*, not a log file. That is the whole point.
Tailing a file caps you at one sensor and one format; querying the store means
both sensors, arbitrary filters, and cross-sensor correlation.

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

import hmac
import ipaddress
import json
import logging
import os
import threading
import time
from typing import Any, Optional

from flask import Flask, Response, jsonify, request, send_from_directory

from soc_core import geoip, taxonomy
from soc_core.dashboard.summary import describe
from soc_core.store import EventStore
from soc_core.store.sqlite_store import ALERT_KINDS
from soc_core.store.sqlite_store import SCHEMA_VERSION

DB_PATH = os.environ.get("SOC_STORE_PATH", "soc_events.db")
PORT = int(os.environ.get("SOC_DASHBOARD_PORT", "5100"))
HOST = os.environ.get("SOC_DASHBOARD_HOST", "127.0.0.1")
STALE_AFTER = int(os.environ.get("SOC_SENSOR_STALE_SECONDS", "900"))

#: Shared bearer token, or "" for none. Read once at import; the tests set
#: the module attribute directly rather than the environment.
#:
#: Never interpolated into a log line, a metric, or an error body -- see the
#: module docstring and `_reject`.
AUTH_TOKEN = os.environ.get("SOC_DASHBOARD_TOKEN", "").strip()

log = logging.getLogger(__name__)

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


# --------------------------------------------------------------------------
# Authentication
# --------------------------------------------------------------------------

#: Reachable without a credential, always. A liveness probe that needs a
#: token is a liveness probe a load balancer cannot call, and neither of
#: these returns event data, counts, or the store path.
UNAUTHENTICATED_PATHS = frozenset({"/healthz", "/readyz"})


class InsecureBindError(RuntimeError):
    """A bind address that would expose an unauthenticated listener."""


def is_loopback(host: str) -> bool:
    """Is `host` an address that only this machine can reach?

    `localhost` is accepted by name because that is what people type; every
    other name is treated as non-loopback rather than resolved, since a name
    that resolves to 127.0.0.1 today is a DNS record somebody else may own
    tomorrow. `0.0.0.0` and `::` are explicitly not loopback -- they are the
    wildcard binds this check exists for.
    """
    candidate = (host or "").strip().strip("[]")
    if candidate == "localhost":
        return True
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        return False


def check_bind(host: str, token: str) -> None:
    """Refuse an unauthenticated listener on a reachable address.

    Raises rather than warning, and raises before `app.run`, because the
    failure mode of a warning is a dashboard serving live attack payloads to
    the network while the warning scrolls out of the terminal.
    """
    if not is_loopback(host) and not token:
        raise InsecureBindError(
            f"refusing to bind {host!r} with no SOC_DASHBOARD_TOKEN set: that "
            f"is an unauthenticated listener on a reachable address. Either "
            f"set SOC_DASHBOARD_TOKEN, or bind 127.0.0.1 "
            f"(SOC_DASHBOARD_HOST=127.0.0.1)."
        )


def _presented_token() -> str:
    """The token the client sent, from a header only.

    `Authorization: Bearer <token>` is the standard spelling;
    `X-Auth-Token` is accepted because `curl -H` users reach for it and
    because some proxies strip Authorization. A `?token=` query parameter is
    deliberately *not* accepted: query strings are written to proxy and
    browser-history logs, which is how a shared secret stops being one.
    """
    header = request.headers.get("Authorization", "")
    if header[:7].lower() == "bearer ":
        return header[7:].strip()
    return request.headers.get("X-Auth-Token", "").strip()


def _reject(message: str, status: int, **headers: str) -> Response:
    """A refusal that carries no credential material.

    The body says what is required, never what was presented or expected:
    an error that echoes the token hands it to anything reading the
    response, and an error that echoes the *expected* value is worse.
    """
    response = jsonify({"error": message})
    response.status_code = status
    for name, value in headers.items():
        response.headers[name] = value
    return response


@app.before_request
def _authenticate():
    """Enforce the rule described in the module docstring, per request.

    Returning None lets the request through; returning a response short
    circuits it.
    """
    if request.path in UNAUTHENTICATED_PATHS:
        return None

    token = AUTH_TOKEN
    if not token:
        # No token configured. That is only acceptable while the peer is
        # this machine -- under a WSGI server we never saw the bind address
        # and `check_bind` was never called, so this is where the same rule
        # gets applied.
        peer = request.remote_addr or ""
        if is_loopback(peer):
            return None
        log.warning("refused a non-loopback request with no token configured: "
                    "peer=%s path=%s", peer or "unknown", request.path)
        return _reject(
            "this dashboard has no SOC_DASHBOARD_TOKEN configured and will "
            "only serve loopback clients", 403)

    presented = _presented_token()
    # Constant time: a byte-by-byte `==` leaks the length of the matching
    # prefix through timing, which is enough to recover a token one byte at
    # a time over a few thousand requests.
    # Bytes, not str: compare_digest raises TypeError on a non-ASCII str, so
    # `Authorization: Bearer \xe9` was an unauthenticated 500.
    if presented and hmac.compare_digest(
            presented.encode("utf-8", "surrogateescape"),
            token.encode("utf-8", "surrogateescape")):
        return None
    log.warning("rejected an unauthenticated request: peer=%s path=%s "
                "credential_presented=%s",
                request.remote_addr or "unknown", request.path,
                bool(presented))
    return _reject("authentication required", 401,
                   **{"WWW-Authenticate": 'Bearer realm="soc-dashboard"'})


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


def _window_minutes() -> Optional[int]:
    """The `window` (minutes) the client asked for, if any."""
    return _int_arg("window", minimum=1, maximum=10 * 525_600)  # 10 years


def _since_ms() -> Optional[int]:
    """Start of the `window` the client asked for, if any."""
    minutes = _window_minutes()
    return int(time.time() * 1000) - minutes * 60_000 if minutes else None


def _filters() -> dict[str, Any]:
    """Query-string filters, shared by /api/events and /api/stats.

    Both endpoints must honour the same filters or the feed and the charts
    would disagree about what the user is looking at -- which is worse than
    having no filters at all.

    `since_ms` and `until_ms` name an exact period, both ends included, and
    then `window` does not count.
    """
    since_ms = _int_arg("since_ms", minimum=0)
    kinds = tuple(filter(None, request.args.get("kinds", "").split(",")))
    if not set(kinds) <= set(ALERT_KINDS):
        raise BadRequest(f"'kinds' must be some of {', '.join(ALERT_KINDS)}")
    return {
        "source": request.args.get("source") or None,
        "attack_class": request.args.get("attack_class") or None,
        "src_ip": request.args.get("src_ip") or None,
        "min_severity": _int_arg("min_severity", minimum=1, maximum=99),
        "alerts_only": request.args.get("alerts_only") == "1",
        "since_ms": _since_ms() if since_ms is None else since_ms,
        "until_ms": _int_arg("until_ms", minimum=0),
        "dst_port": _int_arg("dst_port", minimum=0, maximum=65_535),
        "blocks_only": request.args.get("blocks_only") == "1",
        "kinds": kinds,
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
    """Filtered event feed, newest first.

    `X-Newest-Row` says where the store ended. Sent back as `up_to_row` with
    the next `offset`, it keeps events that came in between from moving the
    pages.
    """
    store = _store()
    newest = _int_arg("up_to_row", minimum=0)
    if newest is None:
        newest = store.max_rowid()
    events = store.query(
        up_to_rowid=newest,
        limit=_int_arg("limit", 100, minimum=1, maximum=MAX_LIMIT) or 100,
        offset=_int_arg("offset", 0, minimum=0, maximum=2**31) or 0,
        **_filters())
    response = jsonify([
        {**_summarize(e), "blocked": store.block_line_for(e) is not None} for e in events])
    response.headers["X-Newest-Row"] = str(newest)
    return response


@app.route("/api/event/<uid>")
def api_event(uid: str):
    """The full OCSF document for one event.

    The feed shows a summary; this is the drill-down. Returning raw OCSF
    rather than a prettified projection is intentional -- being able to point
    at the actual schema-conformant document is the demo. With `summary=1` it
    comes with the same event in words, as `{"summary": ..., "event": ...}`.
    """
    store = _store()
    event = store.get(uid)
    if event is None:
        return jsonify({"error": "not found"}), 404
    if request.args.get("summary") != "1":
        return jsonify(event)
    src_ip = (event.get("src_endpoint") or {}).get("ip")
    ips = store.ips_record(src_ip) if src_ip else None
    return jsonify({"summary": describe(event, ips, store.block_line_for(event)),
                    "event": event})


@app.route("/api/addresses")
def api_addresses():
    """Source addresses containing `q`, for the search box. Over everything
    stored: whether an address was ever seen does not depend on the range."""
    text = request.args.get("q", "").strip()
    if not text:
        raise BadRequest("'q' is required")
    return jsonify(_store().find_addresses(text))


@app.route("/api/source")
def api_source():
    """Everything about one address, given as `src_ip`: the attacker page."""
    src_ip = request.args.get("src_ip")
    if not src_ip:
        raise BadRequest("'src_ip' is required")
    store, since_ms = _store(), _since_ms()
    return jsonify({
        "src_ip": src_ip,
        "since_ms": since_ms or 0,
        "place": geoip.place_name(src_ip),
        "stats": store.stats(src_ip=src_ip, since_ms=since_ms),
        "ips": store.ips_record(src_ip),
        **store.source_activity(src_ip, since_ms=since_ms),
    })


@app.route("/api/stats")
def api_stats():
    filters = _filters()
    store = _store()
    stats = store.stats(**filters)
    # Same filters as the feed and the aggregates -- see _build_where().
    # bucket=None means "pick from the span" -- see auto_bucket_seconds().
    bucket = _int_arg("bucket", minimum=1, maximum=86_400 * 366)
    stats["timeline"] = store.timeline(bucket_seconds=bucket, **filters)
    stats["bucket_seconds"] = (
        stats["timeline"][0]["bucket_seconds"] if stats["timeline"] else 60
    )
    return jsonify(stats)


@app.route("/api/overview")
def api_overview():
    """The numbers on the first page. Sensors, countries and the newest
    alerts come from the routes the other pages use."""
    minutes = _window_minutes()
    return jsonify(_store().overview(minutes * 60 if minutes else None))


@app.route("/api/attackers")
def api_attackers():
    """Who caused an alert, the busiest or the most widely seen first.

    `country` is a code that /api/geo gave, of a country or of a kind of
    address that has none. It is answered with its name,
    if any address stored is from there.
    """
    sort = request.args.get("sort") or "sensors"
    if sort not in EventStore.ATTACKER_SORTS:
        raise BadRequest(f"'sort' must be one of {', '.join(EventStore.ATTACKER_SORTS)}")
    store, since_ms, code = _store(), _since_ms(), request.args.get("country")
    name = among = None
    if code:
        def there(**filters: Any) -> list[str]:
            return [src_ip for src_ip, *_ in store.source_totals(**filters)
                    if src_ip and geoip.group_of(src_ip).country_code == code]
        among = there(since_ms=since_ms, alerts_only=True)
        # It keeps its name in a time range with none of its addresses.
        name = next((geoip.group_of(ip).country_name for ip in among or there()), None)
    found = store.attackers(
        since_ms=since_ms, sort=sort, among=among,
        limit=_int_arg("limit", 100, minimum=1, maximum=500) or 100)
    found["country"] = name
    for row in found["attackers"]:
        row["place"] = geoip.place_name(row["src_ip"])
    return jsonify(found)


@app.route("/api/activity")
def api_activity():
    """One sensor over time, given as `source`: the chart on Honeypot."""
    source, minutes = request.args.get("source"), _window_minutes()
    if not source:
        raise BadRequest("'source' is required")
    return jsonify(_store().activity(source, minutes * 60 if minutes else None))


@app.route("/api/geo")
def api_geo():
    """Events and alerts per country, for the map.

    Its own route, not part of /api/overview: it reads every distinct source
    address, and Overview asks for the rest more often.
    """
    return jsonify(geoip.by_country(_store().source_totals(**_filters())))


@app.route("/api/correlations")
def api_correlations():
    store = _store()
    return jsonify(store.correlate_by_source_ip(
        window_seconds=_int_arg("window_seconds", 60, minimum=1, maximum=86_400 * 30) or 60,
        since_ms=_since_ms(),
    ))


@app.route("/api/attack-matrix")
def api_attack_matrix():
    """Observed ATT&CK coverage, plus the full taxonomy for empty cells.

    The UI needs both: `observed` says what fired, `taxonomy` says what *could*
    fire. A technique in the taxonomy with no observations is a real finding --
    either the rule set doesn't cover it or nobody has tried it yet.
    """
    store = _store()
    observed = store.attack_matrix(**_filters())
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
        "sensors": store.sensor_health(stale_after_seconds=STALE_AFTER,
                                       since_ms=_since_ms()),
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


@app.route("/api/filters")
def api_filters():
    store = _store()
    return jsonify({
        "sources": store.distinct_values("source"),
        "attack_classes": store.distinct_values("attack_class"),
        "store_path": DB_PATH,
        "total_events": store.count(),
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
#: Each open stream holds a thread and a SQLite connection for as long as
#: the tab is open. There was no cap: a handful of forgotten tabs, or one
#: script, exhausted both. The cap is not a substitute for the token and is
#: not made redundant by it -- an authenticated operator with eight tabs
#: open reaches it just as surely.
MAX_STREAM_CLIENTS = int(os.environ.get("SOC_DASHBOARD_STREAM_CLIENTS", "8"))

#: Lifetime of one stream, in seconds, after which the server closes it.
#:
#: EventSource reconnects on its own, so this costs the client nothing and
#: bounds how long a thread and a connection can be held by a tab nobody is
#: looking at.
STREAM_SECONDS = float(os.environ.get("SOC_DASHBOARD_STREAM_SECONDS", "3600"))

_stream_lock = threading.Lock()
_stream_clients = 0

#: Events skipped by *every* stream this process has served, since start.
#:
#: Per-stream `dropped` is reported on the wire to the client that was
#: affected; this is the process-wide total, which is what /metrics exposes
#: and what an operator alerts on. Monotonic for the life of the process.
_stream_dropped_total = 0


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
        global _stream_dropped_total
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
                    with _stream_lock:
                        _stream_dropped_total += behind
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


# --------------------------------------------------------------------------
# Operational endpoints: liveness, readiness, metrics
# --------------------------------------------------------------------------

@app.route("/healthz")
def healthz():
    """Liveness: this process is running and can build a response.

    Deliberately touches nothing else -- no store open, no query. Liveness
    answers "should this process be killed and restarted", and the answer to
    that must not depend on a database a restart cannot fix. A liveness
    probe wired to the store turns a thirty-second write lock into a restart
    loop, which is how a brief contention becomes an outage.

    Readiness is the other question and is answered at /readyz.
    """
    return jsonify({
        "status": "ok",
        "detail": "process is running; this check does not touch the store",
        "service": "soc-dashboard",
    })


def _rules_check() -> dict[str, Any]:
    """Whether the Sigma rule set loads, and how many rules it has.

    An install without its rules used to look healthy while every request
    classified as benign. ok is None (not False) without PyYAML: the
    dashboard-only install does not detect anything and is not broken.
    """
    try:
        from soc_core.detect import load_rules
    except ImportError:
        return {"ok": None, "error": "pyyaml not installed"}
    try:
        return {"ok": True, "count": len(load_rules())}
    except Exception as exc:                     # noqa: BLE001 - reported
        return {"ok": False, "error": type(exc).__name__}


@app.route("/readyz")
def readyz():
    """Readiness: this process can actually serve.

    Two checks, both of which have failed in practice:

      * the store opens and answers a query -- a missing file, a permission
        error, or a lock held past the connection timeout all surface here;
      * the schema generation in the file is the one this build understands.
        A store stamped newer than SCHEMA_VERSION is a rollback onto a
        migrated database, and serving queries against it would mean reading
        columns whose meaning has changed.

    503 when not ready, so a load balancer takes the instance out rather
    than sending it traffic. No event data, counts or paths in the body:
    this endpoint is unauthenticated.
    """
    checks: dict[str, Any] = {}

    try:
        store = _store()
        store.count()
        checks["store"] = {"ok": True}
    except Exception as exc:                     # noqa: BLE001 - reported, not raised
        # The class name, not the message: a SQLite error message can carry
        # the store path, and this endpoint is served without a credential.
        checks["store"] = {"ok": False, "error": type(exc).__name__}
        checks["schema"] = {"ok": False, "error": "store unavailable"}
        return jsonify({"status": "not ready", "checks": checks,
                        "detail": "the store could not be queried"}), 503

    found = store.schema_version()
    schema_ok = found == SCHEMA_VERSION
    checks["schema"] = {"ok": schema_ok, "found": found,
                        "expected": SCHEMA_VERSION}
    checks["rules"] = _rules_check()
    ready = schema_ok and checks["rules"]["ok"] is not False

    if ready:
        detail = ("store is reachable and the schema is the generation this "
                  "build understands")
    elif not schema_ok:
        detail = (f"store schema is generation {found}, this build "
                  f"understands {SCHEMA_VERSION}")
    else:
        detail = "no detection rules could be loaded"
    body = {
        "status": "ready" if ready else "not ready",
        "checks": checks,
        "detail": detail,
    }
    return jsonify(body), (200 if ready else 503)


#: Characters that must be escaped inside a Prometheus label value.
#:
#: Checked against the text exposition format as documented at
#: https://prometheus.io/docs/instrumenting/exposition_formats/ and against
#: the OpenMetrics text format: a label value is escaped for backslash,
#: double quote and line feed, and *only* those three. Notably a carriage
#: return is not in the list and is not escaped by the reference
#: implementations either; the sensor names this app labels with contain
#: none of these, but the escape exists so that stays true if they change.
_LABEL_ESCAPES = (("\\", "\\\\"), ('"', '\\"'), ("\n", "\\n"))


def _label(value: Any) -> str:
    text = "" if value is None else str(value)
    for char, replacement in _LABEL_ESCAPES:
        text = text.replace(char, replacement)
    return text


def _metric(out: list[str], name: str, help_text: str, kind: str,
            samples: list[tuple[dict[str, str], Any]]) -> None:
    """One metric family: HELP, TYPE, then its samples.

    HELP and TYPE precede the samples and appear once per family, which is
    what the format requires -- a repeated TYPE line for the same name is a
    parse error in Prometheus, not a warning, so per-sensor metrics are
    emitted as one family with several label sets rather than one family
    each. A family with no samples still gets its HELP and TYPE: that is
    legal, and it keeps a metric from disappearing out of a dashboard when
    a sensor goes quiet.
    """
    out.append(f"# HELP {name} {help_text}")
    out.append(f"# TYPE {name} {kind}")
    for labels, value in samples:
        rendered = ",".join(f'{k}="{_label(v)}"' for k, v in sorted(labels.items()))
        suffix = f"{{{rendered}}}" if rendered else ""
        out.append(f"{name}{suffix} {value}")


def _store_bytes(path: str) -> int:
    """Bytes on disk for the store, including its WAL.

    The WAL counts: under write pressure it is where the growth actually
    shows up, and a disk-space alert that reads only the main file misses
    the file that fills the volume.
    """
    total = 0
    for suffix in ("", "-wal", "-shm"):
        try:
            total += os.path.getsize(path + suffix)
        except OSError:
            pass
    return total


@app.route("/metrics")
def metrics() -> Response:
    """Prometheus text exposition format, hand-rolled.

    Hand-rolled rather than `prometheus_client`: this exposes a dozen
    numbers read out of SQLite on scrape, with no in-process counters to
    register and no multiprocess collector to configure. The format checked
    against is the text exposition format documented at
    https://prometheus.io/docs/instrumenting/exposition_formats/ --
    specifically: one `# HELP` and one `# TYPE` per metric family before its
    samples, `name{label="value"} value` samples, label values escaped for
    backslash / double quote / line feed, a trailing newline at the end of
    the body, and `text/plain; version=0.0.4; charset=utf-8` as the content
    type. Counter names end in `_total`.

    **Label cardinality.** The only label is `sensor`, whose values come
    from the store's `source` column -- the sensor names configured by the
    operator, a handful in this deployment. Nothing attacker-controlled
    is a label value, and `src_ip` in particular is not: the store's whole
    purpose is to accumulate distinct source addresses, and one label per
    address is one time series per address. A scanner sweeping from a /16
    would mint 65,536 series on a metrics backend that keeps every series
    it has ever seen in memory. Per-source-IP breakdowns live in
    /api/stats, which bounds them with LIMIT 10 and is paid for per request
    rather than forever.

    Counters here are derived from store row counts rather than from
    in-process increments, so they are monotonic exactly as long as nobody
    deletes rows; a purge, a replaced database or an upgrade that stops
    counting some rows as alerts (schema version 2) shows up as a counter
    reset, which is a case Prometheus already handles. `_stream_dropped`
    and the client gauge are genuinely per-process and reset on restart.

    Requires the token when one is configured: a scrape of this is an
    inventory of what the sensors have seen.
    """
    out: list[str] = []
    store = _store()
    now_ms = int(time.time() * 1000)

    stats = store.stats()
    _metric(out, "soc_events_ingested_total",
            "Events in the store, all sensors.", "counter",
            [({}, stats["total_events"])])
    _metric(out, "soc_alerts_total",
            "Events in the store flagged as alerts.", "counter",
            [({}, stats["total_alerts"])])

    sensors = store.sensor_health(stale_after_seconds=STALE_AFTER)
    ages: list[tuple[dict[str, str], Any]] = []
    events: list[tuple[dict[str, str], Any]] = []
    alerts: list[tuple[dict[str, str], Any]] = []
    errors: list[tuple[dict[str, str], Any]] = []
    up: list[tuple[dict[str, str], Any]] = []
    for sensor in sensors:
        labels = {"sensor": sensor["sensor"]}
        up.append((labels, int(sensor["status"] not in (
            "down", "stale", "unreachable", "unknown"))))
        last_ms = sensor.get("last_seen_ms")
        if last_ms:
            # Seconds, not milliseconds, and an age rather than a
            # timestamp: alerting on `age > 300` needs no clock arithmetic
            # in the rule, and no agreement between the scraper's clock and
            # ours beyond the one subtraction done here.
            ages.append((labels, round(max(now_ms - last_ms, 0) / 1000.0, 3)))
        events.append((labels, sensor.get("events") or 0))
        alerts.append((labels, sensor.get("alerts") or 0))
        errors.append((labels, sensor.get("errors") or 0))

    _metric(out, "soc_sensor_last_seen_age_seconds",
            "Seconds since this sensor's newest event or operational line, "
            "health checks about it included. Absent for a sensor that has "
            "never reported.", "gauge", ages)
    # The age alone cannot say it: the VPS goes on reporting that a sensor is
    # dead, and each report is a fresh line.
    _metric(out, "soc_sensor_up",
            "1 if /api/health calls this sensor healthy, quiet or degraded; "
            "0 if down, stale, unreachable or unknown.", "gauge", up)
    _metric(out, "soc_sensor_events_total",
            "Events in the store from this sensor.", "counter", events)
    _metric(out, "soc_sensor_alerts_total",
            "Alerts in the store from this sensor.", "counter", alerts)
    _metric(out, "soc_sensor_ops_errors_total",
            "ERROR-level operational records from this sensor.", "counter",
            errors)
    # Not labelled by sensor, and named so: it is one configured threshold
    # for the whole process, exposed so an alert rule can compare an age
    # against the same number the UI uses instead of hardcoding its own. For
    # a sensor the VPS checks, the UI compares the age of the last check, so
    # `soc_sensor_up == 0` is the better alert.
    _metric(out, "soc_sensor_stale_threshold_seconds",
            "Age at which this dashboard calls a sensor stale.", "gauge",
            [({}, STALE_AFTER)])

    _metric(out, "soc_store_size_bytes",
            "Bytes on disk for the store, including its WAL and shared-memory "
            "files.", "gauge", [({}, _store_bytes(DB_PATH))])
    _metric(out, "soc_store_schema_version",
            "Schema generation recorded in the store file.", "gauge",
            [({}, store.schema_version())])
    _metric(out, "soc_build_schema_version",
            "Schema generation this build understands.", "gauge",
            [({}, SCHEMA_VERSION)])

    with _stream_lock:
        clients = _stream_clients
        dropped = _stream_dropped_total
    _metric(out, "soc_stream_clients",
            "Server-sent-event streams currently open.", "gauge",
            [({}, clients)])
    _metric(out, "soc_stream_max_clients",
            "Concurrent streams this process will serve.", "gauge",
            [({}, MAX_STREAM_CLIENTS)])
    _metric(out, "soc_stream_dropped_events_total",
            "Events skipped by the stream to stay current since process "
            "start. Still in the store; not delivered over SSE.", "counter",
            [({}, dropped)])

    return Response("\n".join(out) + "\n",
                    mimetype="text/plain",
                    content_type="text/plain; version=0.0.4; charset=utf-8")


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

    row = {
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
    # The React UI (dashboard-ui/src/lib/api.ts EventRow) reads these names.
    # It was only ever run against a mock that used them, so against a live
    # store every time column rendered "--", the rule column was always
    # empty and the live feed showed no paths. The short names above stay for
    # the legacy page.
    row.update({
        "time_ms": row["time"],
        "technique_uid": row["technique"],
        "rule_name": row["rule"],
        "http_method": row["method"],
        "http_path": row["path"],
        "http_status": row["status"],
    })
    return row


def main() -> None:
    """Run the dashboard on Flask's development server.

    This is the development server, and says so rather than printing
    Werkzeug's warning under a banner implying otherwise. It is the right
    thing for a loopback console on a workstation and the wrong thing for
    anything else; the WSGI entry point for anything else is right here --
    `soc_core.dashboard.app:app` -- for example

        gunicorn -w 1 -b 127.0.0.1:5100 soc_core.dashboard.app:app

    One worker, because each worker holds its own SQLite connections and
    its own stream-client count, so MAX_STREAM_CLIENTS and the stream
    metrics are per worker rather than per service. Threads, not processes,
    are the way to add concurrency here.

    Under any WSGI server the bind address belongs to that server and
    `check_bind` below never sees it, which is why the same rule is also
    enforced per request in `_authenticate`.
    """
    from soc_core import logging as soc_logging

    soc_logging.configure()

    # Before the listener opens, and before anything is printed that would
    # suggest it did.
    check_bind(HOST, AUTH_TOKEN)

    display = "127.0.0.1" if HOST in ("0.0.0.0", "::", "") else HOST
    print(f"unified SOC dashboard  ->  http://{display}:{PORT}")
    print(f"store: {DB_PATH}")
    print(f"bind: {HOST}:{PORT}  auth: "
          + ("token required (Authorization: Bearer ...)" if AUTH_TOKEN
             else "none -- loopback clients only"))
    print("Flask development server: single process, no TLS, not hardened "
          "for exposure. For anything beyond a loopback console run "
          "`gunicorn -w 1 -b 127.0.0.1:5100 soc_core.dashboard.app:app` "
          "behind a TLS-terminating proxy.")
    app.run(host=HOST, port=PORT, debug=False, threaded=True)


if __name__ == "__main__":
    main()
