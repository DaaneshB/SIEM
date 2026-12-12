"""SQLite-backed OCSF event store.

Why SQLite and not OpenSearch: a portfolio project that requires
infrastructure to demonstrate does not get demonstrated. This store hides
behind a small query interface (`query`, `stats`, `correlate_by_source_ip`)
so swapping the backend later is a module replacement, not a rewrite of the
dashboard.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional

_SCHEMA_PATH = Path(__file__).with_name("schema.sql")

DEFAULT_DB_PATH = os.environ.get("SOC_STORE_PATH", "soc_events.db")


def _fallback_uid(event: dict[str, Any]) -> str:
    """An id for an event whose producer did not set one.

    Derived from the event's content. It used to be
    `f"noraw-{time}-{id(event)}"` -- a memory address, so the same event
    mapped twice got two different primary keys and re-ingest duplicated
    everything. Nothing reached it while every producer set metadata.uid;
    the honeypot mapper did not, and the fallback turned a missing field
    into silent duplication rather than an error.

    `id()` is also reused after garbage collection, so two different events
    could collide as readily as one event could split.
    """
    payload = json.dumps(event, sort_keys=True, separators=(",", ":"),
                         default=str)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]
    return f"derived-{digest}"


def _extract(event: dict[str, Any]) -> dict[str, Any]:
    """Project an OCSF event onto the store's indexed columns.

    Kept in one place: every column is derived here and nowhere else, so a
    change to the OCSF layout can't leave one writer populating a column and
    another leaving it null.
    """
    metadata = event.get("metadata", {})
    http_request = event.get("http_request") or {}
    http_response = event.get("http_response") or {}
    finding_info = event.get("finding_info") or {}

    attack_class = None
    for enrichment in event.get("enrichments", []):
        if enrichment.get("name") == "attack_class":
            attack_class = enrichment.get("value")
            break

    attacks = event.get("attacks") or finding_info.get("attacks") or []
    technique_uid = tactic_uid = None
    if attacks:
        technique_uid = (attacks[0].get("technique") or {}).get("uid")
        tactic_uid = (attacks[0].get("tactic") or {}).get("uid")

    src_ip = (event.get("src_endpoint") or {}).get("ip")
    dst_port = (event.get("dst_endpoint") or {}).get("port")

    return {
        "uid": metadata.get("uid") or _fallback_uid(event),
        "time_ms": event["time"],
        "class_uid": event["class_uid"],
        "type_uid": event["type_uid"],
        "activity_id": event["activity_id"],
        "severity_id": event["severity_id"],
        "source": metadata.get("log_provider", "unknown"),
        "src_ip": src_ip,
        "dst_port": dst_port,
        "http_method": http_request.get("http_method"),
        "http_path": (http_request.get("url") or {}).get("path"),
        "http_status": http_response.get("code"),
        "attack_class": attack_class,
        "technique_uid": technique_uid,
        "tactic_uid": tactic_uid,
        "rule_name": (finding_info.get("analytic") or {}).get("name"),
        "action_id": event.get("action_id"),
        "disposition_id": event.get("disposition_id"),
        "is_alert": 1 if event.get("is_alert") else 0,
        "ingested_at_ms": int(time.time() * 1000),
        "ocsf": json.dumps(event, separators=(",", ":")),
    }


_COLUMNS = (
    "uid", "time_ms", "class_uid", "type_uid", "activity_id", "severity_id",
    "source", "src_ip", "dst_port", "http_method", "http_path", "http_status",
    "attack_class", "technique_uid", "tactic_uid", "rule_name", "action_id",
    "disposition_id", "is_alert", "ingested_at_ms", "ocsf",
)

_INSERT = (
    f"INSERT OR IGNORE INTO events ({', '.join(_COLUMNS)}) "
    f"VALUES ({', '.join(':' + c for c in _COLUMNS)})"
)

_OPS_COLUMNS = (
    "uid", "time_ms", "source", "level", "kind", "src_ip",
    "message", "ingested_at_ms", "raw",
)

_OPS_INSERT = (
    f"INSERT OR IGNORE INTO ops_events ({', '.join(_OPS_COLUMNS)}) "
    f"VALUES ({', '.join(':' + c for c in _OPS_COLUMNS)})"
)


class IngestResult(NamedTuple):
    """Outcome of a bulk ingest. See EventStore.insert_many()."""

    inserted: int
    already_present: int
    collisions: int
    read: int


def _build_where(
    *,
    source: Optional[str] = None,
    attack_class: Optional[str] = None,
    src_ip: Optional[str] = None,
    min_severity: Optional[int] = None,
    alerts_only: bool = False,
    since_ms: Optional[int] = None,
    until_ms: Optional[int] = None,
) -> tuple[str, dict[str, Any]]:
    """Build a WHERE clause shared by query(), stats() and timeline().

    One builder, not three, because the feed and the charts have to agree
    about what the user is looking at. The first version of the dashboard had
    stats() accepting only a time window while query() accepted the full
    filter set, so selecting 'labctl, alerts only' filtered the event table
    and left every chart showing unfiltered totals -- with nothing on screen
    admitting it. Silent disagreement between two views of the same data is
    worse than no filtering at all.
    """
    clauses: list[str] = []
    params: dict[str, Any] = {}

    if source:
        clauses.append("source = :source")
        params["source"] = source
    if attack_class:
        clauses.append("attack_class = :attack_class")
        params["attack_class"] = attack_class
    if src_ip:
        clauses.append("src_ip = :src_ip")
        params["src_ip"] = src_ip
    if min_severity is not None:
        clauses.append("severity_id >= :min_severity")
        params["min_severity"] = min_severity
    if alerts_only:
        clauses.append("is_alert = 1")
    if since_ms is not None:
        clauses.append("time_ms >= :since_ms")
        params["since_ms"] = since_ms
    if until_ms is not None:
        clauses.append("time_ms <= :until_ms")
        params["until_ms"] = until_ms

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, params


class EventStore:
    """A queryable store of OCSF events.

    Usable as a context manager. Safe to open from several processes: WAL
    mode is enabled so the ingest CLI can write while the dashboard reads,
    which is exactly the Week 2 topology.
    """

    def __init__(self, path: str = DEFAULT_DB_PATH) -> None:
        self.path = path
        self._conn = sqlite3.connect(path, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
        self._conn.commit()

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    # -- writes ------------------------------------------------------------

    def insert(self, event: dict[str, Any]) -> bool:
        """Insert one event. Returns True if it was new, False if a duplicate."""
        cursor = self._conn.execute(_INSERT, _extract(event))
        self._conn.commit()
        return cursor.rowcount > 0

    def insert_many(self, events: Iterable[dict[str, Any]]) -> "IngestResult":
        """Bulk insert, reporting *why* each skipped event was skipped.

        Two very different things produce a skip, and conflating them hides a
        data-quality problem inside a reassuring number:

          * **re-ingest** -- the uid was already in the store. Expected and
            good; it is what makes backfill idempotent.
          * **collision** -- two events in this same batch share a uid. That
            means the source log could not distinguish them. The NCSA combined
            format has one-second timestamp resolution and no request id, so
            two byte-identical requests in the same second are genuinely
            indistinguishable in the file.

        Reported separately so a collision surfaces as a collision rather than
        masquerading as a duplicate backfill.
        """
        inserted = seen = collisions = 0
        batch_uids: set[str] = set()
        cursor = self._conn.cursor()
        for event in events:
            seen += 1
            row = _extract(event)
            if row["uid"] in batch_uids:
                collisions += 1
            batch_uids.add(row["uid"])
            cursor.execute(_INSERT, row)
            inserted += cursor.rowcount
        self._conn.commit()
        return IngestResult(
            inserted=inserted,
            already_present=seen - inserted - collisions,
            collisions=collisions,
            read=seen,
        )

    # -- reads -------------------------------------------------------------

    def query(
        self,
        *,
        source: Optional[str] = None,
        attack_class: Optional[str] = None,
        src_ip: Optional[str] = None,
        min_severity: Optional[int] = None,
        alerts_only: bool = False,
        since_ms: Optional[int] = None,
        until_ms: Optional[int] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Filtered event query returning full OCSF documents, newest first."""
        where, params = _build_where(
            source=source, attack_class=attack_class, src_ip=src_ip,
            min_severity=min_severity, alerts_only=alerts_only,
            since_ms=since_ms, until_ms=until_ms,
        )
        params.update(limit=limit, offset=offset)
        sql = (
            f"SELECT ocsf FROM events {where} "
            f"ORDER BY time_ms DESC LIMIT :limit OFFSET :offset"
        )
        return [json.loads(row["ocsf"]) for row in self._conn.execute(sql, params)]

    def get(self, uid: str) -> Optional[dict[str, Any]]:
        """Fetch one event by uid, on the primary key.

        Week 2's drill-down scanned the most recent 1000 events and filtered in
        Python -- correct at that scale and wrong by construction: an event
        older than the window was simply unfindable, and the endpoint got
        slower as the store grew. `uid` is the primary key; this is one index
        lookup regardless of store size.
        """
        row = self._conn.execute(
            "SELECT ocsf FROM events WHERE uid = :uid", {"uid": uid}
        ).fetchone()
        return json.loads(row["ocsf"]) if row else None

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()["n"]

    def stats(self, **filters: Any) -> dict[str, Any]:
        """Aggregates the unified dashboard renders in Week 2.

        Computed in SQL rather than by loading events into Python, so the
        numbers stay correct on a store far larger than the 5000-event window
        the current per-project dashboards recompute on every request.
        """
        where, params = _build_where(**filters)

        def group(column: str, null_label: str = "unknown") -> dict[str, int]:
            """Group by a column, giving NULL an explicit, honest label.

            The label matters: a benign HTTP request has no attack class, and
            reporting that as "unknown" would imply a classification failure
            where there was none. "unknown" is a gap to investigate;
            "(benign)" is the expected majority of traffic.
            """
            sql = (
                f"SELECT {column} AS k, COUNT(*) AS n FROM events {where} "
                f"GROUP BY {column} ORDER BY n DESC"
            )
            return {
                (row["k"] if row["k"] is not None else null_label): row["n"]
                for row in self._conn.execute(sql, params)
            }

        totals = self._conn.execute(
            f"SELECT COUNT(*) AS total, "
            f"SUM(is_alert) AS alerts, "
            f"MIN(time_ms) AS first_ms, MAX(time_ms) AS last_ms "
            f"FROM events {where}",
            params,
        ).fetchone()

        top_sources = [
            {"src_ip": row["src_ip"], "events": row["n"], "alerts": row["alerts"]}
            for row in self._conn.execute(
                f"SELECT src_ip, COUNT(*) AS n, SUM(is_alert) AS alerts "
                f"FROM events {where} "
                f"{'AND' if where else 'WHERE'} src_ip IS NOT NULL "
                f"GROUP BY src_ip ORDER BY alerts DESC, n DESC LIMIT 10",
                params,
            )
        ]

        return {
            "total_events": totals["total"] or 0,
            "total_alerts": totals["alerts"] or 0,
            "first_event_ms": totals["first_ms"],
            "last_event_ms": totals["last_ms"],
            "by_source": group("source"),
            "by_attack_class": group("attack_class", "(benign)"),
            "by_technique": group("technique_uid", "(none)"),
            "by_severity": group("severity_id"),
            "by_class": group("class_uid"),
            "top_sources": top_sources,
        }

    #: (span_seconds_upper_bound, bucket_seconds). A 6-second simulator run
    #: bucketed at 60s produced a single bar and a useless chart; a 30-day
    #: window bucketed at 60s produces 43k points and a useless chart. Chosen
    #: to land somewhere near 30-60 buckets across the span either way.
    _BUCKET_LADDER = (
        (60, 1), (600, 10), (3_600, 60), (21_600, 300),
        (86_400, 900), (604_800, 3_600), (2_592_000, 21_600),
    )

    def auto_bucket_seconds(self, **filters: Any) -> int:
        """Pick a bucket size from the actual span of the filtered events."""
        where, params = _build_where(**filters)
        row = self._conn.execute(
            f"SELECT MIN(time_ms) AS lo, MAX(time_ms) AS hi FROM events {where}",
            params,
        ).fetchone()
        if not row or row["lo"] is None:
            return 60
        span = max((row["hi"] - row["lo"]) // 1000, 1)
        for upper, bucket in self._BUCKET_LADDER:
            if span <= upper:
                return bucket
        return 86_400

    def timeline(self, bucket_seconds: Optional[int] = None, **filters: Any) -> list[dict[str, Any]]:
        """Events per time bucket, split total vs alerts.

        Bucketed in SQL rather than in Python. The per-project dashboards each
        loaded up to 5000 events into memory and bucketed them per request;
        that stops being viable the moment the store outgrows the window, and
        it silently truncates rather than erroring.
        """
        if bucket_seconds is None:
            bucket_seconds = self.auto_bucket_seconds(**filters)
        bucket_ms = bucket_seconds * 1000
        where, params = _build_where(**filters)
        params["bucket"] = bucket_ms
        sql = f"""
            SELECT (time_ms / :bucket) * :bucket AS bucket_ms,
                   COUNT(*)      AS total,
                   SUM(is_alert) AS alerts
            FROM events {where}
            GROUP BY bucket_ms ORDER BY bucket_ms
        """
        return [
            {
                "bucket_ms": row["bucket_ms"],
                "bucket_seconds": bucket_seconds,
                "total": row["total"],
                "alerts": row["alerts"] or 0,
            }
            for row in self._conn.execute(sql, params)
        ]

    def newer_than(self, ingest_cursor: int, limit: int = 200) -> tuple[list[dict[str, Any]], int]:
        """Events ingested after a cursor, oldest first, plus the new cursor.

        Ordered by `ingested_at_ms`, not `time_ms`, on purpose: a backfill can
        insert events whose *event* time is old, and the live feed must show
        them as they arrive. Ordering by event time would make backfilled
        history invisible to a running dashboard.
        """
        rows = list(self._conn.execute(
            "SELECT rowid AS rid, ocsf FROM events WHERE rowid > :cursor "
            "ORDER BY rowid LIMIT :limit",
            {"cursor": ingest_cursor, "limit": limit},
        ))
        if not rows:
            return [], ingest_cursor
        return [json.loads(r["ocsf"]) for r in rows], rows[-1]["rid"]

    def max_rowid(self) -> int:
        row = self._conn.execute("SELECT COALESCE(MAX(rowid), 0) AS m FROM events").fetchone()
        return row["m"]

    def distinct_values(self, column: str) -> list[str]:
        """Populate the dashboard's filter dropdowns from what is actually
        present, so a filter can never select an empty result set."""
        if column not in {"source", "attack_class", "technique_uid", "tactic_uid"}:
            raise ValueError(f"not a filterable column: {column}")
        return [
            row[column]
            for row in self._conn.execute(
                f"SELECT DISTINCT {column} FROM events "
                f"WHERE {column} IS NOT NULL ORDER BY {column}"
            )
        ]

    # -- sensor health (ops_events) ---------------------------------------
    #
    # Kept on a separate table and separate methods throughout. Nothing here
    # ever contributes to an event or alert count.

    def insert_ops(self, record: dict[str, Any]) -> bool:
        row = dict(record)
        row["ingested_at_ms"] = int(time.time() * 1000)
        cursor = self._conn.execute(_OPS_INSERT, row)
        self._conn.commit()
        return cursor.rowcount > 0

    def insert_ops_many(self, records: Iterable[dict[str, Any]]) -> "IngestResult":
        inserted = seen = collisions = 0
        batch_uids: set[str] = set()
        now_ms = int(time.time() * 1000)
        cursor = self._conn.cursor()
        for record in records:
            seen += 1
            row = dict(record)
            row["ingested_at_ms"] = now_ms
            if row["uid"] in batch_uids:
                collisions += 1
            batch_uids.add(row["uid"])
            cursor.execute(_OPS_INSERT, row)
            inserted += cursor.rowcount
        self._conn.commit()
        return IngestResult(inserted, seen - inserted - collisions, collisions, seen)

    def ops_events(
        self,
        *,
        source: Optional[str] = None,
        level: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: dict[str, Any] = {"limit": limit}
        if source:
            clauses.append("source = :source")
            params["source"] = source
        if level:
            clauses.append("level = :level")
            params["level"] = level
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM ops_events {where} ORDER BY time_ms DESC LIMIT :limit"
        return [dict(row) for row in self._conn.execute(sql, params)]

    def sensor_health(self, stale_after_seconds: int = 300) -> list[dict[str, Any]]:
        """Per-sensor liveness and error summary.

        `last_seen_ms` deliberately takes the newest of a sensor's detection
        events *and* its operational lines: a healthy IPS on a quiet network
        emits no findings at all, so judging liveness on findings alone would
        report every idle sensor as dead. Conversely a sensor that only emits
        errors is not healthy just because it is talking.
        """
        now_ms = int(time.time() * 1000)
        sensors: dict[str, dict[str, Any]] = {}

        for row in self._conn.execute(
            "SELECT source, MAX(time_ms) AS last_ms, COUNT(*) AS n, "
            "SUM(is_alert) AS alerts FROM events GROUP BY source"
        ):
            sensors[row["source"]] = {
                "sensor": row["source"],
                "last_event_ms": row["last_ms"],
                "events": row["n"],
                "alerts": row["alerts"] or 0,
                "last_ops_ms": None,
                "ops_events": 0,
                "errors": 0,
                "block_failures": 0,
                "packet_drops": 0,
                "restarts": 0,
            }

        for row in self._conn.execute(
            "SELECT source, MAX(time_ms) AS last_ms, COUNT(*) AS n, "
            "SUM(level = 'ERROR') AS errors, "
            "SUM(kind IN ('block_failure', 'block_timeout')) AS block_failures, "
            "SUM(kind = 'packet_drop') AS packet_drops, "
            "SUM(kind = 'startup') AS restarts "
            "FROM ops_events GROUP BY source"
        ):
            entry = sensors.setdefault(
                row["source"],
                {
                    "sensor": row["source"], "last_event_ms": None,
                    "events": 0, "alerts": 0,
                },
            )
            entry.update(
                last_ops_ms=row["last_ms"],
                ops_events=row["n"],
                errors=row["errors"] or 0,
                block_failures=row["block_failures"] or 0,
                packet_drops=row["packet_drops"] or 0,
                restarts=row["restarts"] or 0,
            )

        for entry in sensors.values():
            last_seen = max(
                (t for t in (entry.get("last_event_ms"), entry.get("last_ops_ms")) if t),
                default=None,
            )
            entry["last_seen_ms"] = last_seen
            entry["silent_seconds"] = (
                round((now_ms - last_seen) / 1000) if last_seen else None
            )
            if last_seen is None:
                entry["status"] = "unknown"
            elif (now_ms - last_seen) > stale_after_seconds * 1000:
                entry["status"] = "stale"
            elif entry.get("block_failures") or entry.get("packet_drops"):
                # A sensor dropping packets is not healthy. It is inspecting
                # less traffic than arrives, which is a silent detection gap
                # -- and the one signal it emits for that was previously
                # discarded by both mappers.
                entry["status"] = "degraded"
            else:
                entry["status"] = "healthy"

        return sorted(sensors.values(), key=lambda s: s["sensor"])

    def threshold_candidates(
        self,
        *,
        field: str = "src_ip",
        attack_class: Optional[str] = None,
        source: Optional[str] = None,
    ) -> dict[str, list[int]]:
        """Group timestamps by a column, for sliding-window threshold rules.

        Returns raw timestamps rather than counts because the window slides:
        a bucketed count would miss 7 events at :59 plus 7 at :01, which is 14
        inside one minute and two quiet buckets to a GROUP BY.

        The groupable columns are all indexed, so this stays one indexed scan.
        """
        if field not in {"src_ip", "attack_class", "technique_uid", "source"}:
            raise ValueError(f"not a groupable column: {field}")

        # Correlation findings are excluded from their own inputs.
        #
        # A threshold finding carries the attack class it was derived from, so
        # writing one back into the store put it inside the next evaluation's
        # scope: re-running `soc-sigma thresholds --write` reported 32 events
        # where 31 had happened, and would have climbed on every run. A
        # detection that counts its own output is a feedback loop, and the
        # numbers it reports are simply false.
        clauses = [f"{field} IS NOT NULL", "source != 'correlation'"]
        params: dict[str, Any] = {}
        if attack_class:
            clauses.append("attack_class = :attack_class")
            params["attack_class"] = attack_class
        if source:
            clauses.append("source = :source")
            params["source"] = source

        sql = (
            f"SELECT {field} AS grp, time_ms FROM events "
            f"WHERE {' AND '.join(clauses)} ORDER BY grp, time_ms"
        )
        grouped: dict[str, list[int]] = {}
        for row in self._conn.execute(sql, params):
            grouped.setdefault(row["grp"], []).append(row["time_ms"])
        return grouped

    def attack_matrix(self) -> list[dict[str, Any]]:
        """Tactic -> technique -> count, for the ATT&CK matrix view.

        Built from stored columns rather than the taxonomy so the matrix shows
        what was *actually observed*, not what the rule set could theoretically
        produce. An empty cell means nothing hit it; that is information.
        """
        rows = self._conn.execute(
            "SELECT tactic_uid, technique_uid, attack_class, "
            "COUNT(*) AS n, SUM(is_alert) AS alerts, MAX(severity_id) AS max_sev "
            "FROM events WHERE technique_uid IS NOT NULL "
            "GROUP BY tactic_uid, technique_uid, attack_class ORDER BY n DESC"
        )
        return [dict(row) for row in rows]

    def correlate_by_source_ip(self, window_seconds: int = 60) -> list[dict[str, Any]]:
        """Source IPs seen by *both* sensors inside the same time bucket.

        This is the payoff of the shared taxonomy and the thing neither
        project can do alone: the network sensor and the application log
        independently agreeing on one attacker. Week 3's Sigma rules fire on
        this view.
        """
        bucket = window_seconds * 1000
        sql = """
            SELECT src_ip,
                   time_ms / :bucket           AS bucket,
                   COUNT(DISTINCT source)      AS sensors,
                   COUNT(*)                    AS events,
                   SUM(is_alert)               AS alerts,
                   GROUP_CONCAT(DISTINCT source)       AS sources,
                   GROUP_CONCAT(DISTINCT attack_class) AS attack_classes,
                   MIN(time_ms)                AS first_ms,
                   MAX(time_ms)                AS last_ms
            FROM events
            WHERE src_ip IS NOT NULL
            GROUP BY src_ip, bucket
            HAVING sensors > 1
            ORDER BY alerts DESC, events DESC
        """
        return [
            {
                "src_ip": row["src_ip"],
                "sensors": row["sensors"],
                "sources": (row["sources"] or "").split(","),
                "attack_classes": [c for c in (row["attack_classes"] or "").split(",") if c],
                "events": row["events"],
                "alerts": row["alerts"] or 0,
                "first_ms": row["first_ms"],
                "last_ms": row["last_ms"],
            }
            for row in self._conn.execute(sql, {"bucket": bucket})
        ]
