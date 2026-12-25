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
import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable, NamedTuple, Optional, Sequence, Union

from soc_core import taxonomy
from soc_core.ocsf.constants import DispositionId, Severity

_log = logging.getLogger(__name__)

_SCHEMA_PATH = Path(__file__).with_name("schema.sql")

DEFAULT_DB_PATH = os.environ.get("SOC_STORE_PATH", "soc_events.db")

#: Schema generation recorded in `PRAGMA user_version`. Bump it when
#: schema.sql changes in a way an existing database cannot pick up from
#: `CREATE ... IF NOT EXISTS` alone, and add the catch-up statements to
#: _MIGRATIONS under the new number.
SCHEMA_VERSION = 2

#: version -> statements that bring a database at (version - 1) up to it.
#:
#: Before this there was no versioning at all -- no `user_version`, no
#: migration script -- and the whole strategy was replaying `CREATE TABLE/INDEX IF NOT EXISTS` on every
#: open. That is additive-only: a new *table* or *index* is picked up, and a
#: new *column* on an existing table is silently skipped, because the
#: CREATE TABLE is a no-op once the table exists. So a column added to
#: schema.sql would exist on a fresh database and not on anyone's existing
#: one, with every read of it returning NULL and nothing erroring.
#:
#: An ALTER TABLE therefore belongs here and not in schema.sql. Each entry's
#: statements run only on a database already past the fresh-install path
#: (see _apply_schema), so they are never run against the schema.sql
#: baseline that already contains their effect.
_MIGRATIONS: dict[int, tuple[str, ...]] = {
    # A BLOCK line stopped being an alert: the ALERT line of the same hit
    # already is one, so every block counted twice. Both lines stay.
    2: ("UPDATE events SET is_alert = 0, "
        "ocsf = json_set(ocsf, '$.is_alert', json('false')) "
        "WHERE source = 'ips' AND is_alert = 1 "
        f"AND disposition_id = {int(DispositionId.BLOCKED)} "
        "AND instr(ocsf, '\"raw_data\":') > 0",),
}

#: Names of every table and index schema.sql creates, parsed from the file
#: rather than restated, so the two cannot drift. Used as a cheap presence
#: probe: if one is missing the schema is replayed, which keeps the
#: "an existing store picks up a new index the next time it is opened"
#: property that the index set was shipped with.
def _declared_schema_objects(sql: str) -> frozenset[str]:
    r"""Object names in `sql`, ignoring anything inside a `--` comment.

    Comments are stripped first because the prose in schema.sql discusses
    the very syntax being matched. As the file stands, the sentence
    "additive: CREATE TABLE IF / NOT EXISTS is a no-op" happens to wrap
    across two lines and `\s` does not match the `-` of the comment
    marker, so the regex finds nothing. Rejoin that one line -- a reflow,
    a reworded comment -- and it matches a phantom object named `is`,
    which can never be present, so the probe reports "not current" on
    every open and the full write transaction comes back silently. That is
    the exact cost this probe was built to remove, reintroduced by editing
    a comment.
    """
    uncommented = re.sub(r"--[^\n]*", "", sql)
    return frozenset(
        re.findall(
            r"CREATE\s+(?:UNIQUE\s+)?(?:TABLE|INDEX)\s+IF\s+NOT\s+EXISTS\s+([A-Za-z0-9_]+)",
            uncommented,
            re.IGNORECASE,
        )
    )


_SCHEMA_OBJECTS = _declared_schema_objects(
    _SCHEMA_PATH.read_text(encoding="utf-8"))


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

_UPSERT = (
    f"INSERT INTO events ({', '.join(_COLUMNS)}) "
    f"VALUES ({', '.join(':' + c for c in _COLUMNS)}) "
    f"ON CONFLICT(uid) DO UPDATE SET "
    + ", ".join(f"{c}=excluded.{c}" for c in _COLUMNS
                if c not in ("uid", "ingested_at_ms"))
    + " WHERE events.ocsf IS NOT excluded.ocsf"
)

_OPS_COLUMNS = (
    "uid", "time_ms", "source", "level", "kind", "src_ip",
    "message", "ingested_at_ms", "raw",
)

_OPS_INSERT = (
    f"INSERT OR IGNORE INTO ops_events ({', '.join(_OPS_COLUMNS)}) "
    f"VALUES ({', '.join(':' + c for c in _OPS_COLUMNS)})"
)


#: A working sensor on a public address sees traffic many times a day. This
#: long without any suggests a firewall in front of it.
QUIET_AFTER_MS = 12 * 3600 * 1000


#: Where deploy/cowrie/cowrie.cfg listens.
COWRIE_PORTS = (22, 23, 2323)

#: ipsd writes a status line every ten seconds; only the recent ones matter.
KEEP_HEARTBEATS_MS = 2 * 86_400_000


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
    dst_port: Optional[int] = None,
    blocks_only: bool = False,
    kinds: Sequence[str] = (),
    up_to_rowid: Optional[int] = None,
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
    if dst_port is not None:
        clauses.append("dst_port = :dst_port")
        params["dst_port"] = dst_port
    if blocks_only:
        # The lines that say a block took effect. They are never alerts, and
        # that much the indexes know, so only those few documents are read.
        clauses.append(f"source = 'ips' AND is_alert = 0 AND {_BLOCK_LINE}")
    if kinds:
        names = [f"kind_{i}" for i in range(len(kinds))]
        clauses.append(f"is_alert = 1 AND {_ALERT_KIND} IN ({', '.join(':' + n for n in names)})")
        params.update(zip(names, kinds))
    if up_to_rowid is not None:
        clauses.append("rowid <= :up_to_rowid")
        params["up_to_rowid"] = up_to_rowid

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return where, params


#: What an alert counts as. Each is one of the three, so they add up.
ALERT_KINDS = ("high", "other", "scans")
_ALERT_KIND = (
    f"CASE WHEN severity_id >= {int(Severity.HIGH)} THEN 'high' WHEN attack_class IN ("
    + ", ".join(f"'{uid}'" for uid in sorted(taxonomy.ROUTINE_SCANS))
    + ") THEN 'scans' ELSE 'other' END")

_HIGH_ALERT = f"(is_alert AND severity_id >= {int(Severity.HIGH)})"

#: A block that took effect. The IPS writes a BLOCK line once the firewall has
#: accepted the rule. The same detection pushed to the collector is stored as
#: blocked too, but is sent before that; it has no log line in it.
_BLOCK_LINE = (f"disposition_id = {int(DispositionId.BLOCKED)} "
               "AND instr(ocsf, '\"raw_data\":') > 0")


def _events(filters: dict[str, Any]) -> str:
    """The FROM operand for an aggregate under `filters`.

    With a filter the planner picks an index on the filter alone and then
    reads the table, 887-byte document and all, for every other column: 8 s
    for one sensor's stats at 500,000 events, against 1.8 s with this index.
    (A filter that matches almost nothing pays for it: 0.3 s, was none.)
    Not for one address, which has few rows and its own index, and not
    without a filter, where the smaller indexes are quicker.
    """
    active = {name for name, value in filters.items()
              if value is not None and value is not False and value != ()}
    if not active or "src_ip" in active:
        return "events"
    return "events INDEXED BY idx_events_facets"


class SchemaVersionError(RuntimeError):
    """The database was written by a newer build than this one."""


class EventStore:
    """A queryable store of OCSF events.

    Usable as a context manager. Safe to open from several processes: WAL
    mode is enabled so the ingest CLI can write while the dashboard reads,
    which is exactly the Week 2 topology.
    """

    def __init__(self, path: str = DEFAULT_DB_PATH,
                 apply_schema: bool = True) -> None:
        """Open the store.

        Args:
            apply_schema: when False the schema is never written, not even
                if it is missing or out of date. For a consumer that only
                reads and must not take a write lock -- the schema is then
                somebody else's job and a missing table surfaces as the
                query failing, which is honest. With the default, True, the
                schema is still only written when the probe below says it
                has to be.

        Opening used to replay the whole of schema.sql inside a write
        transaction every single time, measured at 2.53 ms against 0.013 ms
        for a bare `sqlite3.connect`, and under WAL that write serialises
        against the ingest writer. Now the common case is two PRAGMA reads
        and one small SELECT on `sqlite_master`; the replay happens when the
        probe finds a version mismatch or a missing object.
        """
        self.path = path
        self._conn = sqlite3.connect(path, timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self.schema_applied = False
        if apply_schema and not self._schema_is_current():
            self._apply_schema()
            self.schema_applied = True

    # -- schema ------------------------------------------------------------

    def schema_version(self) -> int:
        """The generation recorded in the file. 0 means never stamped."""
        return int(self._conn.execute("PRAGMA user_version").fetchone()[0])

    def _schema_objects_present(self) -> frozenset[str]:
        return frozenset(
            row[0] for row in self._conn.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%'"
            )
        )

    def _schema_is_current(self) -> bool:
        """Two reads, no transaction: is there anything to write?

        Both halves are needed. `user_version` alone would stop an existing
        database from picking up a newly added index, which is exactly how
        the dashboard index set reached deployed stores. The object probe
        alone cannot see a change that does not add an object -- a new
        column on an existing table -- which is what the version number is
        for.
        """
        found = self.schema_version()
        if found > SCHEMA_VERSION:
            # A store written by a newer build. Treating this as "needs
            # writing" stamped it *backwards* and logged the downgrade as
            # an upgrade: harmless while _MIGRATIONS is empty, and exactly
            # the corruption versioning exists to prevent the moment it is
            # not -- the old binary re-stamps to 1, the new one then re-runs
            # migrations 2..N against an already-migrated database.
            raise SchemaVersionError(
                f"{self.path} was written by a newer version of this "
                f"software (schema version {found}, this build understands "
                f"{SCHEMA_VERSION}). Refusing to touch it: writing would "
                f"stamp it backwards and the next upgrade would re-run "
                f"migrations that have already been applied.")
        if found != SCHEMA_VERSION:
            return False
        return _SCHEMA_OBJECTS <= self._schema_objects_present()

    def _apply_schema(self) -> None:
        """Write the schema and stamp the version.

        A database with no `events` table is a fresh install: schema.sql is
        the current baseline, so it is created and stamped straight at
        SCHEMA_VERSION with no migration run -- running an ALTER TABLE that
        adds a column schema.sql already contains would fail.

        Anything else is an upgrade. An unversioned database (user_version
        0, which is every store written before this existed) is treated as
        version 1, because that is precisely what it is: the schema.sql
        baseline as of the generation where versioning was introduced,
        replayed additively on every open. So it is stamped 1 and only
        migrations above 1 apply to it.
        """
        existing = self._schema_objects_present()
        fresh = "events" not in existing
        from_version = SCHEMA_VERSION if fresh else (self.schema_version() or 1)

        self._conn.executescript(_SCHEMA_PATH.read_text(encoding="utf-8"))
        for version in sorted(_MIGRATIONS):
            if version > from_version:
                for statement in _MIGRATIONS[version]:
                    self._conn.execute(statement)
        self._conn.execute(f"PRAGMA user_version = {int(SCHEMA_VERSION)}")
        self._conn.commit()
        if not fresh and from_version != SCHEMA_VERSION:
            _log.info("store %s upgraded from schema version %s to %s",
                      self.path, from_version, SCHEMA_VERSION)

    # -- lifecycle ---------------------------------------------------------

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._conn.close()

    def used_bytes(self) -> int:
        """Bytes of the file that hold data. Space freed by `prune` stays in
        the file and is used again, so it does not count."""
        def pragma(name: str) -> int:
            return int(self._conn.execute(f"PRAGMA {name}").fetchone()[0])
        return (pragma("page_count") - pragma("freelist_count")) * pragma("page_size")

    def sync_every_commit(self) -> None:
        """Make each commit survive a power cut, not only a crash. For a
        writer that records elsewhere how far it has got."""
        self._conn.execute("PRAGMA synchronous=FULL")

    # -- writes ------------------------------------------------------------

    def insert(self, event: dict[str, Any]) -> bool:
        """Insert one event. Returns True if it was new, False if a duplicate."""
        cursor = self._conn.execute(_INSERT, _extract(event))
        self._conn.commit()
        return cursor.rowcount > 0

    def upsert(self, event: dict[str, Any]) -> str:
        """Insert, or replace an existing event with the same uid.

        Only for findings this system derives and revises -- a threshold
        breach still growing between runs. Raw sensor events are immutable
        and go through `insert`. Returns "inserted", "updated" or "unchanged".
        """
        row = _extract(event)
        existed = self._conn.execute(
            "SELECT 1 FROM events WHERE uid = ?", (row["uid"],)).fetchone()
        cursor = self._conn.execute(_UPSERT, row)
        self._conn.commit()
        if not existed:
            return "inserted"
        return "updated" if cursor.rowcount > 0 else "unchanged"

    def upsert_many(self, events: Iterable[dict[str, Any]]) -> int:
        """`upsert` for a batch, in one transaction. Returns how many were new."""
        new = 0
        cursor = self._conn.cursor()
        for event in events:
            row = _extract(event)
            new += cursor.execute("SELECT 1 FROM events WHERE uid = ?",
                                  (row["uid"],)).fetchone() is None
            cursor.execute(_UPSERT, row)
        self._conn.commit()
        return new

    def prune(self, before_ms: int) -> int:
        """Delete everything older than `before_ms`. Returns the row count."""
        removed = 0
        for table in ("events", "ops_events"):
            removed += self._conn.execute(
                f"DELETE FROM {table} WHERE time_ms < ?", (before_ms,)).rowcount
        self._conn.execute(
            "DELETE FROM ops_events WHERE kind IN ('heartbeat', 'info', 'health') AND time_ms < ?",
            (int(time.time() * 1000) - KEEP_HEARTBEATS_MS,))
        self._conn.commit()
        return removed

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

    # -- query planner statistics -----------------------------------------

    def analyze(self) -> None:
        """Rebuild query planner statistics (`sqlite_stat1`) for this store.

        Not called from anywhere in the platform, and that is a measured
        decision rather than an oversight -- there is one number below for
        every claim here.

        The problem it was reached for is real: with no statistics the
        planner declined the covering index the schema is built around.
        Measured at 50,000 events, for the query behind the shipping
        brute_force threshold rule, ANALYZE moved it from
        `idx_events_attack_time` plus `USE TEMP B-TREE FOR ORDER BY` at
        7.06 ms to `COVERING INDEX idx_events_correlate` at 3.12 ms (best
        of 7).

        But statistics are global, and the same run made two *filtered*
        dashboard aggregates worse, because the planner started preferring
        a full scan of a narrow grouping index over a selective search plus
        a sort -- and that scan is not covering, so it reads the 887-byte
        document:

            stats(attack_class=...) by_source   4.79 ms -> 20.04 ms
            stats(attack_class=...) by_class    4.45 ms ->  9.31 ms
            whole filtered stats()             28.86 ms -> 40.15 ms
            dashboard refresh set             104.74 ms -> 117.70 ms

        So ANALYZE was a net loss, and the threshold query got its covering
        plan a different way: an explicit `INDEXED BY` in
        threshold_candidates, which affects that one query and nothing
        else. It is kept as a method because an operator with a different
        store shape may want to try it, and because the measurement above
        should be reproducible rather than taken on trust. ANALYZE itself
        measured 64 ms on that store.
        """
        self._conn.execute("ANALYZE")
        self._conn.commit()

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
        dst_port: Optional[int] = None,
        blocks_only: bool = False,
        kinds: Sequence[str] = (),
        up_to_rowid: Optional[int] = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Filtered event query returning full OCSF documents, newest first.

        `up_to_rowid`, from `max_rowid()`, leaves out what was stored since:
        without it an offset runs over a list that moves.
        """
        where, params = _build_where(
            source=source, attack_class=attack_class, src_ip=src_ip,
            min_severity=min_severity, alerts_only=alerts_only,
            since_ms=since_ms, until_ms=until_ms, dst_port=dst_port,
            blocks_only=blocks_only, kinds=kinds, up_to_rowid=up_to_rowid,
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
        events = _events(filters)

        def group(column: str, null_label: str = "unknown") -> dict[str, int]:
            """Group by a column, giving NULL an explicit, honest label.

            The label matters: a benign HTTP request has no attack class, and
            reporting that as "unknown" would imply a classification failure
            where there was none. "unknown" is a gap to investigate;
            "(benign)" is the expected majority of traffic.
            """
            sql = (
                f"SELECT {column} AS k, COUNT(*) AS n FROM {events} {where} "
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
            f"FROM {events} {where}",
            params,
        ).fetchone()

        # The + keeps the planner off the index on is_alert, which holds
        # neither of the other two columns.
        kinds = {row["kind"]: row["n"] for row in self._conn.execute(
            f"SELECT {_ALERT_KIND} AS kind, COUNT(*) AS n FROM {events} {where} "
            f"{'AND' if where else 'WHERE'} +is_alert = 1 GROUP BY kind", params)}

        # COUNT(*) OVER () is the number of groups before the LIMIT, so the
        # number of addresses. COUNT(DISTINCT src_ip) in the totals above
        # cost that query its covering index.
        source_rows = self._conn.execute(
            f"SELECT src_ip, COUNT(*) AS n, SUM(is_alert) AS alerts, "
            f"COUNT(*) OVER () AS sources "
            f"FROM {events} {where} "
            f"{'AND' if where else 'WHERE'} src_ip IS NOT NULL "
            f"GROUP BY src_ip ORDER BY alerts DESC, n DESC LIMIT 10",
            params,
        ).fetchall()
        top_sources = [
            {"src_ip": row["src_ip"], "events": row["n"], "alerts": row["alerts"]}
            for row in source_rows
        ]

        # Grouped without the query string: a scanner that varies `?id=` would
        # otherwise fill every slot with copies of one path. Method "-" is a
        # request line that did not parse, so its "path" is not one.
        #
        # No index covers http_path, so this reads the table: 0.2 to 0.3 s at
        # 500,000 events, up to 0.8 s with a wide time filter. An index helped
        # only the unfiltered case and would slow every insert.
        top_paths = [
            {"path": row["path"], "requests": row["n"], "alerts": row["alerts"]}
            for row in self._conn.execute(
                f"SELECT CASE WHEN instr(http_path, '?') > 0 "
                f"THEN substr(http_path, 1, instr(http_path, '?') - 1) "
                f"ELSE http_path END AS path, "
                f"COUNT(*) AS n, SUM(is_alert) AS alerts "
                f"FROM events {where} "
                f"{'AND' if where else 'WHERE'} http_path IS NOT NULL AND http_method IS NOT '-' "
                f"GROUP BY path HAVING path <> '' "
                f"ORDER BY n DESC, path LIMIT 10",
                params,
            )
        ]

        # Bounded: a port scan against the IPS can touch every port there is.
        top_ports = [
            {"port": row["dst_port"], "events": row["n"], "alerts": row["alerts"]}
            for row in self._conn.execute(
                f"SELECT dst_port, COUNT(*) AS n, SUM(is_alert) AS alerts "
                f"FROM {events} {where} "
                f"{'AND' if where else 'WHERE'} dst_port IS NOT NULL "
                f"GROUP BY dst_port ORDER BY n DESC, dst_port LIMIT 10",
                params,
            )
        ]

        return {
            "total_events": totals["total"] or 0,
            "total_alerts": totals["alerts"] or 0,
            "alert_counts": {k: kinds.get(k, 0) for k in ALERT_KINDS},
            # Not len(top_sources), which stops at its LIMIT.
            "unique_sources": source_rows[0]["sources"] if source_rows else 0,
            "first_event_ms": totals["first_ms"],
            "last_event_ms": totals["last_ms"],
            "by_source": group("source"),
            "by_attack_class": group("attack_class", "(benign)"),
            "by_technique": group("technique_uid", "(none)"),
            "by_severity": group("severity_id"),
            "by_class": group("class_uid"),
            "top_sources": top_sources,
            "top_paths": top_paths,
            "top_ports": top_ports,
        }

    def source_totals(self, **filters: Any) -> list[tuple[Optional[str], int, int, int]]:
        """(address, events, alerts, high alerts) for every source address,
        unlimited.

        Events with no address are one row with None, so the totals add up
        to the event count.
        """
        where, params = _build_where(**filters)
        # Without a filter too: the planner took an index that has no
        # severity, and read every document for it.
        events = _events(filters) if filters.get("src_ip") else "events INDEXED BY idx_events_facets"
        return [
            (row["src_ip"], row["n"], row["alerts"], row["high"])
            for row in self._conn.execute(
                f"SELECT src_ip, COUNT(*) AS n, SUM(is_alert) AS alerts, "
                f"SUM({_HIGH_ALERT}) AS high "
                f"FROM {events} {where} GROUP BY src_ip",
                params,
            )
        ]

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
            f"SELECT MIN(time_ms) AS lo, MAX(time_ms) AS hi FROM {_events(filters)} {where}",
            params,
        ).fetchone()
        if not row or row["lo"] is None:
            return 60
        return self._bucket_for((row["hi"] - row["lo"]) // 1000)

    def _bucket_for(self, span: int) -> int:
        return next((b for upper, b in self._BUCKET_LADDER if span <= upper), 86_400)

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
            FROM {_events(filters)} {where}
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

    #: The most bars the attack chart gets. Only "all time" can need this.
    MAX_CHART_BUCKETS = 200

    #: Which of the `_bars` an event is in. One from a sensor whose clock is
    #: ahead goes in the last.
    _BAR = "(MIN(time_ms, :now) - :start) / :bucket"

    def _bars(self, window_seconds: Optional[int], now_ms: int,
              first_ms: int) -> tuple[dict[str, int], list[dict[str, Any]]]:
        """The bars of a chart from `window_seconds` ago, or else from
        `first_ms`, until now, and the parameters that `_BAR` needs.

        Every bar, the empty ones too: a gap is a quiet hour, not a missing
        one.
        """
        since_ms = first_ms if window_seconds is None else now_ms - window_seconds * 1000
        span = (now_ms - since_ms) // 1000
        bucket_ms = 1000 * max(self._bucket_for(span), span // self.MAX_CHART_BUCKETS)
        start = since_ms // bucket_ms * bucket_ms
        return ({"since": since_ms, "now": now_ms, "start": start, "bucket": bucket_ms},
                [{"bucket_ms": at} for at in range(start, max(now_ms, start) + 1, bucket_ms)])

    def activity(self, source: str, window_seconds: Optional[int] = None,
                 now_ms: Optional[int] = None) -> dict[str, Any]:
        """One sensor's events over time, and how many of them were alerts of
        each kind. `window_seconds` back from now, or everything it sent."""
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        first_ms = self._conn.execute(
            "SELECT MIN(time_ms) FROM events WHERE source = ?", (source,)).fetchone()[0]
        first_ms = now_ms if first_ms is None else min(first_ms, now_ms)
        params, bars = self._bars(window_seconds, now_ms, first_ms)
        for row in bars:
            row.update(events=0, **dict.fromkeys(ALERT_KINDS, 0))
        for row in self._conn.execute(
            f"SELECT {self._BAR} AS bar, CASE WHEN is_alert THEN {_ALERT_KIND} END AS kind, "
            f"COUNT(*) AS n FROM events INDEXED BY idx_events_facets "
            f"WHERE time_ms >= :since AND source = :source GROUP BY bar, kind",
            {**params, "source": source},
        ):
            bars[row["bar"]]["events"] += row["n"]
            if row["kind"]:
                bars[row["bar"]][row["kind"]] += row["n"]
        return {"since_ms": params["since"], "bucket_seconds": params["bucket"] // 1000,
                "timeline": bars}

    def overview(self, window_seconds: Optional[int] = None,
                 now_ms: Optional[int] = None) -> dict[str, Any]:
        """What needs attention now: alerts by kind over time and against the
        period before, what the IPS did, who is attacking and who is new.

        `window_seconds` back from now, or everything. `previous` is None when
        the store does not reach back over the whole period before, or has
        nothing at all from it, which means nothing was collected. And
        `new_sources` when it holds nothing older than the window: everybody
        would be new.
        """
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        first_ms = self._conn.execute("SELECT MIN(time_ms) FROM events").fetchone()[0]
        # Nothing stored, or nothing but events from a clock that is ahead.
        first_ms = now_ms if first_ms is None else min(first_ms, now_ms)
        params, bars = self._bars(window_seconds, now_ms, first_ms)
        since_ms, bar = params["since"], self._BAR
        for row in bars:
            row.update({**dict.fromkeys(ALERT_KINDS, 0), "ips_detected": 0, "ips_blocked": 0})
        events = "events INDEXED BY idx_events_facets"
        counts = {"events": 0, **dict.fromkeys(ALERT_KINDS, 0)}
        for row in self._conn.execute(
            f"SELECT {bar} AS bar, CASE WHEN is_alert THEN {_ALERT_KIND} END AS kind, "
            f"COUNT(*) AS n FROM {events} WHERE time_ms >= :since GROUP BY bar, kind",
            params,
        ):
            counts["events"] += row["n"]
            if row["kind"]:
                counts[row["kind"]] += row["n"]
                bars[row["bar"]][row["kind"]] += row["n"]

        previous = None
        before = {"before": since_ms - (window_seconds or 0) * 1000, "since": since_ms}
        if first_ms <= before["before"] and self._conn.execute(
                "SELECT 1 FROM events WHERE time_ms >= :before AND time_ms < :since "
                "LIMIT 1", before).fetchone():
            previous = dict.fromkeys(ALERT_KINDS, 0)
            previous.update((row["kind"], row["n"]) for row in self._conn.execute(
                f"SELECT {_ALERT_KIND} AS kind, COUNT(*) AS n FROM {events} "
                f"WHERE time_ms >= :before AND time_ms < :since AND is_alert = 1 "
                f"GROUP BY kind", before))

        blocked = f"({_BLOCK_LINE})"
        ips = {"detected": 0, "blocked": 0}
        for row in self._conn.execute(
            f"SELECT {bar} AS bar, SUM({blocked}) AS blocked, "
            f"SUM(is_alert) AS detected "
            f"FROM events INDEXED BY idx_events_source_time "
            f"WHERE source = 'ips' AND time_ms >= :since GROUP BY bar", params,
        ):
            for what in ("detected", "blocked"):
                bars[row["bar"]][f"ips_{what}"] = row[what]
                ips[what] += row[what]
        ips["addresses_blocked"] = self._conn.execute(
            f"SELECT COUNT(DISTINCT src_ip) FROM events INDEXED BY idx_events_source_time "
            f"WHERE source = 'ips' AND time_ms >= :since AND {blocked}",
            params).fetchone()[0]
        ips["failed"] = self._conn.execute(
            "SELECT COUNT(*) FROM ops_events WHERE source = 'ips' AND time_ms >= :since "
            "AND kind IN ('block_failure', 'block_timeout')",
            {"since": since_ms if window_seconds else 0}).fetchone()[0]

        def sources(rest: str) -> list[dict[str, Any]]:
            return [dict(row) for row in self._conn.execute(
                f"SELECT src_ip, COUNT(*) AS events, SUM(is_alert) AS alerts, "
                f"SUM({_HIGH_ALERT}) AS high, "
                f"MIN(time_ms) AS first_ms, COUNT(*) OVER () AS total "
                f"FROM events AS e INDEXED BY idx_events_facets "
                f"WHERE time_ms >= :since AND src_ip IS NOT NULL {rest} "
                f"ORDER BY high DESC, alerts DESC, events DESC, src_ip LIMIT 10", params)]

        new = None if first_ms >= since_ms else sources(
            "AND NOT EXISTS (SELECT 1 FROM events AS old "
            "WHERE old.src_ip = e.src_ip AND old.time_ms < :since) GROUP BY src_ip")
        return {"since_ms": since_ms, "counts": counts, "previous": previous, "ips": ips,
                "bucket_seconds": params["bucket"] // 1000, "timeline": bars,
                "top_sources": sources("GROUP BY src_ip HAVING SUM(is_alert) > 0"),
                "new_sources": new}

    def source_activity(self, src_ip: str,
                        since_ms: Optional[int] = None) -> dict[str, Any]:
        """One address: when it was first and last seen, and a timeline for
        each sensor that saw it.

        The sensors share one bucket size, so their timelines line up. First
        and last seen are over the whole store, whatever `since_ms` is.
        """
        seen = self._conn.execute(
            "SELECT MIN(time_ms) AS first_ms, MAX(time_ms) AS last_ms "
            "FROM events WHERE src_ip = ?", (src_ip,)).fetchone()
        filters = {"src_ip": src_ip, "since_ms": since_ms}
        seconds = self.auto_bucket_seconds(**filters)
        where, params = _build_where(**filters)
        sensors: dict[str, dict[str, Any]] = {}
        for row in self._conn.execute(
            f"SELECT source, (time_ms / :bucket) * :bucket AS bucket_ms, "
            f"COUNT(*) AS n, SUM(is_alert) AS alerts, "
            f"SUM({_HIGH_ALERT}) AS high, "
            f"SUM(is_alert AND {_ALERT_KIND} = 'scans') AS scans, "
            f"SUM(CASE WHEN source = 'ips' AND {_BLOCK_LINE} THEN 1 ELSE 0 END) AS blocked "
            f"FROM events {where} GROUP BY source, bucket_ms ORDER BY source, bucket_ms",
            {**params, "bucket": seconds * 1000},
        ):
            sensor = sensors.setdefault(row["source"], {
                "sensor": row["source"], "events": 0, "alerts": 0, "high": 0,
                "scans": 0, "blocked": 0, "timeline": []})
            bucket = {"events": row["n"], "alerts": row["alerts"], "high": row["high"],
                      "scans": row["scans"], "blocked": row["blocked"]}
            for key, n in bucket.items():
                sensor[key] += n
            sensor["timeline"].append({"bucket_ms": row["bucket_ms"], **bucket})
        return {"first_ms": seen["first_ms"], "last_ms": seen["last_ms"],
                "bucket_seconds": seconds, "sensors": list(sensors.values())}

    #: What `attackers` can be sorted by. Each ends in the address, so that two
    #: calls agree on the order.
    ATTACKER_SORTS = {
        "sensors": "sensors DESC, high DESC, alerts DESC, last_ms DESC, src_ip",
        "high": "high DESC, alerts DESC, last_ms DESC, src_ip",
        "last": "last_ms DESC, src_ip",
    }
    #: Bars in the small chart beside each address.
    ACTIVITY_BARS = 24

    def attackers(self, since_ms: Optional[int] = None, sort: str = "sensors",
                  limit: int = 100, now_ms: Optional[int] = None,
                  among: Optional[Iterable[str]] = None) -> dict[str, Any]:
        """The addresses that caused an alert, and what each did over time.
        Only those in `among`, if it is given.

        `total` is how many there are, `several` how many of them more than
        one sensor saw. A finding of the threshold rules counts as an alert,
        as on every page, but the rules are not a sensor. `last_block_ms` is
        over the whole store, whatever `since_ms` is.
        """
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        if since_ms is None:
            since_ms = self._conn.execute("SELECT MIN(time_ms) FROM events").fetchone()[0]
        start = now_ms if since_ms is None else min(since_ms, now_ms)
        bar_ms = max(1, -(-(now_ms + 1 - start) // self.ACTIVITY_BARS))
        result: dict[str, Any] = {"total": 0, "several": 0, "start_ms": start,
                                  "bar_ms": bar_ms, "attackers": []}
        params = {"since": start, "limit": limit}
        scope = "events INDEXED BY idx_events_facets WHERE time_ms >= :since"
        if among is not None:
            # One parameter, however many addresses there are.
            params["among"] = json.dumps(list(among))
            scope += " AND src_ip IN (SELECT value FROM json_each(:among))"
        high = _HIGH_ALERT
        sensor = "NULLIF(source, 'correlation')"
        rows: dict[str, dict[str, Any]] = {}
        for row in self._conn.execute(
            f"SELECT src_ip, COUNT(DISTINCT {sensor}) AS sensors, "
            f"GROUP_CONCAT(DISTINCT {sensor}) AS sources, COUNT(*) AS events, "
            f"SUM(is_alert) AS alerts, SUM({high}) AS high, MAX(time_ms) AS last_ms, "
            f"COUNT(*) OVER () AS total, "
            f"SUM(COUNT(DISTINCT {sensor}) > 1) OVER () AS several "
            f"FROM {scope} AND src_ip IS NOT NULL "
            f"GROUP BY src_ip HAVING SUM(is_alert) > 0 "
            f"ORDER BY {self.ATTACKER_SORTS[sort]} LIMIT :limit", params,
        ):
            result["total"], result["several"] = row["total"], row["several"]
            rows[row["src_ip"]] = {
                **{key: row[key] for key in ("src_ip", "events", "alerts", "high", "last_ms")},
                "sources": sorted(filter(None, (row["sources"] or "").split(","))), "last_block_ms": None,
                "activity": [{"alerts": 0, "high": 0} for _ in range(self.ACTIVITY_BARS)]}
        if not rows:
            return result

        marks = ", ".join("?" * len(rows))
        for row in self._conn.execute(
            f"SELECT src_ip, (MIN(time_ms, ?) - ?) / ? AS bar, "
            f"SUM(is_alert) AS alerts, SUM({high}) AS high "
            f"FROM events INDEXED BY idx_events_facets WHERE time_ms >= ? AND is_alert = 1 "
            f"AND src_ip IN ({marks}) GROUP BY src_ip, bar",
            (now_ms, start, bar_ms, start, *rows),
        ):
            rows[row["src_ip"]]["activity"][row["bar"]] = {
                "alerts": row["alerts"], "high": row["high"]}
        for row in self._conn.execute(
            f"SELECT src_ip, MAX(time_ms) AS at FROM events INDEXED BY idx_events_source_alert "
            f"WHERE source = 'ips' AND is_alert = 0 AND src_ip IN ({marks}) AND {_BLOCK_LINE} "
            f"GROUP BY src_ip", tuple(rows),
        ):
            rows[row["src_ip"]]["last_block_ms"] = row["at"]
        result["attackers"] = list(rows.values())
        return result

    def ips_record(self, src_ip: str) -> dict[str, Any]:
        """How often the IPS reported this address, when it last blocked it
        and when it last decided to, which may have failed."""
        # The + keeps the planner on the index by address: 0 ms, not 80.
        row = self._conn.execute(
            f"SELECT COUNT(*) AS events, "
            f"MAX(CASE WHEN {_BLOCK_LINE} THEN time_ms END) AS last_block_ms, "
            f"MAX(CASE WHEN disposition_id = {int(DispositionId.BLOCKED)} "
            f"THEN time_ms END) AS last_decision_ms "
            f"FROM events WHERE src_ip = ? AND +source = 'ips'", (src_ip,)).fetchone()
        return dict(row)

    #: How long after its ALERT line a BLOCK line may come. The IPS asks
    #: conntrack and the firewall in between; it is usually well under 0.1 s.
    BLOCK_FOLLOWS_MS = 10_000

    def block_line_for(self, event: dict[str, Any]) -> Optional[dict[str, Any]]:
        """The BLOCK line that answered this IPS alert, or None.

        The log does not link the two, so this is the likeliest one: the last
        ALERT before the BLOCK line with the same address, rule and port. The
        IPS goes on reporting while the firewall works, so in a fast attack
        the hit that led to the block can be a few lines earlier.
        """
        if ((event.get("metadata") or {}).get("log_provider") != "ips"
                or not event.get("is_alert") or not event.get("raw_data")):
            return None
        row = self._conn.execute(
            f"SELECT ocsf, {_BLOCK_LINE} AS blocked FROM events "
            f"WHERE src_ip = :ip AND time_ms BETWEEN :at AND :until "
            f"AND +source = 'ips' AND uid <> :uid AND rule_name IS :rule "
            f"AND dst_port IS :port AND instr(ocsf, '\"raw_data\":') > 0 "
            # In the same millisecond the lines are in the order they came in.
            f"AND (time_ms > :at OR rowid > (SELECT rowid FROM events WHERE uid = :uid)) "
            f"ORDER BY time_ms, rowid LIMIT 1",
            {"ip": (event.get("src_endpoint") or {}).get("ip"),
             "at": event["time"], "until": event["time"] + self.BLOCK_FOLLOWS_MS,
             "uid": event["metadata"].get("uid"),
             "rule": ((event.get("finding_info") or {}).get("analytic") or {}).get("name"),
             "port": (event.get("dst_endpoint") or {}).get("port")}).fetchone()
        return json.loads(row["ocsf"]) if row and row["blocked"] else None

    def find_addresses(self, text: str, limit: int = 8) -> list[dict[str, Any]]:
        """Source addresses that contain `text`, over everything stored. The
        address itself first, then those that start with it, then by alerts."""
        return [dict(row) for row in self._conn.execute(
            "SELECT src_ip, COUNT(*) AS events, SUM(is_alert) AS alerts, "
            "MAX(time_ms) AS last_ms FROM events INDEXED BY idx_events_correlate "
            "WHERE src_ip IS NOT NULL AND instr(src_ip, :text) > 0 GROUP BY src_ip "
            "ORDER BY src_ip = :text DESC, instr(src_ip, :text) = 1 DESC, "
            "alerts DESC, events DESC, src_ip LIMIT :limit",
            {"text": text.lower(), "limit": limit})]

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

    def sensor_health(self, stale_after_seconds: int = 300,
                      since_ms: Optional[int] = None) -> list[dict[str, Any]]:
        """Per-sensor liveness and error summary.

        `last_seen_ms` deliberately takes the newest of a sensor's detection
        events *and* its operational lines: a healthy IPS on a quiet network
        emits no findings at all, so judging liveness on findings alone would
        report every idle sensor as dead. Conversely a sensor that only emits
        errors is not healthy just because it is talking.

        Sensors on the VPS are also checked from the VPS itself every five
        minutes (kind `check`), and the collector records every run. That
        separates "the sensor is broken" (`down`) from "we cannot reach the
        VPS" (`unreachable`) and from "it works and nobody has called"
        (`quiet`), which all used to read as `stale`.

        `since_ms` limits what is counted, never the status or the times: a
        sensor is dead or alive now, whatever period the counts cover.
        """
        now_ms = int(time.time() * 1000)
        since = {"since": since_ms or 0}
        sensors: dict[str, dict[str, Any]] = {}

        for row in self._conn.execute(
            "SELECT source, MAX(time_ms) AS last_ms, "
            "SUM(time_ms >= :since) AS n, "
            "SUM(is_alert AND time_ms >= :since) AS alerts "
            # The threshold rules store their findings under a name of their
            # own. They are silent whenever nothing breaches them.
            "FROM events WHERE source != 'correlation' GROUP BY source", since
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
            "SELECT source, MAX(time_ms) AS last_ms, SUM(time_ms >= :since) AS n, "
            "SUM(level = 'ERROR' AND time_ms >= :since) AS errors, "
            "SUM(kind IN ('block_failure', 'block_timeout') AND time_ms >= :since) "
            "AS block_failures, "
            "SUM(kind = 'packet_drop' AND time_ms >= :since) AS packet_drops, "
            "SUM(kind = 'startup' AND time_ms >= :since) AS restarts "
            "FROM ops_events GROUP BY source", since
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

        # Newest check of each sensor, and the newest result of the collector.
        day_ago = now_ms - 86_400_000
        trouble = self._conn.execute(
            "SELECT message FROM ops_events WHERE kind = 'pull_loss' "
            "AND time_ms >= ? ORDER BY time_ms DESC LIMIT 1",
            (day_ago,)).fetchone()
        checks = {
            row["source"]: row for row in self._conn.execute(
                "SELECT source, level, MAX(time_ms) AS time_ms, message "
                "FROM ops_events WHERE kind = 'check' GROUP BY source")
        }
        # What each sensor missed in the last day: packets, alerts, blocks. Not
        # only the newest line, because a sensor says it once and then reports
        # that all is well; and not for ever, because a flood a stranger sent
        # last month is no reason to call it degraded now.
        losing: dict[str, str] = {}
        for row in self._conn.execute(
                "SELECT source, message, MAX(time_ms) FROM ops_events WHERE time_ms >= ? "
                "AND (kind IN ('packet_drop', 'block_failure', 'block_timeout', "
                "'log_write_failure') OR (kind = 'health' AND level != 'INFO')) "
                "GROUP BY source, kind ORDER BY MAX(time_ms) DESC", (day_ago,)):
            # The newest of each kind, or a failed block hides lost packets.
            said = losing.get(row["source"])
            losing[row["source"]] = f"{said}; {row['message']}" if said else row["message"]
        pull = self._conn.execute(
            "SELECT kind, level, time_ms, message FROM ops_events "
            "WHERE kind IN ('pull_ok', 'pull_failed', 'pull_stopped') "
            "ORDER BY time_ms DESC LIMIT 1").fetchone()
        pull_failed = pull is not None and pull["kind"] == "pull_failed"

        if "cowrie" in checks:
            # Cowrie's events are honeypot events, so its row is the share of
            # them that came in on its ports.
            row = self._conn.execute(
                "SELECT MAX(time_ms) AS last_ms, SUM(time_ms >= :since) AS n, "
                "SUM(is_alert AND time_ms >= :since) AS alerts FROM events "
                f"WHERE source = 'honeypot' AND dst_port IN {COWRIE_PORTS}",
                since).fetchone()
            sensors["cowrie"].update(last_event_ms=row["last_ms"], events=row["n"] or 0,
                                     alerts=row["alerts"] or 0)

        for entry in sensors.values():
            check = checks.get(entry["sensor"])
            entry["detail"] = check["message"] if check else None
            if entry["sensor"] == "collector" and pull is not None:
                good = pull["kind"] == "pull_ok" and pull["level"] == "INFO"
                entry["detail"] = (trouble if trouble and good else pull)["message"]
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
            elif pull_failed and (check or entry["sensor"] == "collector"):
                entry["status"] = "unreachable"
            elif now_ms - (check["time_ms"] if check else last_seen) > stale_after_seconds * 1000:
                # Where the VPS checks a sensor, an old check says nothing
                # any more, whatever else has arrived since.
                entry["status"] = "stale"
            elif check and check["level"] == "ERROR":
                entry["status"] = "down"
            elif (entry["sensor"] == "collector" and pull is not None
                  and pull["kind"] == "pull_stopped"):
                entry["status"] = "down"
            elif entry["sensor"] == "collector" and (
                    trouble is not None or (pull and pull["level"] != "INFO")):
                # Lost or unreadable records stay visible for a day, not just
                # until the next good run. A hiccup that cost nothing goes
                # away with it.
                entry["status"] = "degraded"
            elif entry["sensor"] in losing or (check and check["level"] == "WARNING"):
                # A sensor dropping packets is not healthy. It is inspecting
                # less traffic than arrives, which is a silent detection gap
                # -- and the one signal it emits for that was previously
                # discarded by both mappers.
                entry["detail"] = losing.get(entry["sensor"], entry["detail"])
                entry["status"] = "degraded"
            elif check and now_ms - (entry.get("last_event_ms") or 0) > QUIET_AFTER_MS:
                entry["status"] = "quiet"
            else:
                entry["status"] = "healthy"

        return sorted(sensors.values(), key=lambda s: s["sensor"])

    #: Default history a threshold evaluation is shown, in seconds. The
    #: caller slides a window of `window_seconds` -- 60 for every rule that
    #: ships -- so everything older than this can only contribute a breach
    #: that was already reported on an earlier run. A day is three orders of
    #: magnitude more than the widest shipped window, which leaves room for
    #: a much longer rule without touching this.
    DEFAULT_THRESHOLD_LOOKBACK_SECONDS = 86_400

    #: Hard ceiling on timestamps held in memory at once. The lookback is
    #: the real bound; this is the guard for the case the lookback does not
    #: cover -- the sensor advertises 10,000 packets/second, which is 864
    #: million events in a day, and a Python int in a list costs about 40
    #: bytes. Reaching it is logged, because a silently truncated detection
    #: input is a detection gap.
    DEFAULT_THRESHOLD_MAX_ROWS = 500_000

    #: Index the grouping query is written against, per groupable field.
    #:
    #: Only `src_ip` has an entry, and only because it is the one case where
    #: an index covers the whole query and the planner was measured getting
    #: it wrong. The schema's `idx_events_correlate` is
    #: (src_ip, time_ms, source, is_alert, attack_class), which contains
    #: every column this query selects, filters on and orders by. Left to
    #: itself the planner takes `idx_events_attack_time` instead and adds
    #: `USE TEMP B-TREE FOR ORDER BY` -- a non-covering index plus a sort,
    #: so it reads the 887-byte OCSF document the covering indexes exist to
    #: avoid. At 50,000 events, for the shipping brute_force rule's query
    #: (best of 5, no planner statistics present):
    #:
    #:     without the hint  6.93 ms  SEARCH idx_events_attack_time
    #:                                + USE TEMP B-TREE FOR ORDER BY
    #:     with the hint     3.65 ms  SEARCH COVERING INDEX
    #:                                idx_events_correlate
    #:
    #: The other three fields are deliberately absent: no index covers
    #: (field, time_ms) plus the filters for them, and hinting one measured
    #: *worse* than leaving the planner alone -- `source` with an
    #: attack_class filter went 6.75 ms to 23.32 ms. A hint is only ever
    #: right where it has been measured.
    _THRESHOLD_INDEX = {"src_ip": " INDEXED BY idx_events_correlate"}

    def _threshold_sql(self, field: str, clauses: list[str]) -> str:
        """The grouping query, in one place so the plan can be asserted on
        exactly the SQL that runs rather than on a copy of it."""
        hint = self._THRESHOLD_INDEX.get(field, "")
        return (
            f"SELECT {field} AS grp, time_ms FROM events{hint} "
            f"WHERE {' AND '.join(clauses)} ORDER BY grp, time_ms"
        )

    def correlation_periods(self, rule_name: str, src_ip: str,
                            since_ms: int) -> list[tuple[int, int, int, str]]:
        """(start, end, count, uid) of this rule's findings about `src_ip`
        that end at `since_ms` or later, the earliest first."""
        rows = self._conn.execute(
            "SELECT ocsf FROM events INDEXED BY idx_events_src_time "
            "WHERE src_ip = ? AND time_ms >= ? AND source = 'correlation' "
            "AND rule_name = ?", (src_ip, since_ms, rule_name))
        found = [json.loads(row["ocsf"]) for row in rows]
        return sorted((e["start_time"], e["end_time"], e["count"], e["metadata"]["uid"])
                      for e in found if isinstance(e.get("start_time"), int))

    def delete_findings(self, uids: Iterable[str]) -> None:
        """Remove findings that turned out to be part of another one. Only
        derived rows: a sensor's event is never deleted this way."""
        self._conn.executemany(
            "DELETE FROM events WHERE uid = ? AND source = 'correlation'",
            [(uid,) for uid in uids])
        self._conn.commit()

    def threshold_candidates(
        self,
        *,
        field: str = "src_ip",
        attack_class: Optional[Union[str, list[str]]] = None,
        source: Optional[str] = None,
        lookback_seconds: Optional[int] = None,
        max_rows: Optional[int] = None,
    ) -> dict[str, list[int]]:
        """Group timestamps by a column, for sliding-window threshold rules.

        Returns raw timestamps rather than counts because the window slides:
        a bucketed count would miss 7 events at :59 plus 7 at :01, which is 14
        inside one minute and two quiet buckets to a GROUP BY. That is why
        the bound below is a *time window* and not a bucketed aggregate --
        inside the window every individual timestamp is still returned, so
        the caller's two-pointer scan sees the same events it always did.

        Bounded in two ways, because it used to be bounded in neither and
        re-scanned all history on every evaluation:

          * `lookback_seconds` (default a day) restricts the scan to the
            most recent slice of **event time**, anchored on the newest
            event in scope rather than on the wall clock. That is what keeps
            the evaluator's own promise that a backfill of yesterday's logs
            produces the same answer as having watched them live. An event
            older than the lookback can only contribute to a breach that
            ended before the window opened, and that breach was already
            reported by the run that could see it. Anchoring on the newest
            event does mean one event with an absurd future timestamp would
            move the window past all the real ones; that is why
            `soc_core.ocsf.base` bounds `time` instead of storing whatever
            a sensor claims. The pair is pinned together by
            test_store.py's clamped-timestamp test.
          * `max_rows` caps what is materialised, and reaching it is logged
            with the filters that reached it. The rows kept are the ones the
            scan reaches first, which is index order, so hitting the cap
            drops whole groups -- a gap, hence the warning rather than a
            silent success.

        The plan is measured, not assumed -- see `_THRESHOLD_INDEX` for the
        index hint and the numbers, and
        `test_the_threshold_query_uses_the_covering_index` for the
        assertion. `ORDER BY grp, time_ms` is retained even though the
        caller sorts again, because it is the ordering the hinted index
        already has, so it costs nothing and removing it would let a sort
        back in.
        """
        if field not in {"src_ip", "attack_class", "technique_uid", "source"}:
            raise ValueError(f"not a groupable column: {field}")
        if lookback_seconds is None:
            lookback_seconds = self.DEFAULT_THRESHOLD_LOOKBACK_SECONDS
        if max_rows is None:
            max_rows = self.DEFAULT_THRESHOLD_MAX_ROWS

        # Correlation findings are excluded from their own inputs.
        #
        # A threshold finding carries the attack class it was derived from, so
        # writing one back into the store put it inside the next evaluation's
        # scope: re-running `soc-sigma thresholds --write` reported 32 events
        # where 31 had happened, and would have climbed on every run. A
        # detection that counts its own output is a feedback loop, and the
        # numbers it reports are simply false.
        #
        # Nor is an IPS line that is not an alert: that is a BLOCK line, and
        # the hit it answers has an ALERT line of its own.
        clauses = [f"{field} IS NOT NULL", "source != 'correlation'",
                   "NOT (source = 'ips' AND is_alert = 0)"]
        params: dict[str, Any] = {}
        if attack_class:
            # One class, or a set of them: an unidentified brute force shows
            # up as many single-credential `credential_access` events, not as
            # `brute_force`, so a rate rule has to be able to count both.
            classes = [attack_class] if isinstance(attack_class, str) else list(attack_class)
            names = [f"attack_class_{i}" for i in range(len(classes))]
            clauses.append(f"attack_class IN ({', '.join(':' + n for n in names)})")
            params.update(zip(names, classes))
        if source:
            clauses.append("source = :source")
            params["source"] = source

        if lookback_seconds is not None:
            anchor = self._conn.execute(
                f"SELECT MAX(time_ms) AS hi FROM events "
                f"WHERE {' AND '.join(clauses)}", params
            ).fetchone()["hi"]
            if anchor is None:
                return {}
            # A future-dated event must not drag the window forward.
            #
            # The anchor is the newest *event* time, deliberately, so that
            # replaying yesterday's logs answers the same as watching them
            # live. But it also meant a single record claiming a future
            # time moved the window past every real event and emptied the
            # detection's input -- 25 brute force events plus one record
            # dated 2100 and the rule found nothing, with no warning.
            #
            # The OCSF validator clamps an unbelievable future time, which
            # bounds how far it can reach; this does not rely on that.
            # Those two bounds were written in the same change and were
            # numerically identical, so the clamp landed exactly at the far
            # edge of the window and the protection was zero. A constant
            # chosen to be smaller than another constant is not a
            # guarantee, so the anchor is capped here as well.
            now_ms = int(time.time() * 1000)
            if anchor > now_ms:
                anchor = now_ms
            clauses.append("time_ms >= :since_ms")
            params["since_ms"] = anchor - lookback_seconds * 1000

        sql = self._threshold_sql(field, clauses)
        grouped: dict[str, list[int]] = {}
        read = 0
        cursor = self._conn.execute(sql, params)
        for row in cursor:
            if read >= max_rows:
                # The group this row belongs to is only partly read. Keeping
                # it would evaluate a truncated time series as if it were
                # whole -- a false negative that reads as a clean result --
                # so it is dropped with the rest, as the docstring says.
                partial = grouped.pop(row["grp"], None)
                _log.warning(
                    "threshold_candidates hit the %s-row cap "
                    "(field=%s attack_class=%s source=%s lookback_seconds=%s); "
                    "groups past this point in index order were not evaluated"
                    "%s",
                    max_rows, field, attack_class, source, lookback_seconds,
                    f", and the partly read group ({len(partial)} rows) was "
                    f"dropped" if partial else "",
                )
                cursor.close()
                break
            grouped.setdefault(row["grp"], []).append(row["time_ms"])
            read += 1
        return grouped

    def attack_matrix(self, **filters: Any) -> list[dict[str, Any]]:
        """Tactic -> technique -> count, for the ATT&CK matrix view.

        Built from stored columns rather than the taxonomy so the matrix shows
        what was *actually observed*, not what the rule set could theoretically
        produce. An empty cell means nothing hit it; that is information.
        """
        where, params = _build_where(**filters)
        rows = self._conn.execute(
            f"SELECT tactic_uid, technique_uid, attack_class, "
            f"COUNT(*) AS n, SUM(is_alert) AS alerts, SUM({_HIGH_ALERT}) AS high, "
            f"MAX(severity_id) AS max_sev "
            f"FROM {_events(filters)} {where} "
            f"{'AND' if where else 'WHERE'} technique_uid IS NOT NULL "
            f"GROUP BY tactic_uid, technique_uid, attack_class ORDER BY n DESC",
            params,
        )
        return [dict(row) for row in rows]

    #: How far back the correlation view looks, and how many rows it returns.
    #: It ran over all history with no LIMIT on every dashboard request, so
    #: its cost grew without bound on a store taking honeypot traffic 24/7.
    DEFAULT_CORRELATION_LOOKBACK_SECONDS = 24 * 3600
    MAX_CORRELATION_ROWS = 500

    def correlate_by_source_ip(self, window_seconds: int = 60,
                               lookback_seconds: Optional[int] = None,
                               limit: Optional[int] = None,
                               since_ms: Optional[int] = None) -> list[dict[str, Any]]:
        """Source IPs seen by *both* sensors inside the same time bucket.

        Findings the threshold rules wrote are not a sensor and are left out.
        One row per address, however many buckets it was seen in. The counts
        and times are everything it did in the period, not one bucket's.

        This is the payoff of the shared taxonomy and the thing neither
        project can do alone: the network sensor and the application log
        independently agreeing on one attacker. Week 3's Sigma rules fire on
        this view.

        Bounded to the most recent `lookback_seconds` of event time (anchored
        on the newest event, capped at now, the same way the threshold
        evaluator anchors) or since `since_ms`, and to `limit` rows.
        """
        if lookback_seconds is None:
            lookback_seconds = self.DEFAULT_CORRELATION_LOOKBACK_SECONDS
        if limit is None:
            limit = self.MAX_CORRELATION_ROWS
        if since_ms is None:
            anchor = self._conn.execute(
                "SELECT MAX(time_ms) AS hi FROM events WHERE src_ip IS NOT NULL"
            ).fetchone()["hi"]
            if anchor is None:
                return []
            anchor = min(anchor, int(time.time() * 1000))
            since_ms = anchor - lookback_seconds * 1000
        bucket = window_seconds * 1000
        sql = """
            SELECT src_ip,
                   COUNT(DISTINCT source)      AS sensors,
                   COUNT(*)                    AS events,
                   SUM(is_alert)               AS alerts,
                   GROUP_CONCAT(DISTINCT source)       AS sources,
                   GROUP_CONCAT(DISTINCT attack_class) AS attack_classes,
                   MIN(time_ms)                AS first_ms,
                   MAX(time_ms)                AS last_ms
            FROM events
            WHERE time_ms >= :since_ms AND source != 'correlation' AND src_ip IN (
                SELECT src_ip FROM events
                WHERE src_ip IS NOT NULL AND time_ms >= :since_ms
                  AND source != 'correlation'
                GROUP BY src_ip, time_ms / :bucket
                HAVING COUNT(DISTINCT source) > 1)
            GROUP BY src_ip
            ORDER BY alerts DESC, events DESC
            LIMIT :limit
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
            for row in self._conn.execute(
                sql, {"bucket": bucket, "since_ms": since_ms, "limit": limit})
        ]
