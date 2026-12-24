"""soc-ingest -- the collector.

    soc-ingest listen                              # live push from both sensors
    soc-ingest collect --host socpull@hp           # everything on the VPS
    soc-ingest pull --host hp --path /var/log/honeypot.ndjson
    soc-ingest pull --host hp --source ips
    soc-ingest backfill --source ips    --path ips_events.log
    soc-ingest backfill --source labctl --path access.log --target juice-shop
    soc-ingest tail     --source labctl --path access.log
    soc-ingest stats
    soc-ingest correlate

Backfill is idempotent (deterministic event uids), so re-running it over a
growing log file is always safe -- which is what makes `tail` optional rather
than load-bearing.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import sys
import time
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

import soc_core.logging as soc_logging
from soc_core.ingest import protocol
from soc_core.version import __version__
from soc_core.ingest.receiver import IngestReceiver
from soc_core.mappers import ips as ips_mapper
from soc_core.mappers import labctl as labctl_mapper
from soc_core.mappers import ops as ops_mapper
from soc_core.store import EventStore
from soc_core.store.sqlite_store import SchemaVersionError

SOURCES = ("ips", "labctl")

_log = logging.getLogger(__name__)

# --------------------------------------------------------------------------
# print() or logging: where the line is drawn in this file, and why
#
# `print()` stays for everything an operator asked this process to tell them.
# `soc-ingest stats`, `health`, `correlate` and `backfill` exist to produce
# output; so do the progress counters of `listen` and the per-event lines of
# `tail --verbose`. Those are the program's result. Routing them through
# `logging` would make them vanish under SOC_LOG_LEVEL=WARNING, or arrive
# wrapped in a timestamp and a logger name in front of a table, and `soc-
# ingest stats --json | jq` would stop being a thing you can do. Errors that
# end the command keep going to stderr with `print(..., file=sys.stderr)` for
# the same reason: they are this invocation's answer.
#
# `logging` takes everything the long-running commands say about themselves:
# a log file rotating under `tail`, a client connecting or being shed, a
# record rejected, a store insert refused. Those are not the command's
# result; they are the kind of thing someone reads three days later, from a
# file, while working out why a sensor's events stopped -- which is exactly
# the audience `logging` serves and `print()` does not. They also happen on
# the receiver's threads, where there is no "the operator" to print to.
#
# The two short-lived commands that straddle it -- `pull` and `backfill` --
# keep their prints: they run to completion, say what they did, and exit.
# --------------------------------------------------------------------------


def _map_file(source: str, path: str, target: Optional[str]) -> Iterator[dict[str, Any]]:
    """Every mappable line of `path`, skipping (and counting) any that raise.

    Not the mappers' own `map_file`: those let a mapper exception escape the
    generator, and `insert_many` consumes it, so one malformed line (a
    labctl status of 999 raises OcsfValidationError) ended the backfill.
    """
    failed = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    event = _map_line(source, line, target)
                except Exception as exc:  # noqa: BLE001
                    failed += 1
                    _log.warning("skipped a line that failed to map: %s",
                                 type(exc).__name__)
                    continue
                if event is not None:
                    yield event
    except FileNotFoundError:
        return
    if failed:
        print(f"  note: {failed} line(s) failed to map and were skipped",
              file=sys.stderr)


def _map_line(source: str, line: str, target: Optional[str]) -> Optional[dict[str, Any]]:
    if source == "ips":
        return ips_mapper.map_line(line)
    return labctl_mapper.map_line(line, target=target)


def cmd_backfill(args: argparse.Namespace) -> int:
    if not os.path.exists(args.path):
        print(f"error: no such file: {args.path}", file=sys.stderr)
        return 1

    with EventStore(args.db) as store:
        result = store.insert_many(_map_file(args.source, args.path, args.target))
        print(
            f"{args.source}: {result.inserted} new, {result.already_present} already "
            f"present ({result.read} mapped) -> {args.db}"
        )
        if result.collisions:
            # Not a re-ingest. The source log contained events this schema
            # cannot tell apart -- surface it rather than let it look routine.
            print(
                f"  note: {result.collisions} event(s) collapsed -- byte-identical "
                f"lines within the same second. The combined log format has no "
                f"request id, so they are indistinguishable in the file. "
                f"Use the native emit hook for exact counts."
            )

        if args.source == "ips":
            # Same file, second pass, different table. The IPS log interleaves
            # detections and housekeeping; the two mappers partition it.
            ops = store.insert_ops_many(ops_mapper.map_file(args.path))
            if ops.read:
                print(f"{args.source}: {ops.inserted} new ops records, "
                      f"{ops.already_present} already present")

        print(f"store now holds {store.count()} events")
    return 0


def cmd_tail(args: argparse.Namespace) -> int:
    """Follow a log file and ingest new lines as they land.

    Polls rather than using inotify, matching how both projects' existing
    dashboards follow their logs -- same behaviour on Linux, macOS and
    Windows, and it survives log rotation.
    """
    soc_logging.configure()
    # Operator-facing: they typed the command and are watching for this.
    print(f"tailing {args.path} as source={args.source} -> {args.db} (ctrl-c to stop)")
    _log.info("tail started: path=%s source=%s db=%s poll=%ss from_start=%s",
              args.path, args.source, args.db, args.poll, args.from_start)
    position: Optional[int] = None
    inserted = 0
    ops_inserted = 0
    unreadable = False
    unparsed = 0

    with EventStore(args.db) as store:
        try:
            while True:
                try:
                    size = os.path.getsize(args.path)
                except OSError as exc:
                    # Logged once per outage, not once per poll: at the
                    # default 0.5s this would be two lines a second for as
                    # long as the file is missing.
                    if not unreadable:
                        unreadable = True
                        _log.warning("cannot stat %s: %s (errno %s) -- "
                                     "waiting for it to appear",
                                     args.path, exc.strerror, exc.errno)
                    time.sleep(args.poll)
                    continue
                if unreadable:
                    unreadable = False
                    _log.info("%s is readable again", args.path)

                if position is None:
                    position = 0 if args.from_start else size
                if size < position:      # rotated or truncated
                    # Worth a line: every rotation is a window in which lines
                    # written to the old file between the last poll and the
                    # rename were never read, and nothing downstream shows
                    # that gap. Diagnostic about this process, so it goes to
                    # the log, not into the operator's event stream.
                    _log.info("%s shrank from %d to %d bytes -- rotated or "
                              "truncated, resuming from the top",
                              args.path, position, size)
                    position = 0

                if size > position:
                    # Bytes, and only whole lines. Text mode handed a line
                    # still being written (no newline yet) to the mapper and
                    # moved past it, so a record written in two pieces became
                    # two corrupt ones; and `tell()` on a text handle with
                    # errors="replace" is not a byte offset to trust.
                    with open(args.path, "rb") as handle:
                        handle.seek(position)
                        chunk = handle.read(size - position)
                    consumed = chunk.rfind(b"\n") + 1
                    for raw_line in chunk[:consumed].splitlines():
                        line = raw_line.decode("utf-8", errors="replace")
                        if not line.strip():
                            continue
                        # One bad line skips that line. Unguarded, a mapper
                        # rejecting it (a labctl status of 999 raises
                        # OcsfValidationError) ended `tail` altogether.
                        try:
                            # Nested rather than an elif chain on
                            # `store.insert(...)`. The chain sent a line that
                            # mapped fine but was already stored on to the
                            # ops mapper as though it had not mapped, which
                            # made a duplicate indistinguishable from an
                            # unmappable line -- and the count below needs to
                            # tell those apart to be worth logging.
                            event = _map_line(args.source, line, args.target)
                            if event is not None:
                                if store.insert(event):
                                    inserted += 1
                                    # --verbose is the operator asking for
                                    # each event by name: stdout.
                                    if args.verbose:
                                        print(_format_event(event))
                            elif args.source == "ips":
                                record = ops_mapper.map_line(line)
                                if record is None:
                                    unparsed += 1
                                elif store.insert_ops(record):
                                    ops_inserted += 1
                                    if args.verbose:
                                        print(_format_ops(record))
                            else:
                                unparsed += 1
                        except Exception as exc:  # noqa: BLE001
                            unparsed += 1
                            _log.warning("skipped a line that failed to map "
                                         "or store: %s", type(exc).__name__)
                    position += consumed
                time.sleep(args.poll)
        except KeyboardInterrupt:
            suffix = f", {ops_inserted} ops records" if ops_inserted else ""
            print(f"\nstopped. {inserted} events ingested this run{suffix}.")
    # The count, never the lines. An unmapped line in a web access log is
    # frequently a request whose query string is the attack -- that is what
    # this tool collects, and the collector's own log is not a second copy
    # of it.
    _log.info("tail stopped: %d event(s), %d ops record(s), "
              "%d line(s) mapped to nothing", inserted, ops_inserted, unparsed)
    return 0


def _format_event(event: dict[str, Any]) -> str:
    when = datetime.fromtimestamp(event["time"] / 1000, tz=timezone.utc).strftime("%H:%M:%S")
    attack = next(
        (e["value"] for e in event.get("enrichments", []) if e["name"] == "attack_class"),
        "-",
    )
    src = (event.get("src_endpoint") or {}).get("ip", "-")
    return (
        f"{when}  {event['class_name']:<18} {event['severity']:<13} "
        f"{_printable(src):<16} {_printable(attack)}"
    )


def _format_ops(record: dict[str, Any]) -> str:
    when = datetime.fromtimestamp(record["time_ms"] / 1000, tz=timezone.utc).strftime("%H:%M:%S")
    return f"{when}  {'ops:' + record['level']:<18} {record['kind']:<13} {_printable(record['message'][:60])}"


def cmd_listen(args: argparse.Namespace) -> int:
    """Run the push receiver until interrupted.

    `IngestReceiver` existed before this subcommand did, and nothing outside
    the test suite could start it -- so the live path both sensors are
    written to use had no entry point at all. Backfill covered for it well
    enough that the gap was easy to miss: the dashboard filled up either way.

    Fire-and-forget by design. A sensor that blocks waiting for its SIEM to
    acknowledge an event is a sensor that stops inspecting traffic when the
    SIEM restarts, which is the wrong failure.
    """
    soc_logging.configure()
    receiver = IngestReceiver(args.db, host=args.host, port=args.port)
    try:
        port = receiver.start()
    except OSError as exc:
        # Both: the operator needs the answer on stderr because this
        # invocation just failed, and the log needs it because the same
        # failure under systemd has no operator at all.
        _log.error("cannot bind %s:%s: %s (errno %s)",
                   args.host, args.port, exc.strerror, exc.errno)
        print(f"error: cannot listen on {args.host}:{args.port} -- {exc}",
              file=sys.stderr)
        if getattr(exc, "errno", None) in (48, 98, 10048):
            print("  something is already bound there; "
                  "stop it or pass --port", file=sys.stderr)
        return 1

    # The banner and the counter lines below stay on stdout: an operator ran
    # `soc-ingest listen` to watch them. `IngestReceiver` logs the same bind
    # at INFO for the systemd case, which is a duplicate only in the one
    # situation where both audiences exist.
    print(f"listening on {args.host}:{port} -> {args.db}")
    print("  sensors reach this via SOC_INGEST_HOST / SOC_INGEST_PORT")
    print("  Ctrl+C to stop")
    last = -1
    try:
        while True:
            time.sleep(args.interval)
            # Only print on change, so an idle collector does not scroll a
            # terminal full of identical lines overnight.
            if receiver.stored != last:
                last = receiver.stored
                # `duplicate` is printed because it used to be the gap that
                # hid 18 of every 20 brute-force attempts: received minus
                # stored minus rejected was non-zero and nothing said so.
                print(f"  received {receiver.received}  stored {receiver.stored}"
                      f"  duplicate {receiver.duplicate}"
                      f"  rejected {receiver.rejected}", flush=True)
    except KeyboardInterrupt:
        print()
    finally:
        receiver.stop()
    unaccounted = (receiver.received - receiver.stored
                   - receiver.duplicate - receiver.rejected)
    print(f"stopped: {receiver.stored} stored, {receiver.duplicate} duplicate, "
          f"{receiver.rejected} rejected, of {receiver.received} received")
    if unaccounted:
        print(f"  WARNING: {unaccounted} received event(s) are unaccounted "
              f"for -- this should be impossible; please report it")
        # Printed for whoever is watching and logged for whoever is not: an
        # invariant this code claims to hold has broken, and that must not
        # depend on a terminal having been attached to survive.
        _log.error("%d received event(s) unaccounted for "
                   "(received=%d stored=%d duplicate=%d rejected=%d)",
                   unaccounted, receiver.received, receiver.stored,
                   receiver.duplicate, receiver.rejected)
    return 0


#: Default remote log per pull source, matching deploy/honeypot-vps.sh.
PULL_PATHS = {
    "honeypot": "/var/log/honeypot/honeypot.ndjson",
    "ips": "/var/log/ipsd/ips_events.log",
}


def cmd_pull(args: argparse.Namespace) -> int:
    """Fetch a VPS sensor's log over SSH and ingest it.

    `--source honeypot` (the default) reads the honeypot's NDJSON; `--source
    ips` reads the IPS log the same deploy runs in front of it. Before the
    source existed the mapper was hardcoded, so the IPS on the VPS had no
    route into the SIEM at all: its push target is 127.0.0.1 on the VPS,
    where nothing listens, and the pull could only parse honeypot records.

    The home side initiates. The honeypot holds no credential that reaches
    anything here, and cannot open a connection inward -- which is the whole
    reason this is a pull rather than the tidier-looking push.
    """
    from soc_core.ingest import pull as pull_mod
    from soc_core.ingest.pull import DEFAULT_STATE_PATH, PullState, fetch_lines
    from soc_core.mappers import honeypot as honeypot_mapper

    source = getattr(args, "source", None) or "honeypot"
    path = args.path or PULL_PATHS[source]
    if source == "ips":
        # The IPS log is naive local time *on the VPS*, which is UTC on
        # practically every cloud image; the home machine's zone would be
        # wrong. SOC_IPS_LOG_TZ still wins when set.
        os.environ.setdefault("SOC_IPS_LOG_TZ", "UTC")
        # Checked before anything is fetched. The loop below counts a mapper
        # exception as one unparsed line, so a bad zone rejected every line
        # and the saved offset then skipped them all for good.
        try:
            ips_mapper.log_timezone()
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        mapper = ips_mapper.map_line
    else:
        mapper = honeypot_mapper.map_line

    state = PullState(args.state or DEFAULT_STATE_PATH)
    result, lines = fetch_lines(
        args.host, path, state,
        identity=args.identity, port=args.ssh_port)

    # Printed before the error check, because a degraded pull is worth
    # knowing about whether or not it also failed.
    for warning in result.warnings:
        print(f"  WARNING: {warning}", file=sys.stderr)

    if result.error:
        print(f"error: {result.error}", file=sys.stderr)
        return 1

    if result.rotated:
        print("  remote log rotated or truncated -- restarted from the top")

    # The skip had no reader at all: `fetch` computed it, `PullResult`
    # carried it, and nothing printed it. A run whose backlog exceeded the
    # fetch cap dropped everything before the most recent window -- a month
    # of observations, in the case this is here for -- and exited 0 with no
    # mention of it. On stderr and worded as a loss, because it is one:
    # those bytes are not fetched on a later run, they are gone.
    if result.skipped_bytes:
        print(f"  WARNING: {result.skipped_bytes} byte(s) of backlog were "
              f"skipped and will NOT be collected -- the unread log exceeded "
              f"the {pull_mod.MAX_FETCH_BYTES} byte per-run fetch cap, so "
              f"only the most recent window was read. Pull more often, or "
              f"raise the cap, to stop losing observations.", file=sys.stderr)

    if not lines:
        print(f"{args.host}: nothing new ({result.offset} bytes consumed so far)")
        state.save()
        return 0

    events = []
    ops_records = []
    unparsed = 0
    for line in lines:
        # Every line is caught, not just the ones the mapper expects to
        # reject.
        #
        # `map_line` guards `json.loads` and nothing else, so any mapper
        # exception escaped this loop, `state.save()` below never ran, the
        # offset never advanced, and the next pull re-fetched the same bytes
        # and raised again -- a permanent wedge from one log line, taking
        # every good record in the same batch with it.
        #
        # Hardening the mapper is worth doing and is not sufficient: this
        # file is written by a host the pull transport's own threat model
        # assumes is compromised, so the collector cannot depend on the
        # sensor emitting shapes it anticipated. The boundary belongs here,
        # where one bad record costs one record.
        try:
            event = mapper(line)
        except Exception:  # noqa: BLE001 - a sensor must not wedge its collector
            unparsed += 1
            continue
        if event is None:
            if source == "ips":
                # The IPS log interleaves detections and housekeeping (the
                # startup banner, heartbeats, firewall failures); the ops
                # mapper takes the second kind, as backfill does.
                try:
                    op = ops_mapper.map_line(line)
                except Exception:  # noqa: BLE001
                    op = None
                if op is not None:
                    ops_records.append(op)
                    continue
            unparsed += 1
        else:
            events.append(event)

    with EventStore(args.db) as store:
        outcome = store.insert_many(events)
        if ops_records:
            store.insert_ops_many(ops_records)

    # The offset only advances after a successful write. A crash between
    # fetch and insert re-fetches rather than skipping, and the uid makes
    # the re-fetch idempotent.
    state.save()

    print(f"{args.host}: {result.lines} line(s), {outcome.inserted} new, "
          f"{outcome.already_present} already present -> {args.db}")
    if unparsed:
        print(f"  note: {unparsed} line(s) did not parse and were skipped")
    return 0


def _printable(value: Any) -> str:
    """Text from a sensor, without the control characters that would let it
    move the cursor or clear the screen, or that this output cannot show."""
    text = "".join(c if c.isprintable() else "?" for c in str(value))
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, "replace").decode(encoding)


def _days(text: str) -> int:
    days = int(text)
    # Below 0 the cutoff is in the future and everything would go.
    if not 0 <= days <= 36_500:
        raise ValueError(text)
    return days


def cmd_collect(args: argparse.Namespace) -> int:
    """Prune, fetch every VPS log since the last run, then evaluate.

    The outcome of each run is stored too, so the dashboard can say "the VPS
    cannot be reached" instead of showing a sensor that went silent.
    """
    from soc_core.detect import load_rules
    from soc_core.detect.threshold import (is_threshold_rule, run_thresholds,
                                           store_hits)
    from soc_core.ingest import remote as remote_mod

    state_path = args.state or remote_mod.DEFAULT_STATE_PATH
    try:
        with remote_mod.run_lock(state_path + ".lock"), EventStore(args.db) as store:
            remote = remote_mod.Remote(args.host, port=args.ssh_port,
                                       identity=args.identity)
            state = remote_mod.State(state_path)
            if args.keep_days:
                # First: a store that is full stops the collection.
                pruned = store.prune(
                    int(time.time() * 1000) - args.keep_days * 86_400_000)
                if pruned:
                    print(f"  removed {pruned} row(s) older than {args.keep_days} days")
            reports = remote_mod.collect_and_record(remote, store, state)
            lines = [remote_mod.summary(r) for r in reports if r.installed]
            now_ms = int(time.time() * 1000)

            # A backlog brings events older than the usual lookback, perhaps
            # in an earlier run that never got as far as this.
            waiting = state.waiting(args.host)
            oldest = waiting.get("oldest_ms", now_ms)
            lookback = max(store.DEFAULT_THRESHOLD_LOOKBACK_SECONDS,
                           (now_ms - oldest) // 1000 + 3600)
            hits = run_thresholds(store, [r for r in load_rules() if is_threshold_rule(r)],
                                  lookback)
            store_hits(store, hits)
            if waiting:
                waiting.clear()
                state.save()
    except (remote_mod.RemoteError, remote_mod.PullError, sqlite3.Error, OSError,
            SchemaVersionError) as exc:
        print(f"error: {_printable(exc)}", file=sys.stderr)
        return 1

    for line in lines:
        print(f"  {_printable(line)}")
    print(f"  thresholds: {len(hits)} breach(es)")
    return 1 if any(r.error for r in reports) else 0


def cmd_check_vps(args: argparse.Namespace) -> int:
    """Knock on every port of the VPS and look for the records at home."""
    from soc_core.ingest import remote as remote_mod
    from soc_core.ingest.check import check_vps

    state_path = args.state or remote_mod.DEFAULT_STATE_PATH
    address = args.host.rsplit("@", 1)[-1]
    try:
        with remote_mod.run_lock(state_path + ".lock"), EventStore(args.db) as store:
            remote = remote_mod.Remote(args.host, port=args.ssh_port,
                                       identity=args.identity)
            state = remote_mod.State(state_path)

            def collect() -> None:
                for report in remote_mod.collect_and_record(remote, store, state):
                    if report.error:
                        raise remote_mod.RemoteError(
                            f"{report.sensor}: {report.error}")

            results = check_vps(address, store, collect, expect_ips=not args.no_ipsd)
    except (remote_mod.RemoteError, remote_mod.PullError, sqlite3.Error, OSError,
            SchemaVersionError) as exc:
        print(f"error: {_printable(exc)}", file=sys.stderr)
        return 1
    for ok, text in results:
        print(f"  {'ok  ' if ok else 'FAIL'} {text}")
    return 0 if all(ok for ok, _ in results) else 1


def cmd_health(args: argparse.Namespace) -> int:
    """Is each sensor alive, and is it failing at anything?"""
    with EventStore(args.db) as store:
        health = store.sensor_health(stale_after_seconds=args.stale_after)
        recent_errors = store.ops_events(level="ERROR", limit=5)

    if args.json:
        print(json.dumps({"sensors": health, "recent_errors": recent_errors}, indent=2))
        return 0

    if not health:
        print("no sensors have reported yet")
        return 0

    print(f"{'sensor':<10} {'status':<10} {'silent':>9}  {'events':>7} {'alerts':>7} "
          f"{'errors':>7} {'blockfail':>10} {'restarts':>9}")
    for row in health:
        silent = f"{row['silent_seconds']}s" if row["silent_seconds"] is not None else "-"
        print(
            f"{row['sensor']:<10} {row['status']:<10} {silent:>9}  "
            f"{row['events']:>7} {row['alerts']:>7} {row.get('errors', 0):>7} "
            f"{row.get('block_failures', 0):>10} {row.get('restarts', 0):>9}"
        )

    for row in health:
        if row["status"] in ("down", "unreachable", "degraded") and row.get("detail"):
            print(f"  {row['sensor']}: {_printable(row['detail'][:160])}")

    if recent_errors:
        print("\nrecent errors")
        for err in recent_errors:
            when = datetime.fromtimestamp(err["time_ms"] / 1000, tz=timezone.utc)
            print(f"  {when:%H:%M:%S}  {err['kind']:<16} {_printable(err['message'][:70])}")
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    with EventStore(args.db) as store:
        stats = store.stats()

    if args.json:
        print(json.dumps(stats, indent=2))
        return 0

    print(f"events: {stats['total_events']}   alerts: {stats['total_alerts']}")
    if stats["first_event_ms"]:
        first = datetime.fromtimestamp(stats["first_event_ms"] / 1000, tz=timezone.utc)
        last = datetime.fromtimestamp(stats["last_event_ms"] / 1000, tz=timezone.utc)
        print(f"window: {first:%Y-%m-%d %H:%M:%S} .. {last:%Y-%m-%d %H:%M:%S} UTC")

    _print_table("by source", stats["by_source"])
    _print_table("by attack class", stats["by_attack_class"])
    _print_table("by ATT&CK technique", stats["by_technique"])

    if stats["top_sources"]:
        print("\ntop sources")
        for row in stats["top_sources"]:
            print(f"  {_printable(row['src_ip']):<18} {row['events']:>5} events  {row['alerts'] or 0:>5} alerts")
    return 0


def _print_table(title: str, counts: dict[str, int]) -> None:
    if not counts:
        return
    print(f"\n{title}")
    width = max(len(str(k)) for k in counts)
    for key, value in counts.items():
        print(f"  {_printable(key):<{width}}  {value}")


def cmd_correlate(args: argparse.Namespace) -> int:
    """Show source IPs both sensors saw inside the same time window."""
    with EventStore(args.db) as store:
        rows = store.correlate_by_source_ip(window_seconds=args.window)

    if not rows:
        print("no cross-sensor correlations found")
        print("(both sensors must have events for the same IP within "
              f"{args.window}s -- check SOC_IPS_LOG_TZ if you expected some)")
        return 0

    print(f"cross-sensor correlations (window={args.window}s)\n")
    for row in rows:
        first, last = (datetime.fromtimestamp(row[key] / 1000, tz=timezone.utc)
                       for key in ("first_ms", "last_ms"))
        print(
            f"  {_printable(row['src_ip']):<18} {first:%m-%d %H:%M:%S} to {last:%m-%d %H:%M:%S}  "
            f"sensors={'+'.join(sorted(row['sources']))}  "
            f"events={row['events']}  alerts={row['alerts']}  "
            f"classes={','.join(row['attack_classes']) or '-'}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-ingest", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    # The package version, and beside it the wire protocol version -- which is
    # the number an operator debugging a sensor that cannot talk to this
    # collector actually needs. They move independently (see
    # soc_core/version.py), so printing one without the other invites the
    # assumption that they track each other.
    parser.add_argument("--version", action="version",
                        version=f"soc-ingest {__version__} "
                                f"(ingest protocol {protocol.PROTOCOL_VERSION})")
    parser.add_argument("--db", default=os.environ.get("SOC_STORE_PATH", "soc_events.db"),
                        help="event store path (default: $SOC_STORE_PATH or soc_events.db)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_source_args(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--source", required=True, choices=SOURCES)
        sub.add_argument("--path", required=True, help="log file to read")
        sub.add_argument("--target", default=None,
                         help="labctl target name to attribute requests to")

    backfill = subparsers.add_parser("backfill", help="ingest an existing log file")
    add_source_args(backfill)
    backfill.set_defaults(func=cmd_backfill)

    tail = subparsers.add_parser("tail", help="follow a log file and ingest live")
    add_source_args(tail)
    tail.add_argument("--poll", type=float, default=0.5, help="poll interval seconds")
    tail.add_argument("--from-start", action="store_true",
                      help="replay the file from the beginning")
    tail.add_argument("--verbose", action="store_true", help="print each ingested event")
    tail.set_defaults(func=cmd_tail)

    listen = subparsers.add_parser(
        "listen", help="accept live pushed events from the sensors")
    listen.add_argument("--host", default=protocol.DEFAULT_HOST,
                        help="bind address (default: $SOC_INGEST_HOST or "
                             "127.0.0.1 -- loopback, because this ingests "
                             "attacker-controlled payloads)")
    listen.add_argument("--port", type=int, default=protocol.DEFAULT_PORT,
                        help="bind port (default: $SOC_INGEST_PORT or 5140); "
                             "0 picks a free one")
    listen.add_argument("--interval", type=float, default=2.0,
                        help="seconds between progress lines (default 2)")
    listen.set_defaults(func=cmd_listen)

    pull = subparsers.add_parser(
        "pull", help="fetch a VPS sensor's log (honeypot or IPS) over SSH and ingest it")
    pull.add_argument("--host", required=True,
                      help="ssh destination, e.g. socpull@198.51.100.10")
    pull.add_argument("--source", choices=sorted(PULL_PATHS), default="honeypot",
                      help="which sensor's log (default honeypot)")
    pull.add_argument("--path", default=None,
                      help="remote log (default: /var/log/honeypot/honeypot.ndjson "
                           "for honeypot, /var/log/ipsd/ips_events.log for ips)")
    pull.add_argument("--identity", default=None,
                      help="ssh private key (default: your agent/config)")
    # 62222, not 22: deploy/honeypot-vps.sh moves the real sshd there and
    # puts the fake SSH on 22. Defaulting to 22 had a forgotten flag connect
    # to the honeypot itself, which recorded the operator as an attacker.
    pull.add_argument("--ssh-port", type=int, default=62222,
                      help="admin ssh port on the honeypot (default 62222, "
                           "where deploy/honeypot-vps.sh moves sshd; 22 is "
                           "the fake SSH)")
    pull.add_argument("--state", default=None,
                      help="where byte offsets are kept "
                           "(default: $SOC_PULL_STATE or ~/.soc-pull-state.json)")
    pull.set_defaults(func=cmd_pull)

    collect = subparsers.add_parser(
        "collect", help="fetch every log of a VPS built by deploy/honeypot-vps.sh")
    check = subparsers.add_parser(
        "check-vps", help="knock on every port of the VPS and look for the records")
    for sub in (collect, check):
        sub.add_argument("--host", required=True,
                         help="ssh destination, e.g. socpull@198.51.100.10")
        sub.add_argument("--ssh-port", type=int, default=62222,
                         help="admin ssh port on the VPS (default 62222)")
        sub.add_argument("--identity", default=None,
                         help="the pull key (default: your agent/config)")
        sub.add_argument("--state", default=None,
                         help="where read positions are kept "
                              "(default ~/.soc/collect-state.json)")
    collect.add_argument("--keep-days", type=_days, default=0,
                         help="also delete every stored event older than this, "
                              "from any source (default 0: delete nothing)")
    collect.set_defaults(func=cmd_collect)
    check.add_argument("--no-ipsd", action="store_true",
                       help="the VPS was set up with INSTALL_IPSD=no")
    check.set_defaults(func=cmd_check_vps)

    stats = subparsers.add_parser("stats", help="summarise the store")
    stats.add_argument("--json", action="store_true")
    stats.set_defaults(func=cmd_stats)

    health = subparsers.add_parser("health", help="sensor liveness and error summary")
    health.add_argument("--stale-after", type=int, default=900,
                        help="seconds of silence before a sensor is 'stale'")
    health.add_argument("--json", action="store_true")
    health.set_defaults(func=cmd_health)

    correlate = subparsers.add_parser("correlate", help="find IPs seen by both sensors")
    correlate.add_argument("--window", type=int, default=60, help="bucket size in seconds")
    correlate.set_defaults(func=cmd_correlate)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
