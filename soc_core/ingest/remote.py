"""Collect every log on the honeypot VPS, losing nothing silently.

`soc-ingest collect` talks to `soc-logread`, the only command the pull key can
run on the VPS (deploy/vps/soc-logread). It asks which log files exist, then
reads each one from where it stopped last time.

Files are followed by inode, so a rotation is only a file that changed its
name, and a backlog of any length is worked off over the next runs instead of
being skipped. What can never be read (a file the VPS deleted to make room, a
line without an end) is counted and reported as lost.

The VPS is assumed to be compromised: every name and number it sends is
checked, every reply has a size limit, and no record can stop the ones after
it. See soc_core/ingest/pull.py for why the home side always initiates.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Iterator, Optional

from soc_core import credhash
from soc_core.ingest.pull import PullError, _ssh, split_records
from soc_core.mappers import cowrie, honeypot, ips, ops, vps

DEFAULT_STATE_PATH = os.path.expanduser("~/.soc/collect-state.json")

#: Health first, because it says which files the VPS deleted.
SENSORS = ("health", "honeypot", "cowrie", "ips")

CHUNK_BYTES = 8 * 1024 * 1024
#: Per sensor and run. The rest waits for the next run.
RUN_BYTES = 64 * 1024 * 1024
LIST_BYTES = 1024 * 1024
#: Stop before the disk at home is full. A stored event is about 25 times the
#: size of its log line, so a flood there arrives here multiplied.
MIN_FREE_BYTES = 2 * 1024 ** 3
MAX_STORE_BYTES = 20 * 1024 ** 3
#: How long a finished file is remembered, for the health line that says it
#: was deleted.
REMEMBER_MS = 7 * 86_400_000
TIMEOUT_SECONDS = 180

_NAME = re.compile(r"[a-z_]{1,16}\.(?:ndjson|json|log)([.-][0-9-]{1,24})?\Z")


class RemoteError(Exception):
    """The VPS could not be reached, or refused."""


class LocalError(RemoteError):
    """Something on this computer stops the run. The VPS is not to blame."""


@dataclass
class SensorReport:
    sensor: str
    #: Time of the oldest event stored in this run.
    oldest_ms: Optional[int] = None
    collisions: int = 0
    bytes_read: int = 0
    events: int = 0
    records: int = 0
    unparsed: int = 0
    own_checks: int = 0
    lost_bytes: int = 0
    behind_bytes: int = 0
    installed: bool = True
    error: Optional[str] = None

    @property
    def lossy(self) -> bool:
        return bool(self.lost_bytes or self.unparsed)


def run_capped(argv: list[str], capture_output: bool = True,
               timeout: float = TIMEOUT_SECONDS,
               limit: int = LIST_BYTES) -> subprocess.CompletedProcess:
    """subprocess.run with a limit on how much the other side may send."""
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    errors: list[bytes] = []

    def drain() -> None:
        while True:
            piece = proc.stderr.read(4096)
            if not piece:
                return
            if len(errors) < 4:
                errors.append(piece)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    timed_out = threading.Event()

    def expire() -> None:
        timed_out.set()
        proc.kill()

    timer = threading.Timer(timeout, expire)
    timer.start()
    try:
        out = proc.stdout.read(limit + 1)
        if len(out) > limit:
            proc.kill()
        code = proc.wait()
    finally:
        timer.cancel()
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    reader.join(5)
    proc.stdout.close()
    if not reader.is_alive():
        proc.stderr.close()
    if timed_out.is_set():
        raise RemoteError(f"no answer within {timeout:.0f} s")
    if len(out) > limit:
        raise RemoteError("sent more than was asked for")
    return subprocess.CompletedProcess(argv, code, out, b"".join(errors))


@contextmanager
def run_lock(path: str) -> Iterator[None]:
    """One collector at a time per state file. The system releases the lock
    when the process ends, however it ends."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    handle = open(path, "a+b")
    try:
        try:
            if os.name == "nt":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise LocalError("another collector is already running") from None
        yield
    finally:
        handle.close()


class State:
    """How far each remote file has been read: {host: {sensor: {inode: ...}}}."""

    def __init__(self, path: str) -> None:
        self.path = path
        try:
            with open(path, encoding="utf-8") as handle:
                self._data = json.load(handle)
        except FileNotFoundError:
            self._data = {}
        except (OSError, ValueError) as exc:
            # Starting over would re-read everything, which is safe but slow
            # and hides the damage. Say so instead.
            raise LocalError(f"cannot read {path}: {exc}") from None
        if not isinstance(self._data, dict):
            raise LocalError(f"{path} is not a collector state file")
        if not all(map(self._sound, self._data.values())):
            raise LocalError(f"{path} is damaged. Move it away to read every "
                             "log again; nothing is stored twice")

    @staticmethod
    def _sound(host: Any) -> bool:
        """The shape every other method relies on."""
        def files(entries: Any, *numbers: str) -> bool:
            return isinstance(entries, dict) and all(
                isinstance(e, dict) and all(type(e.get(n)) is int for n in numbers)
                for e in entries.values())

        if not isinstance(host, dict):
            return False
        gone, removed = host.get("gone", {}), host.get("removed", [])
        return (all(files(host.get(s, {}), "offset", "size") and all(
                    "head" in e for e in host.get(s, {}).values()) for s in SENSORS)
                and isinstance(gone, dict)
                and all(files(g, "accounted", "at_ms") for g in gone.values())
                and isinstance(removed, list)
                and all(isinstance(r, list) and len(r) == 3 and type(r[2]) is int
                        for r in removed)
                and files(host.get("unreported", {}), "lost_bytes", "unparsed")
                and isinstance(host.get("waiting", {}), dict)
                and all(type(v) is int for v in host.get("waiting", {}).values()))

    def files(self, host: str, sensor: str) -> dict[str, dict[str, Any]]:
        return self._data.setdefault(host, {}).setdefault(sensor, {})

    def gone(self, host: str, sensor: str) -> dict[str, dict[str, Any]]:
        """Files that disappeared: up to where each is accounted for."""
        return self._data.setdefault(host, {}).setdefault("gone", {}).setdefault(sensor, {})

    def removed(self, host: str) -> list[list[Any]]:
        """What the VPS says it deleted and no run has accounted for yet."""
        return self._data.setdefault(host, {}).setdefault("removed", [])

    def unreported(self, host: str) -> dict[str, dict[str, int]]:
        """Loss found by a run whose result is not in the store yet."""
        return self._data.setdefault(host, {}).setdefault("unreported", {})

    def waiting(self, host: str) -> dict[str, int]:
        """`oldest_ms` of what was stored since the threshold rules last ran."""
        return self._data.setdefault(host, {}).setdefault("waiting", {})

    def save(self) -> None:
        folder = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(folder, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=folder, prefix=".collect-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, indent=1, sort_keys=True)
                # On the disk before it gets its name, or a power cut can
                # leave an empty file there.
                handle.flush()
                os.fsync(handle.fileno())
            for wait in (0.1, 0.5, 2.0, None):
                try:
                    os.replace(temp, self.path)
                    return
                except PermissionError:
                    # Windows, while a virus scanner has the old file open.
                    if wait is None:
                        raise
                    time.sleep(wait)
        except BaseException:
            os.unlink(temp)
            raise


class Remote:
    """`soc-logread` on one host."""

    def __init__(self, host: str, *, port: int, identity: Optional[str] = None,
                 runner: Callable[..., subprocess.CompletedProcess] = run_capped) -> None:
        self.host, self.port, self.identity, self.runner = host, port, identity, runner

    def _call(self, command: str, limit: int) -> bytes:
        def capped(argv, capture_output, timeout):  # noqa: ARG001 - _ssh's call
            return self.runner(argv, timeout=TIMEOUT_SECONDS, limit=limit)

        try:
            done = _ssh(self.host, command, identity=self.identity, port=self.port,
                        runner=capped)
        except OSError as exc:
            raise LocalError(f"could not run ssh: {type(exc).__name__}") from None
        except subprocess.SubprocessError as exc:
            raise RemoteError(f"could not run ssh: {type(exc).__name__}") from None
        if done.returncode != 0:
            text = done.stderr.decode("ascii", "replace").strip().splitlines()
            reason = "".join(c for c in (text[-1] if text else "") if c.isprintable())
            raise RemoteError(reason[:200] or f"ssh exited with {done.returncode}")
        return done.stdout

    def list(self, sensor: str) -> Optional[list[dict[str, Any]]]:
        """The sensor's files, oldest first and the live one last. None if
        the sensor is not installed there."""
        try:
            raw = self._call(f"list {sensor}", LIST_BYTES)
        except RemoteError as exc:
            if str(exc) == "soc-logread: not installed":
                return None
            raise
        try:
            reply = json.loads(raw)
            files = [self._checked(f) for f in reply["files"]]
        except (ValueError, TypeError, KeyError, RecursionError):
            raise RemoteError("sent a file list that makes no sense") from None
        if len({f["inode"] for f in files}) != len(files):
            raise RemoteError("sent the same file twice")
        return sorted(files, key=lambda f: (f["live"], f["mtime_ns"], f["name"]))

    @staticmethod
    def _checked(entry: dict[str, Any]) -> dict[str, Any]:
        match = _NAME.match(entry["name"])
        numbers = {k: entry[k] for k in ("inode", "size", "mtime_ns")}
        head = entry["head"]
        if (not match or any(type(n) is not int or not 0 <= n < 1 << 63
                             for n in numbers.values())
                or not (head is None or re.match(r"[0-9a-f]{64}\Z", head))):
            raise ValueError
        return {"name": entry["name"], "head": head, "live": match.group(1) is None,
                **numbers}

    def read(self, sensor: str, entry: dict[str, Any], offset: int, count: int) -> bytes:
        return self._call(
            f"read {sensor} {entry['name']} {entry['inode']} {offset} {count}", count)


def _map(sensor: str, line: str,
         open_input: Optional[cowrie.OpenInput] = None) -> tuple[list[dict], list[dict], bool]:
    """(events, health records, understood) for one line."""
    if sensor == "health":
        records = vps.map_line(line)
        return [], records, bool(records)
    if sensor == "ips":
        event = ips.map_line(line)
        if event is not None:
            return [event], [], True
        record = ops.map_line(line)
        return [], [record] if record else [], record is not None
    event = (cowrie.map_line(line, open_input) if sensor == "cowrie"
             else honeypot.map_line(line))
    if event is not None:
        return [event], [], True
    return [], [], sensor == "cowrie" and cowrie.is_ignored(line)


def _check_room(store: Any) -> None:
    # Space in use, not the size of the file: the file never shrinks, and the
    # room that deleted rows leave in it is used again.
    size = store.used_bytes()
    free = shutil.disk_usage(os.path.dirname(os.path.abspath(store.path))).free
    if free < MIN_FREE_BYTES:
        raise LocalError(f"stopped: only {free / 1e9:.1f} GB free on this computer")
    if size > MAX_STORE_BYTES:
        raise LocalError(f"stopped: the event store is {size / 1e9:.0f} GB; "
                         "delete old events with --keep-days")


def _store(store: Any, sensor: str, data: bytes, report: SensorReport,
           removed: list[list[Any]], open_input: cowrie.OpenInput) -> None:
    events, sessions, records = [], {}, []
    now_ms = int(time.time() * 1000)
    for line in split_records(data):
        report.records += 1
        try:
            mapped, health, understood = _map(sensor, line, open_input)
            if sensor == "health":
                removed.extend(map(list, vps.removed_files(line)))
        except Exception:  # noqa: BLE001 - one record must not cost the rest
            report.unparsed += 1
            continue
        report.unparsed += not understood
        for record in health:
            # A sensor whose last word is from the future never goes stale.
            record["time_ms"] = min(record["time_ms"], now_ms)
            records.append(record)
        for event in mapped:
            report.oldest_ms = min(report.oldest_ms or event["time"], event["time"])
            if (event.get("src_endpoint") or {}).get("ip") == vps.CHECK_ADDRESS:
                report.own_checks += 1
            elif sensor == "cowrie" and cowrie.is_session_event(event):
                sessions[event["metadata"]["uid"]] = event
            else:
                events.append(event)
    # Sessions replace: the client fingerprint arrives after the connection.
    result = store.insert_many(events)
    report.events += result.inserted
    report.collisions += result.collisions
    report.events += store.upsert_many(sessions.values())
    if records:
        store.insert_ops_many(records)


def _start(data: bytes) -> dict[str, Any]:
    """What a file begins with, for one too short to have a `head` yet."""
    piece = data[:256]
    return {"bytes": len(piece), "sha256": hashlib.sha256(piece).hexdigest()}


def _replaced(remote: Remote, sensor: str, entry: dict[str, Any],
              seen: dict[str, Any]) -> bool:
    """Does the inode belong to another file than the one read before?"""
    if entry["size"] < seen["offset"]:
        return True
    if seen["head"]:
        return entry["head"] != seen["head"]
    start = seen.get("start")
    if not start or entry["size"] == seen["size"]:
        return False
    return _start(remote.read(sensor, entry, 0, start["bytes"])) != start


def _read_file(remote: Remote, store: Any, state: State, sensor: str,
               entry: dict[str, Any], report: SensorReport,
               removed: list[list[Any]]) -> None:
    files = state.files(remote.host, sensor)
    seen = files.get(str(entry["inode"]))
    if seen and _replaced(remote, sensor, entry, seen):
        # The number belongs to another file now, or this one was cut short.
        _forget(state, remote.host, sensor, str(entry["inode"]), report)
        seen = None
    # A finished file may still gain a line from a writer that had it open.
    # Its last unfinished line is taken once it has stopped growing.
    settled = not entry["live"] and seen is not None and seen["size"] == entry["size"]
    offset = seen["offset"] if seen else 0
    skipping = bool(seen and seen.get("skipping"))
    start = seen.get("start") if seen else None
    open_input = cowrie.OpenInput()

    def save() -> None:
        # After the write: a crash re-reads, and the event ids make that safe.
        files[str(entry["inode"])] = {
            "name": entry["name"], "offset": offset, "size": entry["size"],
            "head": entry["head"], "skipping": skipping, "start": start}
        _keep_loss(state, remote.host, report)
        state.save()

    if offset < entry["size"]:
        _check_room(store)
    while offset < entry["size"] and report.bytes_read < RUN_BYTES:
        data = remote.read(sensor, entry, offset, min(
            CHUNK_BYTES, entry["size"] - offset, RUN_BYTES - report.bytes_read))
        if not data:
            break
        report.bytes_read += len(data)
        last = offset + len(data) >= entry["size"]
        used = 0
        if skipping:
            # Inside a line longer than a chunk: drop up to its end.
            used = data.find(b"\n") + 1 or len(data)
            skipping = data[used - 1:used] != b"\n"
            report.lost_bytes += used
        end = len(data) if last and settled else data.rfind(b"\n") + 1
        if end > used:
            _store(store, sensor, data[used:end], report, removed, open_input)
            used = end
        elif used == 0:
            if len(data) < CHUNK_BYTES:
                break  # an unfinished line
            report.lost_bytes += len(data)
            used, skipping = len(data), True
        if offset == 0:
            start = _start(data[:used])
        offset += used
        save()
        if last:
            break
    save()
    if report.bytes_read >= RUN_BYTES:
        report.behind_bytes += entry["size"] - offset


def _keep_loss(state: State, host: str, report: SensorReport) -> None:
    """Loss, and how old the new events are, are noted with the read position
    they belong to. A run that dies before it reports or evaluates leaves
    both for the next one."""
    if report.oldest_ms is not None:
        waiting = state.waiting(host)
        waiting["oldest_ms"] = min(report.oldest_ms,
                                   waiting.get("oldest_ms", report.oldest_ms))
    if report.lossy:
        state.unreported(host)[report.sensor] = {
            "lost_bytes": report.lost_bytes, "unparsed": report.unparsed}


def _forget(state: State, host: str, sensor: str, inode: str,
            report: SensorReport) -> None:
    """A file is gone. Count what was known of it and not read."""
    seen = state.files(host, sensor).pop(inode)
    report.lost_bytes += max(0, seen["size"] - seen["offset"])
    state.gone(host, sensor)[inode] = {
        "accounted": max(seen["size"], seen["offset"]), "at_ms": int(time.time() * 1000)}


def _settle_removed(remote: Remote, state: State, sensor: str,
                    listed: dict[str, dict[str, Any]], report: SensorReport) -> None:
    """Count the unread part of every file the VPS says it deleted.

    Its number may already belong to a new file, and the message may come
    before or after the run in which the file was missing.
    """
    host = remote.host
    files, gone = state.files(host, sensor), state.gone(host, sensor)
    pending = state.removed(host)
    # Asked first: this can fail, and nothing must be counted before it does.
    still_there = {
        inode for inode in {str(r[1]) for r in pending if r[0] == sensor}
        if inode in files and inode in listed
        and not _replaced(remote, sensor, listed[inode], files[inode])}
    for name, number, size in [r for r in pending if r[0] == sensor]:
        inode = str(number)
        ended = inode in files and inode not in still_there
        # Two files had this number and both are gone: the size tells which.
        if inode in gone and not (ended and files[inode]["size"] == size):
            accounted = gone.pop(inode)["accounted"]
        elif ended:
            accounted = files.pop(inode)["offset"]
        else:
            accounted = 0
        report.lost_bytes += max(0, size - accounted)
    pending[:] = [r for r in pending if r[0] != sensor]
    for inode in [i for i in files if i not in listed]:
        _forget(state, host, sensor, inode, report)
    oldest = int(time.time() * 1000) - REMEMBER_MS
    for inode in [i for i, g in gone.items() if g["at_ms"] < oldest]:
        del gone[inode]


def collect_sensor(remote: Remote, store: Any, state: State, sensor: str) -> SensorReport:
    earlier = state.unreported(remote.host).get(sensor, {})
    report = SensorReport(sensor, lost_bytes=earlier.get("lost_bytes", 0),
                          unparsed=earlier.get("unparsed", 0))
    for attempt in (1, 2):
        try:
            listed = remote.list(sensor)
            if listed is None:
                report.installed = False
                break
            _settle_removed(remote, state, sensor,
                            {str(f["inode"]): f for f in listed}, report)
            _keep_loss(state, remote.host, report)
            state.save()
            for entry in listed:
                _read_file(remote, store, state, sensor, entry, report,
                           state.removed(remote.host))
        except LocalError:
            raise
        except RemoteError as exc:
            # Rotated between the list and the read: look again, once.
            if attempt == 1 and str(exc) in ("soc-logread: file was rotated",
                                             "soc-logread: cannot open file"):
                continue
            report.error = str(exc)
        break
    return report


def collect(remote: Remote, store: Any, state: State) -> list[SensorReport]:
    """One run over every sensor. Stops early if the VPS is unreachable."""
    # Fail before anything is read: without its key or rules the mapper turns
    # every record away, and the read position would still move on.
    credhash.ensure_key()
    cowrie.command_rules()
    # The IPS log carries local time without a zone, and the VPS is on UTC.
    os.environ.setdefault("SOC_IPS_LOG_TZ", "UTC")
    reports = []
    for sensor in SENSORS:
        reports.append(collect_sensor(remote, store, state, sensor))
        if reports[-1].error and len(reports) == 1:
            break
    return reports


def collect_and_record(remote: Remote, store: Any, state: State) -> list[SensorReport]:
    """`collect`, with the outcome stored for the health view.

    `pull_failed` means the VPS did not answer, `pull_stopped` that something
    here is wrong, and `pull_loss` is added to either when records were lost
    or not understood.
    """
    now_ms = int(time.time() * 1000)

    def note(level: str, kind: str, text: str) -> None:
        store.insert_ops(vps.record("collector", level, kind, text, now_ms))

    try:
        # A read position is only saved once the events before it are safe.
        store.sync_every_commit()
        reports = collect(remote, store, state)
    except (OSError, ValueError, RuntimeError, sqlite3.Error, LocalError) as exc:
        text = f"cannot collect: {exc}"
        try:
            note("ERROR", "pull_stopped", text)
        except sqlite3.Error:
            pass  # the store itself is what failed; the caller prints why
        raise LocalError(text) from exc
    text = "; ".join(summary(r) for r in reports if r.installed)
    try:
        if any(r.lossy for r in reports):
            note("ERROR", "pull_loss",
                 "; ".join(summary(r) for r in reports if r.lossy))
        # Only the first request says whether the VPS can be reached at all.
        if reports[0].error is not None:
            note("ERROR", "pull_failed", text)
        else:
            note("WARNING" if any(r.error for r in reports) else "INFO", "pull_ok", text)
    except sqlite3.Error as exc:
        raise LocalError(f"cannot store the result: {exc}") from exc
    for report in reports:
        state.unreported(remote.host).pop(report.sensor, None)
    state.save()
    return reports


def summary(report: SensorReport) -> str:
    parts = Counter({"new events": report.events, "own checks": report.own_checks,
                     "unreadable lines": report.unparsed, "bytes lost": report.lost_bytes,
                     "identical records merged": report.collisions,
                     "bytes still to fetch": report.behind_bytes})
    text = ", ".join(f"{n} {what}" for what, n in parts.items() if n) or "nothing new"
    return f"{report.sensor}: " + (f"{report.error} ({text})" if report.error else text)


__all__ = ["LocalError", "PullError", "Remote", "RemoteError", "SensorReport", "State", "collect",
           "collect_and_record", "run_lock", "summary"]
