"""Fetch honeypot observations over SSH. The home side initiates, always.

The direction is the design. A box built to be attacked must not hold a
credential that reaches anything of yours, and must not be able to open a
connection inward. So the SIEM reaches out, reads, and disconnects; the
honeypot knows nothing about home.

That rules out the tidier-looking options. A push over a tunnel would mean
the honeypot holding a key to your network. Running the collector on the VPS
would mean the SIEM sitting on the box you are inviting attackers onto.
Pulling is slower and less elegant and it is the one that fails safe.

State is a byte offset per host, kept locally, alongside the remote file's
inode. Re-running fetches only what is new.

Rotation is detected by **inode**, not by size. Size alone was the first
implementation and it is wrong in the ordinary case: `rotated = size < offset`
only fires while the new file is still smaller than the old offset. Under
logrotate's copytruncate, a log rotated at 03:00 has usually grown past
yesterday's offset by mid-morning, so the check passes, `tail -c +N` skips
everything before N, and the run reports success. Measured against a 2,000
line file with a stale 20,000-byte offset: 1,623 lines silently dropped,
`rotated=False`, no warning.

Three signals, because no two of them cover every case:

* **inode** changes when the file is replaced (logrotate's default `create`).
* **size below our offset** catches truncate-in-place before the file regrows.
* **a fingerprint of the first bytes** catches the case neither of the others
  can see: truncated in place, same inode, already grown past our offset.

The third depends on the remote having both `head` and `cksum`. When it
does not, there is no fingerprint and the run says so (`PullResult.warnings`)
rather than carrying on with two signals and no notice -- which it did, in
the worst possible way: `head` missing but `cksum` present made
`head -c 256 f | cksum` hash empty input and print the same value for every
file, so the comparison was alive, meaningless, and silent.

The third is not belt-and-braces, it is load-bearing, and it is what
filebeat and fluentd use for the same reason. A copytruncate'd log pulled
the following afternoon has the same inode and a larger size than
yesterday's offset -- identical, by those two signals, to a file that simply
grew. Only the content at the head tells them apart.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import Iterable, Optional

ON_WINDOWS = os.name == "nt"

DEFAULT_STATE_PATH = os.environ.get(
    "SOC_PULL_STATE", os.path.expanduser("~/.soc-pull-state.json"))

#: Give up on a remote that is not answering. A honeypot under heavy load,
#: or being rebuilt, must not hang the collector indefinitely.
SSH_TIMEOUT_SECONDS = 60

#: Bytes fetched in one run. A honeypot that has been collecting for a month
#: while nobody looked should not try to stream the whole log into memory.
MAX_FETCH_BYTES = 32 * 1024 * 1024

#: Bytes of the file head hashed to fingerprint it. Long enough that two
#: different logs will not collide on it, short enough to cost nothing.
#: A file shorter than this has no stable fingerprint yet -- its head
#: changes as it grows -- so the comparison is skipped until it reaches
#: this size, which is how filebeat handles the same problem.
FINGERPRINT_BYTES = 256


@dataclass
class PullResult:
    host: str
    fetched_bytes: int
    lines: int
    rotated: bool
    offset: int
    error: Optional[str] = None
    #: Bytes deliberately skipped because the backlog exceeded
    #: MAX_FETCH_BYTES. A comment used to claim this was "visible in the
    #: result" while there was no field to see it in, so a run that dropped
    #: a month of observations looked identical to one that dropped none.
    skipped_bytes: int = 0
    #: The whole lines fetched. Previously handed back through a function
    #: attribute (`fetch.last_lines`), which is not reentrant, is not
    #: thread-safe, and was left stale by three early returns -- any caller
    #: hitting one of those got the *previous* run's lines.
    lines_text: list[str] = field(default_factory=list)
    #: Conditions that did not fail the pull but degraded it -- today, a
    #: remote with no usable head fingerprint, which silently disables one
    #: of the three rotation signals. Callers are expected to print these;
    #: `cmd_pull` does.
    warnings: list[str] = field(default_factory=list)


class PullState:
    """Byte offset and remote inode per (host, path), on local disk.

    The inode is what makes rotation detectable. Stored files written by an
    older version carry no inode; `inode()` returns None for those and the
    first run after upgrading falls back to the size check, then records one.
    """

    def __init__(self, path: str = DEFAULT_STATE_PATH) -> None:
        self.path = path
        self._data: dict[str, dict] = {}
        #: Keys this object has written since construction. `save()` merges
        #: the file on disk with *only* these, so a concurrent pull of a
        #: different host does not lose its offset to our snapshot.
        self._dirty: set[str] = set()
        self._load()

    def _load(self) -> None:
        """Read the state file, discarding anything that is not the shape.

        Malformed JSON was already handled. Malformed-but-*valid* JSON was
        not, and it was worse: a top-level list, or an entry that is a
        string rather than a mapping, raised AttributeError out of
        `offset()` -- in the middle of a pull, with no handler anywhere up
        the stack. Unlike a bad log line there is no way to skip past it,
        so the collector stayed down until somebody deleted the file by
        hand. Reachable from a half-written file or a concurrent save.

        Entries are validated individually, so one corrupt host costs that
        host a replay rather than costing every host its offset.
        """
        self._data = self._read_file()

    def _read_file(self) -> dict[str, dict]:
        """Parse the state file into validated entries, or {}.

        Used by `_load` at construction and again inside `save()`, which
        has to see what other writers have put there since.
        """
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        clean: dict[str, dict] = {}
        for key, entry in raw.items():
            if not isinstance(key, str) or not isinstance(entry, dict):
                continue
            try:
                offset = int(entry.get("offset", 0))
            except (TypeError, ValueError):
                continue
            if offset < 0:
                # A negative offset produced `tail -c +-4`, which GNU tail
                # rejects, so the host errored on every run until the file
                # was edited by hand.
                continue
            kept: dict = {"offset": offset}
            for field_name in ("inode", "head"):
                value = entry.get(field_name)
                if isinstance(value, (str, int)) and str(value):
                    kept[field_name] = str(value)
            clean[key] = kept
        return clean

    #: How long `save()` waits for another writer's lock before giving up
    #: and merging anyway. Short, because the critical section is a small
    #: read-merge-write and a pull must never block on bookkeeping.
    LOCK_TIMEOUT_SECONDS = 5.0

    def _acquire_lock(self) -> Optional[str]:
        """Take an exclusive lock file, or return None on timeout.

        `O_CREAT | O_EXCL` rather than fcntl, because this also has to work
        where the collector is driven from Windows. A lock left behind by a
        process that was killed mid-save is broken after
        LOCK_TIMEOUT_SECONDS by age, so a crash cannot wedge every later
        save permanently.
        """
        import time
        lock_path = self.path + ".lock"
        deadline = time.monotonic() + self.LOCK_TIMEOUT_SECONDS
        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                return lock_path
            except FileExistsError:
                try:
                    age = time.time() - os.path.getmtime(lock_path)
                    if age > self.LOCK_TIMEOUT_SECONDS:
                        os.unlink(lock_path)
                        continue
                except OSError:
                    # The lock exists to O_EXCL but cannot be stat'd -- a
                    # dangling symlink at the lock path is the reachable
                    # case. This used to `continue` without touching the
                    # deadline or sleeping, which is an unbounded spin at
                    # 100% CPU: the one path in this module with no bound,
                    # inside the very function whose timeout is documented
                    # as making a crash unable to wedge later saves.
                    # Fall through to the sleep and the deadline instead.
                    pass
            except OSError as exc:
                # Windows says "permission denied" for a lock file that its
                # holder is just deleting: wait, as for one that exists.
                # Otherwise: an unwritable directory, a read-only filesystem.
                # The save below will fail for the same reason and report it;
                # do not turn that into a lock-acquisition error here.
                if not (ON_WINDOWS and isinstance(exc, PermissionError)):
                    return None
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.01)

    def save(self) -> None:
        """Merge this object's writes into the file on disk.

        Not a whole-dict overwrite. `self._data` is a snapshot taken at
        construction plus whatever this object recorded, so writing it out
        wholesale discarded any offset another process had recorded for a
        *different* host in between -- the obvious cron layout, one process
        per honeypot, all sharing one state file. The loss is silent and
        costs that host a re-read of its log.

        So: take a lock, re-read the file, overlay only the keys this
        object actually touched, and replace atomically. If the lock cannot
        be taken within LOCK_TIMEOUT_SECONDS the merge still happens, which
        narrows the window to the read-merge-write itself rather than
        closing it; a save that loses that race costs one host one re-read.

        So: not a mutual-exclusion guarantee, and it is not claimed as one.
        A lock older than LOCK_TIMEOUT_SECONDS is broken on the assumption
        the holder died, and two waiters can break the same one. What is
        guaranteed is that no save discards a key it never wrote, which is
        what the overwrite did on every run.
        """
        directory = os.path.dirname(os.path.abspath(self.path))
        if directory:
            os.makedirs(directory, exist_ok=True)
        lock_path = self._acquire_lock()
        try:
            merged = self._read_file()
            for key, entry in self._data.items():
                # Keys we wrote win. Keys we only read stay as they are on
                # disk, so a concurrent writer's newer offset survives.
                if key in self._dirty or key not in merged:
                    merged[key] = entry
            self._data = merged
            # Unique temp name per writer. A fixed `self.path + ".tmp"` is
            # shared by every process polling any host, so concurrent saves
            # raced: os.replace raised FileNotFoundError out of save() --
            # after the database write, so the offset was lost and a
            # traceback surfaced.
            import tempfile
            fd, tmp = tempfile.mkstemp(
                dir=directory or ".",
                prefix=os.path.basename(self.path) + ".", suffix=".tmp")
            os.close(fd)
            with open(tmp, "w", encoding="utf-8") as handle:
                json.dump(self._data, handle, indent=2, sort_keys=True)
            os.replace(tmp, self.path)
        finally:
            if lock_path:
                try:
                    os.unlink(lock_path)
                except OSError:
                    pass

    @staticmethod
    def _key(host: str, path: str) -> str:
        """A key that cannot collide.

        `f"{host}:{path}"` meant ("root@h", "/var/log:rotated/a.ndjson") and
        ("root@h:/var/log", "rotated/a.ndjson") produced the same string, so
        two different targets shared one offset and one inode -- and the
        inode mismatch then read as a rotation on every alternating run.
        A JSON pair cannot be ambiguous about where the host ends.

        Changing the format orphans existing state entries, so the first
        pull after upgrading re-reads each log from the top. That is a
        one-off replay, not data loss: event uids are content-derived, so
        the re-read is deduplicated at insert. Preferred over a migration
        that would have to guess where the host ended in the old key --
        which is the ambiguity being removed.
        """
        return json.dumps([host, path], separators=(",", ":"))

    def offset(self, host: str, path: str) -> int:
        return int(self._data.get(self._key(host, path), {}).get("offset", 0))

    def inode(self, host: str, path: str) -> Optional[str]:
        """The inode seen last run, or None if unknown."""
        value = self._data.get(self._key(host, path), {}).get("inode")
        return str(value) if value not in (None, "") else None

    def head(self, host: str, path: str) -> Optional[str]:
        """Head fingerprint from last run, or None if it was not stable.

        None when the file was shorter than FINGERPRINT_BYTES at the time,
        because a short file's head changes as it grows and comparing it
        would read ordinary growth as rotation.
        """
        value = self._data.get(self._key(host, path), {}).get("head")
        return str(value) if value not in (None, "") else None

    def record(self, host: str, path: str, offset: int,
               inode: Optional[str] = None, head: Optional[str] = None,
               size: int = 0) -> None:
        entry: dict = {"offset": offset}
        if inode:
            entry["inode"] = inode
        # Only store a fingerprint taken over a full-length head. Below that
        # it is not yet stable.
        if head and size >= FINGERPRINT_BYTES:
            entry["head"] = head
        key = self._key(host, path)
        self._data[key] = entry
        self._dirty.add(key)


class PullError(ValueError):
    """A pull that must not be attempted."""


def _check_host(host: str) -> str:
    """Refuse a host string ssh would interpret as an option.

    `host` reaches argv unquoted and ssh has no `--` separator, so a value
    beginning with `-` is consumed as a flag: `-oProxyCommand=...` makes ssh
    run an arbitrary command locally. Today the value comes from an operator
    on the command line, which is why this was only latent -- but the host
    list is exactly the kind of thing that moves into a config file, and the
    module had no test coverage at all to catch it when it did.
    """
    if not host or host.startswith("-"):
        raise PullError(
            f"refusing to connect: host {host!r} would be read by ssh as an "
            f"option, not a destination")
    if any(c.isspace() for c in host):
        raise PullError(f"refusing to connect: host {host!r} contains whitespace")
    return host


def _ssh(host: str, command: str, identity: Optional[str] = None,
         port: int = 22, runner=subprocess.run) -> subprocess.CompletedProcess:
    argv = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        # The far end is a box the design assumes is compromised. Forwarding
        # turned on in the operator's ~/.ssh/config (ForwardAgent yes is a
        # common convenience) would hand it the agent's keys. Command-line
        # -o options win over the config file.
        "-o", "ForwardAgent=no",
        "-o", "ForwardX11=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "PermitLocalCommand=no",
        "-o", f"ConnectTimeout={SSH_TIMEOUT_SECONDS}",
        "-p", str(port),
    ]
    if identity:
        # IdentitiesOnly, so an agent holding other keys does not offer them
        # to a box whose whole purpose is being compromised.
        argv += ["-i", identity, "-o", "IdentitiesOnly=yes"]
    argv += [_check_host(host), command]
    return runner(argv, capture_output=True, timeout=SSH_TIMEOUT_SECONDS + 30)


@dataclass
class RemoteStat:
    """What one probe of the remote log tells us."""

    size: int
    inode: Optional[str] = None
    #: cksum of the first FINGERPRINT_BYTES, or None if unavailable. None
    #: covers both "the remote has no cksum" and "cksum ran but hashed
    #: nothing" -- see `fingerprint_bytes`.
    head: Optional[str] = None
    #: How many bytes the fingerprint was actually taken over, or None if
    #: the remote reported no fingerprint at all.
    #:
    #: This field exists because the fingerprint used to fail open. On a
    #: remote with `cksum` but no `head`, `head -c 256 f | cksum` hashes
    #: empty input and prints `4294967295 0` -- the *same* value for every
    #: file, verified against /bin/sh. Stored as a fingerprint it made
    #: rotation-by-fingerprint permanently dead with no warning, and a
    #: remote that later gained `head` flipped the value and forced a full
    #: re-read. A byte count of 0 over a non-empty file is how that case
    #: is told apart from a real hash.
    fingerprint_bytes: Optional[int] = None
    #: Set when the path cannot be pulled at all -- today, a path that is
    #: not a regular file. Distinct from `remote_stat` returning None,
    #: which means the probe itself gave no usable answer.
    error: Optional[str] = None

    @property
    def fingerprint_usable(self) -> bool:
        """True only if `head` is a hash of real bytes."""
        return bool(self.head) and bool(self.fingerprint_bytes)


def remote_stat(host: str, path: str, **kw) -> Optional["RemoteStat"]:
    """Size, inode and head fingerprint of the remote log, or None.

    One round trip for all three, because two would leave a window in which
    the file rotates between them -- which is the exact event this is here
    to notice.

    `stat -c` is GNU; BSD/macOS use `stat -f`. Both are attempted and the
    reply is parsed loosely, so a remote with neither still yields a size
    from `wc -c` and simply loses inode-based rotation detection rather than
    failing the pull.
    """
    quoted = shlex.quote(path)
    # One round trip for all three, because two would leave a window in
    # which the file rotates between them -- the exact event this exists to
    # notice. cksum is in POSIX; md5sum and sha1sum are not everywhere.
    # Readability is checked first and the result is labelled, because the
    # exit status of the chain is useless here: it ends in `cksum`, which
    # succeeds on empty input, so a missing file returned rc=0 with
    # `4294967295 0` on stdout. That parsed as a 4 GiB file with inode "0",
    # which then reported four billion bytes "deliberately skipped" and
    # poisoned the stored state. The documented `cannot read` error was
    # unreachable.
    #
    # The fingerprint line is also labelled, so a remote with no `cksum` at
    # all degrades to size-and-inode rather than failing the whole pull --
    # which it did, because stdout was discarded whenever the status was
    # non-zero and `cksum` missing makes it 127.
    #
    # The `! -f` guard is the difference between a probe and a denial of
    # service. `[ -r fifo ]` is true and `stat` answers, so the old probe
    # ran on to `head -c 256 fifo`, which blocks until somebody writes --
    # under the real `_ssh` that is a 90 second stall, then an exception,
    # on every run. Replacing the log with a FIFO is therefore a
    # one-command hold from a host this module's own threat model assumes
    # is compromised. Verified against /bin/sh: a FIFO with no writer hangs
    # the unguarded probe indefinitely; `[ -f ]` is false for it, false for
    # a directory, and true for a regular file and a symlink to one.
    #
    # It also turns a directory at the path into a clean reported error
    # here, instead of a failure three steps later at `tail` -- which is
    # where it used to surface, on a run that had fetched nothing.
    probe = (
        f"if [ ! -r {quoted} ]; then echo 'SOCPULL unreadable'; exit 0; fi; "
        f"if [ ! -f {quoted} ]; then echo 'SOCPULL notregular'; exit 0; fi; "
        f"printf 'SOCPULL size '; "
        # -L, because the rest of the probe disagrees without it.
        # `[ -f ]`, `head` and `tail` all follow a symlink; bare `stat` does
        # not. For the ordinary /var/log/honeypot.ndjson -> /srv/current.log
        # layout that meant the size and inode of the *link* (70 bytes) and
        # the data of the target: every run after the first saw
        # size < offset, declared a rotation, reset to zero and re-transferred
        # the whole file, telling the operator it had rotated each time. The
        # fingerprint was never stored either, and the degraded-fingerprint
        # warning was suppressed by the same wrong size.
        f"{{ stat -Lc '%s %i' {quoted} 2>/dev/null || "
        f"stat -Lf '%z %i' {quoted} 2>/dev/null || "
        f"wc -c < {quoted}; }}; "
        f"printf 'SOCPULL head '; "
        f"{{ head -c {FINGERPRINT_BYTES} {quoted} 2>/dev/null | cksum; }} "
        f"2>/dev/null || echo 'none'"
    )
    try:
        result = _ssh(host, probe, **kw)
    except (subprocess.SubprocessError, OSError):
        # A timeout, a missing ssh binary, a refused connection. The whole
        # point of PullResult.error is that these are reportable; letting
        # them propagate skipped state.save() and printed a traceback.
        return None
    text = (result.stdout or b"").decode("utf-8", "replace")
    if not text.strip():
        return None

    size: Optional[int] = None
    inode: Optional[str] = None
    head: Optional[str] = None
    head_bytes: Optional[int] = None
    for row in text.splitlines():
        row = row.strip()
        if row == "SOCPULL unreadable":
            return None
        if row == "SOCPULL notregular":
            return RemoteStat(
                size=0,
                error=f"{path} on {host} is not a regular file; refusing to "
                      f"read it (a FIFO would hang the collector, a "
                      f"directory cannot be tailed)")
        if row.startswith("SOCPULL size "):
            parts = row[len("SOCPULL size "):].split()
            if parts:
                try:
                    size = int(parts[0])
                except ValueError:
                    return None
            if len(parts) > 1 and parts[1].isdigit():
                inode = parts[1]
        elif row.startswith("SOCPULL head "):
            # `cksum` prints "<checksum> <bytes read>". The byte count is
            # parsed, not discarded, because it is the only thing that
            # separates a real fingerprint from the hash of empty input --
            # which a remote with `cksum` but no `head` produces for every
            # file alike.
            parts = row[len("SOCPULL head "):].split()
            if parts and parts[0].isdigit():
                head = parts[0]
                if len(parts) > 1 and parts[1].isdigit():
                    head_bytes = int(parts[1])
                else:
                    # No byte count to check against. Refuse the
                    # fingerprint rather than trust it: an unverifiable
                    # hash is exactly how the hash-of-nothing got stored.
                    head_bytes = 0
    if size is None:
        return None
    if not head_bytes:
        # Either no fingerprint was reported, or it was taken over zero
        # bytes. Do not pass a hash of nothing on as a fingerprint.
        head = None
    return RemoteStat(size=size, inode=inode, head=head,
                      fingerprint_bytes=head_bytes)


def remote_size(host: str, path: str, **kw) -> Optional[int]:
    """Size of the remote log, or None if it cannot be read.

    Kept as a thin wrapper: it is the narrower question and reads better at
    call sites that only want the size.
    """
    stat = remote_stat(host, path, **kw)
    if stat is None or stat.error:
        return None
    return stat.size


def fetch(host: str, path: str, state: PullState, **kw) -> PullResult:
    """Fetch new bytes since the last run, including the tail of a rotated file.

    Rotation used to lose data silently. Anything written between the last
    pull and the rotation went into the rotated file, the pull restarted the
    new file from zero, and nothing said so. Now, when the file was replaced
    (new inode) and `<path>.1` still carries the old inode -- logrotate's
    `create` + `delaycompress` layout, which deploy/honeypot-vps.sh sets up
    -- the rest of it is fetched from the stored offset first. When it cannot
    be, the result carries a warning instead of staying quiet.
    """
    previous_offset = state.offset(host, path)
    previous_inode = state.inode(host, path)
    result = _fetch_one(host, path, state, **kw)
    if result.error or not result.rotated or previous_offset == 0:
        return result

    if not previous_inode or state.inode(host, path) == previous_inode:
        result.warnings.append(
            f"{path} was rotated in place (same inode); anything written "
            f"after the last pull and before the rotation was not collected. "
            f"Use logrotate `create` rather than `copytruncate`.")
        return result

    rotated_path = path + ".1"
    old = remote_stat(host, rotated_path, **kw)
    if old is None or old.error or old.inode != previous_inode:
        result.warnings.append(
            f"{path} was rotated and {rotated_path} is not the previous file "
            f"(missing, compressed, or already rotated again); anything "
            f"written after the last pull and before the rotation was not "
            f"collected")
        return result
    if old.size <= previous_offset:
        return result

    window = min(old.size - previous_offset, MAX_FETCH_BYTES)
    command = (f"tail -c +{previous_offset + 1} {shlex.quote(rotated_path)} "
               f"| head -c {window}")
    try:
        fetched = _ssh(host, command, **kw)
    except (subprocess.SubprocessError, OSError) as exc:
        result.warnings.append(
            f"could not read the rest of {rotated_path}: {type(exc).__name__}")
        return result
    data = (fetched.stdout or b"")[:window]
    consumed = data.rfind(b"\n") + 1
    recovered = split_records(data[:consumed])
    result.lines_text = recovered + result.lines_text
    result.lines += len(recovered)
    result.fetched_bytes += len(data)
    result.warnings.append(
        f"recovered {len(recovered)} line(s) from {rotated_path} written "
        f"before the rotation")
    if window < old.size - previous_offset:
        result.skipped_bytes += old.size - previous_offset - window
    return result


def split_records(data: bytes) -> list[str]:
    """Whole NDJSON records from `data`, split on b"\\n" only.

    `str.splitlines()` also breaks on U+2028, U+2029, U+0085, \\x1c-\\x1e,
    \\v and \\f. The honeypot writes with ensure_ascii=False, so those reach
    the log unescaped inside attacker-controlled strings, and a splitlines()
    pull cut such a record into fragments that each failed to parse: an
    attacker could make their own observation disappear by ending a payload
    with U+2028. JSON forbids a raw \\n inside a string, so b"\\n" is the
    only record boundary. A trailing \\r (CRLF) is dropped.
    """
    out = []
    for raw in data.split(b"\n"):
        if raw.endswith(b"\r"):
            raw = raw[:-1]
        line = raw.decode("utf-8", errors="replace")
        if line.strip():
            out.append(line)
    return out


def _fetch_one(host: str, path: str, state: PullState, **kw) -> PullResult:
    """Fetch new bytes since the last run, from `path` alone.

    Rotation is detected by inode first and size second:

    * **Inode changed** -- the file was replaced (logrotate's default
      `create` mode, or a move-and-recreate). Start from zero.
    * **Inode unchanged, size below our offset** -- the file was truncated in
      place (`copytruncate`) and has not yet grown past where we were. Start
      from zero.
    * **Inode unchanged, size at or above our offset** -- ordinary growth.

    The second case is the only one the previous implementation handled, and
    it is the narrow one. Under copytruncate a log rotated overnight is
    usually larger than yesterday's offset by the time anyone pulls, so the
    size check passed and `tail -c +N` skipped the entire new file up to N.
    The run reported success with `rotated=False`.
    """
    stat = remote_stat(host, path, **kw)
    if stat is None or stat.error:
        # Both are failed pulls that fetched nothing, so skipped_bytes
        # stays at its 0 default. A non-regular path used to reach `tail`
        # and be reported there with a computed skip window, claiming
        # bytes were deliberately skipped by a run that transferred none.
        detail = (stat.error if stat is not None and stat.error
                  else f"cannot read {path} on {host}")
        return PullResult(host, 0, 0, False, state.offset(host, path),
                          error=detail)
    size, inode, head = stat.size, stat.inode, stat.head

    warnings: list[str] = []
    if not stat.fingerprint_usable and size >= FINGERPRINT_BYTES:
        # Say it out loud. One of the three rotation signals is off, and
        # the one that is off is the only one that can see a copytruncate
        # that has already regrown past our offset.
        warnings.append(
            f"no usable head fingerprint from {host}: the remote is missing "
            f"`head` or `cksum`, so rotation detection falls back to inode "
            f"and size and cannot see a truncate-in-place that has already "
            f"regrown past the stored offset")

    offset = state.offset(host, path)
    previous_inode = state.inode(host, path)
    previous_head = state.head(host, path)

    replaced = bool(inode and previous_inode and inode != previous_inode)
    truncated = size < offset
    # The case neither of the other two can see: truncated in place, same
    # inode, already regrown past our offset. Only the head distinguishes it
    # from ordinary growth.
    #
    # The `size >= FINGERPRINT_BYTES` term here is redundant insurance, not
    # the protection: `record()` already refuses to store a fingerprint
    # taken over a short head, so `previous_head` is None for exactly those
    # files and this cannot fire. Mutation testing confirmed it -- removing
    # this term alone changes no behaviour. It is kept because the two
    # guards state the same invariant from both ends, and a future caller
    # that records a fingerprint eagerly would otherwise reintroduce "every
    # append to a short log is a rotation" silently.
    #
    # KNOWN GAP, not covered by any of the three signals: a log whose first
    # 256 bytes are identical across a rotation -- a fixed header, or a
    # honeypot whose first record each day is the same scanner hitting the
    # same port. Same inode, larger size, same head reads as ordinary
    # growth and the start of the new file is skipped. Closing it needs a
    # fingerprint anchored at the resume offset rather than at byte zero,
    # which is a larger change than this one.
    rewritten = bool(
        previous_head and head and size >= FINGERPRINT_BYTES
        and head != previous_head
    )
    rotated = replaced or truncated or rewritten
    if rotated:
        offset = 0

    if size == offset:
        state.record(host, path, offset, inode, head, size)
        return PullResult(host, 0, 0, rotated, offset, warnings=warnings)

    skipped = 0
    capped = size - offset > MAX_FETCH_BYTES
    if capped:
        # Take the most recent window rather than everything, and say how
        # much was left behind. The previous comment claimed the skip was
        # "visible in the result" when PullResult had no field for it.
        skipped = (size - MAX_FETCH_BYTES) - offset
        offset = size - MAX_FETCH_BYTES

    start = offset
    # Under the cap, fetch one byte of context before the window. It is the
    # only way to tell "the window happens to begin at a record boundary"
    # from "the window begins mid-record": if that byte is a newline the
    # window is already aligned and nothing needs discarding. Without it,
    # aligning the window would throw away the first whole line in the
    # aligned case. `start` is always above 0 when capped, because the cap
    # only trips when `size` exceeds MAX_FETCH_BYTES.
    probe_offset = start - 1 if capped else start

    quoted = shlex.quote(path)
    try:
        # Bounded on both ends. `tail -c +N` alone returns whatever the
        # remote has *now*, and the remote is assumed compromised: a file
        # reported as 500 bytes then grown to 800 KB was fetched whole into
        # memory and recorded an offset past the probed size, which the next
        # run read as a rotation. `head -c` caps the transfer at the window
        # that was probed; the slice below enforces it even if the remote's
        # `head` does not.
        result = _ssh(host, f"tail -c +{probe_offset + 1} {quoted} | "
                            f"head -c {size - probe_offset}", **kw)
    except (subprocess.SubprocessError, OSError) as exc:
        return PullResult(host, 0, 0, rotated, state.offset(host, path),
                          error=f"{type(exc).__name__}: {exc}",
                          warnings=warnings)
    if result.returncode != 0:
        detail = (result.stderr or b"").decode("utf-8", "replace").strip()
        # skipped_bytes is deliberately 0 here: nothing was fetched, so
        # nothing was skipped. Reporting the computed window on a failed
        # pull claimed tens of megabytes were "deliberately skipped" when
        # the transfer never happened -- the same bogus accounting the
        # 4 GiB phantom produced, one branch over.
        return PullResult(host, 0, 0, rotated, state.offset(host, path),
                          error=detail or "ssh failed", warnings=warnings)

    data = (result.stdout or b"")[:size - probe_offset]
    fetched = len(data)
    if not data and result.stderr:
        # The pipeline's status is `head`'s, so a failing `tail` (file gone
        # between the probe and the fetch) exits 0. Its stderr is the signal.
        detail = result.stderr.decode("utf-8", "replace").strip()
        return PullResult(host, 0, 0, rotated, state.offset(host, path),
                          error=detail or "remote tail failed", warnings=warnings)
    if capped:
        # The capped window starts at `size - MAX_FETCH_BYTES`, which is an
        # arbitrary byte and so almost never a record boundary. Everything
        # up to the first newline is the tail end of a record whose
        # beginning was in the part we skipped: a fragment, not a line.
        #
        # It used to be counted in `result.lines` and handed to the mapper,
        # which rejected it -- so an oversized backlog reported one line
        # more than it delivered, and the loss showed up only as an
        # "unparsed" note. Advance past it and count it as skipped, which
        # is what it is.
        boundary = data.find(b"\n")
        if boundary >= 0:
            drop = boundary + 1
            aligned = probe_offset + drop
            # Zero when the window was already aligned: the context byte
            # was itself the newline.
            skipped += aligned - start
            offset = aligned
            data = data[drop:]
        # If there is no newline in the whole window, nothing can be
        # salvaged from it; the no-progress guard below reports that.
    # Only whole lines, and the split is done in BYTES.
    #
    # It used to decode first with errors="replace", find the newline in the
    # decoded string, then re-encode to measure the offset. Every invalid
    # byte becomes U+FFFD, which is three bytes, so the recorded offset ran
    # ahead of what was actually read -- and honeypot payloads are raw
    # attacker bytes, so invalid UTF-8 is the normal case, not the edge one.
    # The drift accumulated across pulls and silently ate bytes from the
    # start of each subsequent fetch, which also voided the whole-lines
    # guarantee: the next pull began mid-record.
    consumed = data.rfind(b"\n") + 1
    # `offset == start` is the no-progress part: a capped window whose only
    # newline was at its very end advances the offset past that fragment
    # even though it yields no whole line, and that is progress, not a
    # stall. The guard is for a window with no terminator anywhere.
    if consumed == 0 and offset == start and fetched >= MAX_FETCH_BYTES:
        # No newline anywhere in a full window. Holding the partial line is
        # correct for a record still being written; it is a permanent stall
        # when the line will never be terminated. The same bytes were
        # re-fetched over ssh on every run, forever, reported as success --
        # and 32 MiB of `printf` with no newline is a one-command hold from
        # a host the threat model already assumes is hostile.
        # skipped_bytes is 0, not `skipped`: this return records no state,
        # so the window it computed is not persisted and the next run will
        # compute it again. Reporting it would be the same false accounting
        # as the `tail`-failure branch -- a run that advanced nothing
        # claiming bytes were deliberately left behind.
        return PullResult(
            host, fetched, 0, rotated, offset, skipped_bytes=0,
            warnings=warnings,
            error=(f"no line terminator in {fetched} bytes from offset "
                   f"{offset}; refusing to advance. The remote log may be "
                   f"corrupt or a single record may exceed the fetch cap."))
    lines = split_records(data[:consumed])
    new_offset = offset + consumed
    state.record(host, path, new_offset, inode, head, size)
    return PullResult(host, fetched, len(lines), rotated, new_offset,
                      skipped_bytes=skipped, lines_text=lines,
                      warnings=warnings)


def fetch_lines(host: str, path: str, state: PullState, **kw):
    """`fetch`, returning (result, lines).

    Kept for callers that want the pair. The lines now travel on the result
    itself; this unpacks them rather than reading a function attribute.
    """
    result = fetch(host, path, state, **kw)
    return result, result.lines_text
