"""Tests for the honeypot pull transport.

This module had **zero** tests and 0% coverage while being the entire
transport between the honeypot and the SIEM. The defect that found, and the
first test below reproduces, is a silent 81% data loss on an ordinary
logrotate: 1,623 of 2,000 observations dropped, `rotated=False`, no warning,
exit status success.

Everything here drives the real `fetch`/`fetch_lines` through the injected
`runner` seam, which exists precisely so the ssh boundary can be faked
without faking the logic under test.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import zlib

import pytest

from typing import Optional

from soc_core.ingest.pull import (
    FINGERPRINT_BYTES,
    MAX_FETCH_BYTES,
    PullError,
    PullState,
    fetch,
    fetch_lines,
    remote_stat,
)


class FakeRemote:
    """A remote log, answering the two commands `fetch` issues.

    Models the file as bytes plus an inode, so a test can rotate it the way
    logrotate does -- either replacing the file (new inode) or truncating it
    in place (same inode, size resets).

    Every response below was taken from running the real probe string
    through `/bin/sh` against a real file of that kind, as a non-root user,
    because this fake has previously diverged from the shell and made whole
    classes of failure invisible. What was observed, verbatim:

    * regular file (12 bytes)   -> ``SOCPULL size 12 1737`` /
                                   ``SOCPULL head 1776605154 12``, rc 0
    * FIFO, no writer           -> ``SOCPULL size 0 1739`` /
                                   ``SOCPULL head `` and then **it hangs**;
                                   killed at a 3 second timeout. `[ -r ]` is
                                   true and `stat` answers; `head -c` blocks.
    * directory                 -> ``SOCPULL size 4096 1741`` /
                                   ``SOCPULL head 4294967295 0``, rc 0 --
                                   `head` fails on a directory, so `cksum`
                                   hashed nothing and still printed a number.
    * missing file              -> ``SOCPULL unreadable``, rc 0
    * mode 000 file             -> ``SOCPULL unreadable``, rc 0
    * `head` gone, `cksum` kept -> ``SOCPULL head 4294967295 0`` for a real
                                   12 byte file: the hash of empty input,
                                   identical for every file on the host.
    * `cksum` gone              -> ``SOCPULL head none``, rc 0
    * both gone                 -> ``SOCPULL head none``, rc 0

    So the two interesting shapes the old fake could not express are a probe
    that *never returns* and a fingerprint that is a real-looking number
    hashed over zero bytes. Both are modelled here.

    `kind` picks the file type. Because the FIFO hang depends on whether the
    probe guards itself, the fake inspects the command for the `! -f` test
    the way the shell would evaluate it: without the guard a FIFO blocks
    until the ssh timeout, exactly as observed.
    """

    def __init__(self, content: bytes = b"", inode: str = "1001",
                 stat_supported: bool = True, cksum_supported: bool = True,
                 missing: bool = False, kind: str = "regular",
                 head_supported: bool = True):
        self.content = content
        self.inode = inode
        self.stat_supported = stat_supported
        self.cksum_supported = cksum_supported
        self.head_supported = head_supported
        self.missing = missing
        self.kind = "missing" if missing else kind
        #: Set if the probe reached a blocking read. A test asserts it stays
        #: False; "the error was reported" is not the same as "the
        #: collector was not held for 90 seconds first".
        self.blocked = False
        self.commands: list[str] = []
        #: The rotated file, `<path>.1`, as (content, inode), when present.
        self.previous: Optional[tuple[bytes, str]] = None

    # -- the two rotation styles, named after logrotate's own options --
    def rotate_create(self, new_content: bytes, appended: bytes = b"",
                      keep_previous: bool = False) -> None:
        """logrotate default: the old file is moved aside, a new one made.

        `appended` lands in the old file before it is moved (records written
        after the last pull); `keep_previous` leaves it at `<path>.1`
        uncompressed, as `delaycompress` does.
        """
        if keep_previous:
            self.previous = (self.content + appended, self.inode)
        self.content = new_content
        self.inode = str(int(self.inode) + 1)

    def rotate_copytruncate(self, new_content: bytes) -> None:
        """copytruncate: same file, contents copied away and truncated."""
        self.content = new_content  # inode unchanged

    def runner(self, argv, capture_output=True, timeout=None):
        command = argv[-1]
        self.commands.append(command)
        if ".1" in command:
            # The rotated file. Only the regular-file shapes are modelled.
            if self.previous is None:
                if "SOCPULL" in command:
                    return subprocess.CompletedProcess(
                        argv, 0, b"SOCPULL unreadable\n", b"")
                return subprocess.CompletedProcess(argv, 1, b"", b"no such file")
            content, inode = self.previous
            if "SOCPULL" in command:
                head = content[:FINGERPRINT_BYTES]
                return subprocess.CompletedProcess(argv, 0, (
                    f"SOCPULL size {len(content)} {inode}\n"
                    f"SOCPULL head {zlib.crc32(head)} {len(head)}\n").encode(), b"")
            start = int(command.split("tail -c +", 1)[1].split(" ", 1)[0]) - 1
            return subprocess.CompletedProcess(argv, 0, content[start:], b"")
        if "SOCPULL" in command:
            # Mirrors the real probe's *labelled* output, verified against a
            # real shell. The previous fake modelled failure as returncode=1,
            # which the real probe essentially never returns -- so every
            # failure mode was structurally invisible to these tests.
            if self.kind in ("missing", "unreadable"):
                return subprocess.CompletedProcess(
                    argv, 0, b"SOCPULL unreadable\n", b"")
            guarded = "! -f " in command
            if self.kind != "regular":
                if guarded:
                    return subprocess.CompletedProcess(
                        argv, 0, b"SOCPULL notregular\n", b"")
                if self.kind == "fifo":
                    # What the shell does: `head -c` on a FIFO with no
                    # writer blocks, so `_ssh` hits its timeout.
                    self.blocked = True
                    raise subprocess.TimeoutExpired(argv, timeout or 90)
                if self.kind == "directory":
                    return subprocess.CompletedProcess(
                        argv, 0,
                        (f"SOCPULL size 4096 {self.inode}\n"
                         f"SOCPULL head 4294967295 0\n").encode(), b"")
            if self.stat_supported:
                size_row = f"SOCPULL size {len(self.content)} {self.inode}"
            else:
                size_row = f"SOCPULL size {len(self.content)}"
            head = self.content[:FINGERPRINT_BYTES]
            if not self.cksum_supported:
                head_row = "SOCPULL head none"
            elif not self.head_supported:
                # cksum present, head absent: it hashes empty input and
                # prints the same pair for every file on the host.
                head_row = "SOCPULL head 4294967295 0"
            else:
                head_row = f"SOCPULL head {zlib.crc32(head)} {len(head)}"
            return subprocess.CompletedProcess(
                argv, 0, f"{size_row}\n{head_row}\n".encode(), b"")
        if self.kind == "directory" and command.startswith("tail -c +"):
            return subprocess.CompletedProcess(
                argv, 1, b"", b"tail: error reading '/l': Is a directory")
        if command.startswith("tail -c +"):
            start = int(command.split("tail -c +", 1)[1].split(" ", 1)[0]) - 1
            return subprocess.CompletedProcess(argv, 0, self.content[start:], b"")
        return subprocess.CompletedProcess(argv, 1, b"", b"unexpected command")


@pytest.fixture
def state(tmp_path):
    return PullState(str(tmp_path / "state.json"))


def lines_of(count: int, tag: str = "obs") -> bytes:
    return b"".join(f'{{"n": {i}, "tag": "{tag}"}}\n'.encode() for i in range(count))


# --- the regression that motivated this file ------------------------------

def test_copytruncate_rotation_does_not_silently_skip(state):
    """The 81% data loss, reproduced.

    Sequence: pull 2,000 lines, logrotate copytruncates overnight, the new
    day's file grows past yesterday's offset, pull again.

    Against the size-only check this returned rotated=False and skipped
    every byte before the stale offset -- reporting success while dropping
    four fifths of the file.
    """
    remote = FakeRemote(lines_of(2000, "day-one"))
    first, got = fetch_lines("vps.example.com", "/var/log/hp.ndjson", state,
                             runner=remote.runner)
    assert first.lines == 2000
    stale_offset = first.offset
    assert stale_offset > 0

    # Overnight rotation, then growth past where we were. Day two must be
    # strictly longer, because that is the case the size check cannot see.
    day_two = lines_of(2400, "day-two")
    assert len(day_two) > stale_offset, "test setup: must exceed the old offset"
    remote.rotate_copytruncate(day_two)

    second, got = fetch_lines("vps.example.com", "/var/log/hp.ndjson", state,
                              runner=remote.runner)
    assert second.rotated is True, "truncate-in-place was not detected"
    assert second.lines == 2400, (
        f"only {second.lines} of 2400 lines collected -- the rest were "
        f"skipped by a stale offset")
    assert all("day-two" in line for line in got)


def test_create_rotation_is_detected_by_inode(state):
    """logrotate's default mode replaces the file, so the inode changes.

    Size alone cannot see this at all when the new file is larger.
    """
    remote = FakeRemote(lines_of(500, "old"))
    fetch("h", "/l", state, runner=remote.runner)

    remote.rotate_create(lines_of(900, "new"))
    result = fetch("h", "/l", state, runner=remote.runner)

    assert result.rotated is True
    assert result.lines == 900


def test_ordinary_growth_is_not_mistaken_for_rotation(state):
    """The counterpart: a rule that calls everything rotation would replay
    the whole log on every pull and duplicate every observation."""
    remote = FakeRemote(lines_of(100))
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.lines == 100

    remote.content += lines_of(5, "later")
    second = fetch("h", "/l", state, runner=remote.runner)

    assert second.rotated is False
    assert second.lines == 5, "only the new lines should be fetched"


def test_nothing_new_is_a_clean_no_op(state):
    remote = FakeRemote(lines_of(10))
    fetch("h", "/l", state, runner=remote.runner)
    again = fetch("h", "/l", state, runner=remote.runner)
    assert again.lines == 0
    assert again.rotated is False
    assert again.error is None


def test_a_remote_without_stat_still_works(state):
    """BSD and busybox remotes may have neither `stat -c` nor `stat -f`.

    The pull must degrade to size-only rotation detection rather than fail.
    """
    remote = FakeRemote(lines_of(50), stat_supported=False)
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.lines == 50
    assert first.error is None

    remote.rotate_copytruncate(lines_of(5))  # smaller: size check still sees it
    second = fetch("h", "/l", state, runner=remote.runner)
    assert second.rotated is True
    assert second.lines == 5


# --- partial lines --------------------------------------------------------

def test_a_partial_final_line_is_left_for_the_next_run(state):
    """A record split across two fetches would be mangled by the mapper."""
    remote = FakeRemote(b'{"a": 1}\n{"b": 2}\n{"c": 3')
    result, got = fetch_lines("h", "/l", state, runner=remote.runner)
    assert got == ['{"a": 1}', '{"b": 2}']

    remote.content += b"}\n"
    second, got2 = fetch_lines("h", "/l", state, runner=remote.runner)
    assert got2 == ['{"c": 3}'], "the held-back line was not completed"


# --- the skip must be visible ---------------------------------------------

def test_an_oversized_backlog_reports_what_it_skipped(state):
    """A comment claimed the skip was "visible in the result" while
    PullResult had no field for it, so dropping a month of observations
    looked exactly like dropping none.

    The backlog here is newline-terminated records, and sized so the window
    boundary falls exactly on a record boundary -- which is the case that
    must *not* lose a line to the fragment trim.
    """
    body = (b"B" * 1023 + b"\n") * (MAX_FETCH_BYTES // 1024)
    assert len(body) == MAX_FETCH_BYTES, "test setup: body must fill the window"
    remote = FakeRemote(b"P" * 5000 + b"\n" + body)
    result = fetch("h", "/l", state, runner=remote.runner)
    # Offset starts at 0, so everything beyond the most recent
    # MAX_FETCH_BYTES window is skipped: 5001 bytes of the 5001 extra.
    assert result.skipped_bytes == 5001, result.skipped_bytes
    # One byte over the cap: the context byte fetched to decide whether the
    # window already starts at a boundary.
    assert result.fetched_bytes <= MAX_FETCH_BYTES + 1
    assert result.lines == MAX_FETCH_BYTES // 1024, (
        "an already-aligned window lost a line to the fragment trim")
    assert result.lines_text[0] == "B" * 1023


def test_a_normal_pull_skips_nothing(state):
    remote = FakeRemote(lines_of(10))
    assert fetch("h", "/l", state, runner=remote.runner).skipped_bytes == 0


# --- lines travel on the result, not on a function attribute --------------

def test_lines_are_carried_on_the_result(state):
    """They used to be handed back through `fetch.last_lines`, which is
    shared process-wide and left stale by every early return."""
    remote = FakeRemote(lines_of(3))
    result = fetch("h", "/l", state, runner=remote.runner)
    assert len(result.lines_text) == 3
    assert result.lines == len(result.lines_text)


def test_an_error_result_carries_no_stale_lines(state):
    """The specific bug the function attribute caused: a failing pull
    returned the *previous* successful pull's lines."""
    remote = FakeRemote(lines_of(4))
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.lines == 4

    def failing(argv, capture_output=True, timeout=None):
        return subprocess.CompletedProcess(argv, 1, b"", b"host unreachable")

    second, got = fetch_lines("h", "/l", state, runner=failing)
    assert second.error is not None
    assert got == [], "a failed pull handed back the previous run's lines"


def test_two_hosts_do_not_share_lines(state):
    """Reentrancy. A module-level attribute made these interfere."""
    a = FakeRemote(lines_of(2, "alpha"))
    b = FakeRemote(lines_of(7, "bravo"))
    _, got_a = fetch_lines("a.example.com", "/l", state, runner=a.runner)
    _, got_b = fetch_lines("b.example.com", "/l", state, runner=b.runner)
    assert len(got_a) == 2 and all("alpha" in x for x in got_a)
    assert len(got_b) == 7 and all("bravo" in x for x in got_b)


# --- ssh argument safety --------------------------------------------------

@pytest.mark.parametrize("host", [
    "-oProxyCommand=touch /tmp/pwned",
    "-i/tmp/key",
    "--",
    "",
])
def test_a_host_ssh_would_read_as_an_option_is_refused(host, state):
    """`host` reaches argv unquoted and ssh takes no `--` separator, so a
    leading dash is a flag. `-oProxyCommand=` runs a command locally."""
    calls = []

    def recording(argv, capture_output=True, timeout=None):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"0\n", b"")

    with pytest.raises(PullError):
        fetch(host, "/l", state, runner=recording)
    assert calls == [], "ssh was invoked before the host was validated"


def test_a_host_with_whitespace_is_refused(state):
    with pytest.raises(PullError):
        fetch("host example com", "/l", PullState("/tmp/unused-state.json"))


def test_an_identity_pins_identitiesonly(state):
    """An agent holding other keys must not offer them to a box whose
    purpose is being compromised."""
    seen = {}

    def recording(argv, capture_output=True, timeout=None):
        seen["argv"] = argv
        return subprocess.CompletedProcess(argv, 0, b"0\n", b"")

    remote_stat("vps.example.com", "/l", identity="/home/u/.ssh/hp",
                runner=recording)
    argv = seen["argv"]
    assert "IdentitiesOnly=yes" in argv
    assert argv.index("/home/u/.ssh/hp") < argv.index("vps.example.com")


def test_the_path_is_quoted_into_the_remote_command(state):
    """The remote command is a shell string, so the path must be quoted."""
    seen = []

    def recording(argv, capture_output=True, timeout=None):
        seen.append(argv[-1])
        return subprocess.CompletedProcess(argv, 0, b"0\n", b"")

    remote_stat("h", "/var/log/with space/hp.ndjson", runner=recording)
    assert "'/var/log/with space/hp.ndjson'" in seen[0]


# --- state persistence ----------------------------------------------------

def test_state_round_trips_offset_and_inode(tmp_path):
    path = str(tmp_path / "s.json")
    first = PullState(path)
    first.record("h", "/l", 4096, "2002")
    first.save() if hasattr(first, "save") else None

    assert first.offset("h", "/l") == 4096
    assert first.inode("h", "/l") == "2002"


def test_state_written_by_an_older_version_has_no_inode(tmp_path):
    """Upgrade path: an existing state file carries only an offset. The
    first pull after upgrading must not crash, and must not treat a missing
    inode as a changed one -- that would replay the whole log."""
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"h\x00/l": {"offset": 100}}), encoding="utf-8")
    state = PullState(str(path))
    assert state.inode("h", "/l") is None

    remote = FakeRemote(lines_of(50))
    remote.content = b"y" * 100 + lines_of(3)
    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.rotated is False, "a missing inode must not read as rotation"
    assert result.lines == 3


def test_a_short_file_growing_is_not_read_as_rotation(state):
    """The failure mode the fingerprint could introduce.

    A file shorter than FINGERPRINT_BYTES has a head that changes every time
    it grows. Comparing fingerprints taken at that size would read every
    ordinary append as a rotation and replay the whole log each run. The
    fingerprint is therefore only recorded, and only compared, once the file
    is at least FINGERPRINT_BYTES long.
    """
    remote = FakeRemote(b'{"n": 0}\n')          # well under 256 bytes
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.lines == 1

    remote.content += b'{"n": 1}\n'             # head changes, still short
    second = fetch("h", "/l", state, runner=remote.runner)
    assert second.rotated is False, "growth through the first bytes read as rotation"
    assert second.lines == 1

    remote.content += lines_of(40)              # now past the threshold
    third = fetch("h", "/l", state, runner=remote.runner)
    assert third.rotated is False
    assert third.lines == 40


def test_the_fingerprint_is_what_catches_regrowth(state):
    """Pins the signal, not just the outcome.

    With the inode unchanged and the size larger, neither of the other two
    checks can fire -- so if this passes, the fingerprint is doing the work.
    """
    remote = FakeRemote(lines_of(300, "first"))
    before = fetch("h", "/l", state, runner=remote.runner)
    assert before.lines == 300

    remote.rotate_copytruncate(lines_of(400, "second"))
    assert remote.inode == "1001", "test setup: inode must not change"
    after = fetch("h", "/l", state, runner=remote.runner)

    assert len(remote.content) > before.offset, "test setup: must have regrown past"
    assert after.rotated is True
    assert after.lines == 400


# --- failure modes the original fake could not express --------------------
#
# It modelled probe failure as returncode=1. The real probe ends in a
# pipeline that succeeds on empty input, so it returns 0 almost always and
# the information is in stdout. Every test built on the old fake was
# therefore blind to the cases below.

def test_a_missing_remote_log_is_an_error_not_a_four_gigabyte_file(state):
    """`cksum` of nothing prints 4294967295, so a missing file used to parse
    as a 4 GiB file with inode "0" -- reporting four billion bytes skipped
    and writing that into the state."""
    remote = FakeRemote(missing=True)
    result = fetch("h", "/gone.log", state, runner=remote.runner)

    assert result.error is not None, "a missing log reported success"
    assert "cannot read" in result.error
    assert result.skipped_bytes == 0
    assert result.lines == 0
    assert state.offset("h", "/gone.log") == 0, "state poisoned by a missing file"


def test_a_remote_without_cksum_still_pulls(state):
    """The fingerprint is an upgrade, not a new hard dependency. `cksum`
    missing makes the probe exit 127; discarding stdout on a non-zero status
    made the whole transport fail on such a host."""
    remote = FakeRemote(lines_of(20), cksum_supported=False)
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.error is None
    assert first.lines == 20

    remote.content += lines_of(3, "more")
    second = fetch("h", "/l", state, runner=remote.runner)
    assert second.error is None
    assert second.rotated is False
    assert second.lines == 3

    remote.rotate_create(lines_of(5))
    third = fetch("h", "/l", state, runner=remote.runner)
    assert third.rotated is True, "inode detection must still work without cksum"


def test_inode_change_alone_is_enough(state):
    """Pins the inode signal on its own.

    The earlier inode test used content that also changed the head, so the
    fingerprint carried the assertion and the inode check could be deleted
    in three places with the suite still green. Here the head is identical
    and the file is larger, so neither of the other two signals can fire.
    """
    prefix = b"#" * (FINGERPRINT_BYTES + 32) + b"\n"
    remote = FakeRemote(prefix + lines_of(20))
    first = fetch("h", "/l", state, runner=remote.runner)
    assert first.lines == 21          # the prefix is itself a line

    remote.content = prefix + lines_of(50)   # same head, larger
    remote.inode = "2002"                    # replaced
    second = fetch("h", "/l", state, runner=remote.runner)

    assert second.rotated is True, "inode change alone was not detected"
    assert second.lines == 51, "a rotation must re-read from zero"


def test_a_tail_failure_is_reported(state):
    """The branch the previous error test never reached: stat succeeds, the
    tail fails. Deleting the whole branch left the suite green."""
    remote = FakeRemote(lines_of(10))

    def stat_ok_tail_fails(argv, capture_output=True, timeout=None):
        command = argv[-1]
        if "SOCPULL" in command:
            return remote.runner(argv, capture_output, timeout)
        return subprocess.CompletedProcess(argv, 1, b"", b"tail: cannot open")

    result = fetch("h", "/l", state, runner=stat_ok_tail_fails)
    assert result.error is not None, "a failed tail reported success"
    assert "tail" in result.error
    assert result.lines == 0


# --- byte-exact offsets ---------------------------------------------------

def test_non_utf8_payload_bytes_do_not_drift_the_offset(state):
    """Honeypot payloads are raw attacker bytes, so invalid UTF-8 is normal.

    Decoding with errors="replace" and re-encoding to measure the offset
    made every invalid byte three bytes wide, so the offset ran ahead of
    what was read -- and the next pull began mid-record, voiding the
    whole-lines guarantee.
    """
    line = b'{"payload": "\xff\xfe\x80 raw"}\n'
    remote = FakeRemote(line)
    first = fetch("h", "/l", state, runner=remote.runner)

    assert first.offset == len(line), (
        f"offset {first.offset} != {len(line)} bytes actually consumed")

    remote.content += b'{"n": 2}\n'
    second, got = fetch_lines("h", "/l", state, runner=remote.runner)
    assert got == ['{"n": 2}'], f"next pull began mid-record: {got}"


def test_offsets_are_byte_counts_for_multibyte_text(state):
    """Same class, valid UTF-8: a character is not a byte."""
    line = '{"user": "\u00fcn\u00efc\u00f8de"}\n'.encode("utf-8")
    remote = FakeRemote(line)
    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.offset == len(line)
    assert len(line) > len('{"user": "\u00fcn\u00efc\u00f8de"}\n')  # genuinely multibyte


# --- state actually round-trips through the disk --------------------------

def test_state_survives_a_process_restart(tmp_path):
    """No test ever read a state file back off disk. `save()` could have
    been a no-op, or `_load()` could have ignored the file, and the suite
    stayed green -- while a crash-restart replayed or skipped the whole log.
    """
    path = str(tmp_path / "state.json")
    remote = FakeRemote(lines_of(40))

    first_state = PullState(path)
    first = fetch("vps", "/var/log/hp.ndjson", first_state, runner=remote.runner)
    assert first.lines == 40
    first_state.save()

    # A completely fresh object, as a new process would build.
    reloaded = PullState(path)
    assert reloaded.offset("vps", "/var/log/hp.ndjson") == first.offset, \
        "the offset did not survive a restart"
    assert reloaded.inode("vps", "/var/log/hp.ndjson") == "1001", \
        "the inode did not survive a restart"

    second = fetch("vps", "/var/log/hp.ndjson", reloaded, runner=remote.runner)
    assert second.lines == 0, "a restart replayed the log"


def test_an_old_state_file_without_an_inode_is_upgraded(tmp_path):
    """The real upgrade path. The previous version of this test wrote the
    key as "h\\x00/l" while _key() produces "h:/l", so it silently exercised
    the empty-state path and asserted nothing about upgrading.
    """
    path = tmp_path / "state.json"
    remote = FakeRemote(lines_of(30))
    primed = PullState(str(path))
    primed.record("h", "/l", 0)
    primed.save()
    fetch("h", "/l", primed, runner=remote.runner)
    primed.save()
    consumed = primed.offset("h", "/l")

    # Rewrite it the way an older version would have: offset only, under
    # the real key. Built from _key() rather than hand-written -- the
    # previous version of this test hard-coded "h\x00/l", which _key()
    # never produces, so it silently exercised the empty-state path and
    # asserted nothing about upgrading at all.
    key = PullState._key("h", "/l")
    path.write_text(json.dumps({key: {"offset": consumed}}), encoding="utf-8")
    old = PullState(str(path))
    assert old.offset("h", "/l") == consumed, "the real key was not read"
    assert old.inode("h", "/l") is None
    assert old.head("h", "/l") is None

    result = fetch("h", "/l", old, runner=remote.runner)
    assert result.rotated is False, "a missing inode was read as a rotation"
    assert result.lines == 0


# --- state-file shapes that used to wedge the collector -------------------

@pytest.mark.parametrize("content", [
    '{"not": "a mapping of entries"}',          # entry is a string
    '[1, 2, 3]',                                 # top level is a list
    '{"k": {"offset": "abc"}}',                  # offset is not a number
    '{"k": {"offset": -5}}',                     # negative offset
    '"just a string"',
    '{"k": null}',
])
def test_a_malformed_state_file_does_not_wedge_the_collector(tmp_path, content):
    """Malformed *JSON* was already handled; malformed-but-valid JSON was
    not, and it was worse -- the exception came out of `offset()` mid-pull
    with no handler, and unlike a bad log line there was no way to skip
    past it. The collector stayed down until the file was deleted by hand.
    """
    path = tmp_path / "s.json"
    path.write_text(content, encoding="utf-8")
    state = PullState(str(path))

    assert state.offset("h", "/l") == 0
    assert state.inode("h", "/l") is None

    remote = FakeRemote(lines_of(5))
    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.error is None
    assert result.lines == 5


def test_one_corrupt_entry_does_not_cost_every_host(tmp_path):
    """Entries are validated individually, so a corrupt host replays that
    host rather than resetting all of them."""
    path = tmp_path / "s.json"
    good = PullState._key("good", "/l")
    path.write_text(json.dumps({good: {"offset": 42, "inode": "7"},
                                PullState._key("bad", "/l"): "not a mapping"}),
                    encoding="utf-8")
    state = PullState(str(path))
    assert state.offset("good", "/l") == 42
    assert state.inode("good", "/l") == "7"
    assert state.offset("bad", "/l") == 0


def test_two_targets_with_a_colon_do_not_collide(tmp_path):
    """`f"{host}:{path}"` made these one key, so they shared an offset and
    an inode -- and the inode mismatch read as a rotation on alternating
    runs."""
    state = PullState(str(tmp_path / "s.json"))
    state.record("root@h", "/var/log:rotated/a.ndjson", 111, "1")
    state.record("root@h:/var/log", "rotated/a.ndjson", 222, "2")

    assert state.offset("root@h", "/var/log:rotated/a.ndjson") == 111
    assert state.offset("root@h:/var/log", "rotated/a.ndjson") == 222


def test_a_lock_that_windows_is_still_deleting_is_waited_for(tmp_path, monkeypatch):
    """Windows refuses to create a file that is just being deleted with
    "permission denied", not "exists". That was read as "no lock is possible
    here", and the save went on without one and lost another writer's offset."""
    from soc_core.ingest import pull as pull_mod

    real_open, refused = os.open, []

    def deleting(path, *args, **kwargs):
        if str(path).endswith(".lock") and len(refused) < 3:
            refused.append(path)
            raise PermissionError(13, "Permission denied", path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", deleting)
    state = PullState(str(tmp_path / "s.json"))
    monkeypatch.setattr(pull_mod, "ON_WINDOWS", True)
    lock = state._acquire_lock()
    assert lock is not None and len(refused) == 3
    os.unlink(lock)
    # Elsewhere it means what it says, and is not waited for.
    refused.clear()
    monkeypatch.setattr(pull_mod, "ON_WINDOWS", False)
    assert state._acquire_lock() is None and len(refused) == 1


def test_concurrent_saves_do_not_raise(tmp_path):
    """A fixed `path + ".tmp"` was shared by every writer, so os.replace
    raised FileNotFoundError out of save() -- after the database write, so
    the offset was lost and a traceback surfaced."""
    import threading

    path = str(tmp_path / "s.json")
    errors: list[BaseException] = []

    def worker(n: int) -> None:
        try:
            st = PullState(path)
            st.record(f"host{n}", "/l", n * 10, str(n))
            st.save()
        except BaseException as exc:   # noqa: BLE001 - recording, not handling
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == [], f"save() raised under concurrency: {errors}"
    reloaded = PullState(path)
    assert isinstance(reloaded._data, dict)
    # And every writer's offset survived. This used to be last-writer-wins:
    # eleven of the twelve hosts lost their offset to whichever save
    # happened to land last, and each loss costs that host a re-read.
    missing = [n for n in range(12)
               if reloaded.offset(f"host{n}", "/l") != n * 10]
    assert missing == [], f"offsets lost by concurrent saves: {missing}"


# --- no-progress guard ----------------------------------------------------

def test_a_window_with_no_line_terminator_is_reported(state, monkeypatch):
    """`rfind(b"\\n") + 1` returns 0, so the offset never advanced and the
    same bytes were re-fetched over ssh forever, reported as success. An
    attacker with root on the honeypot holds the collector there with one
    printf."""
    monkeypatch.setattr("soc_core.ingest.pull.MAX_FETCH_BYTES", 1000)
    remote = FakeRemote(b"x" * 1000)

    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.error is not None, "a permanent stall reported success"
    assert "no line terminator" in result.error
    assert result.lines == 0


def test_a_partial_line_below_the_cap_is_still_held(state):
    """The guard must not break the ordinary case: a record still being
    written is held back, not treated as corruption."""
    remote = FakeRemote(b'{"a": 1}\n{"b": incomplete')
    result, got = fetch_lines("h", "/l", state, runner=remote.runner)
    assert result.error is None
    assert got == ['{"a": 1}']


# --- a path that is not a regular file -----------------------------------
#
# Observed against /bin/sh, as a non-root user: `[ -r fifo ]` is true and
# `stat` answers, so the unguarded probe ran on to `head -c 256 fifo` and
# blocked -- killed at a 3 second timeout, and under the real `_ssh` a 90
# second stall followed by an exception, on every run. Swapping the log for
# a FIFO is therefore a one-command denial of service from a host this
# module's threat model already assumes is compromised.

def test_a_fifo_at_the_remote_path_does_not_hang_the_probe(state):
    """The hang, not just the eventual error.

    `error is not None` alone would pass against the stall as well, since
    the timeout is caught and reported -- 90 seconds later. So this also
    asserts the probe never reached the blocking read.
    """
    remote = FakeRemote(kind="fifo")
    result = fetch("h", "/var/log/hp.ndjson", state, runner=remote.runner)

    assert remote.blocked is False, (
        "the probe reached `head` on a FIFO and blocked -- a 90 second "
        "stall per run, from one `mkfifo` on the honeypot")
    assert result.error is not None
    assert "not a regular file" in result.error
    assert result.lines == 0
    assert result.skipped_bytes == 0
    assert state.offset("h", "/var/log/hp.ndjson") == 0


def test_a_directory_at_the_remote_path_is_caught_by_the_probe(state):
    """It used to be caught three steps later, at `tail`.

    Observed: a directory passes `[ -r ]`, `stat` reports size 4096 and a
    real inode, and `head` fails so `cksum` still prints a number. So the
    probe reported a 4 KiB file and the failure surfaced only when `tail`
    refused to read it -- on a run that had fetched nothing.
    """
    remote = FakeRemote(kind="directory")
    result = fetch("h", "/var/log", state, runner=remote.runner)

    assert result.error is not None
    assert "not a regular file" in result.error
    assert not any(c.startswith("tail") for c in remote.commands), (
        "the directory reached `tail`")
    assert result.skipped_bytes == 0
    assert result.fetched_bytes == 0


def test_no_failed_pull_reports_bytes_skipped(state, monkeypatch):
    """End-to-end on the error-branch accounting.

    Every return that carries an error must carry skipped_bytes == 0: a run
    that transferred nothing, or that recorded no new offset, has not
    deliberately left anything behind -- the next run recomputes the same
    window. One branch still reported the computed skip: the no-terminator
    guard, which errors *after* capping and records no state.
    """
    monkeypatch.setattr("soc_core.ingest.pull.MAX_FETCH_BYTES", 100)

    failures = []

    # (1) a window with no line terminator at all, above the cap.
    failures.append(fetch("h", "/l", state, runner=FakeRemote(b"x" * 500).runner))
    # (2) a path that is not a regular file.
    failures.append(fetch("h", "/d", state, runner=FakeRemote(kind="directory").runner))
    # (3) a missing path.
    failures.append(fetch("h", "/gone", state, runner=FakeRemote(missing=True).runner))

    # (4) stat succeeds, tail fails, with a backlog over the cap.
    big = FakeRemote(b"y" * 500 + b"\n")

    def stat_ok_tail_fails(argv, capture_output=True, timeout=None):
        if "SOCPULL" in argv[-1]:
            return big.runner(argv, capture_output, timeout)
        return subprocess.CompletedProcess(argv, 1, b"", b"tail: cannot open")

    failures.append(fetch("h", "/t", state, runner=stat_ok_tail_fails))

    for result in failures:
        assert result.error is not None, result
        assert result.skipped_bytes == 0, (
            f"a failed pull reported {result.skipped_bytes} bytes skipped: "
            f"{result.error}")


# --- the fingerprint must not be the hash of nothing ----------------------

def test_a_remote_with_cksum_but_no_head_has_no_fingerprint(state):
    """`head -c 256 f | cksum` with no `head` on the remote hashes empty
    input and prints `4294967295 0` -- the same value for every file on the
    host, verified against /bin/sh.

    Stored as a fingerprint it made rotation-by-fingerprint permanently
    dead while looking alive, so this asserts the fingerprint is recognised
    as unusable, is not written to the state, and is reported.
    """
    remote = FakeRemote(lines_of(40), head_supported=False)
    assert len(remote.content) >= FINGERPRINT_BYTES, "test setup: long enough"

    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.error is None
    assert result.lines == 40
    assert state.head("h", "/l") is None, (
        "the hash of empty input was stored as a head fingerprint")
    assert any("fingerprint" in w for w in result.warnings), (
        "a dead rotation signal was not reported")


def test_gaining_head_later_does_not_force_a_full_re_read(state):
    """The second half of the same defect.

    With the hash of nothing stored, a remote that later gains `head` --
    or loses `cksum`, or is rebuilt -- produces a different fingerprint for
    an unchanged file, which reads as a rotation and replays the whole log.
    """
    remote = FakeRemote(lines_of(40), head_supported=False)
    fetch("h", "/l", state, runner=remote.runner)

    remote.head_supported = True            # `head` installed on the remote
    remote.content += lines_of(3, "later")  # ordinary growth
    second = fetch("h", "/l", state, runner=remote.runner)

    assert second.rotated is False, (
        "a fingerprint appearing where the hash of nothing was stored read "
        "as a rotation and replayed the log")
    assert second.lines == 3


def test_a_working_fingerprint_warns_about_nothing(state):
    """The counterpart: the warning must not fire on a healthy remote."""
    remote = FakeRemote(lines_of(40))
    assert fetch("h", "/l", state, runner=remote.runner).warnings == []


def test_an_empty_log_does_not_warn_about_its_fingerprint(state):
    """An empty file also hashes to `4294967295 0`. That is not a broken
    remote, it is a honeypot nobody has attacked yet, and warning about it
    every run would train the operator to ignore the warning."""
    assert fetch("h", "/l", state, runner=FakeRemote(b"").runner).warnings == []


# --- the capped window must start on a record boundary --------------------

def test_a_capped_window_starts_on_a_line_boundary(state, monkeypatch):
    """`size - MAX_FETCH_BYTES` is an arbitrary byte, so the window almost
    always begins mid-record. That fragment was counted in `result.lines`
    and then dropped by the mapper, so the run reported one more line than
    it delivered and the loss showed up only as an "unparsed" note.
    """
    monkeypatch.setattr("soc_core.ingest.pull.MAX_FETCH_BYTES", 104)
    content = b"".join(f"{i:08d}\n".encode() for i in range(50))  # 9 bytes each
    assert len(content) == 450
    remote = FakeRemote(content)

    result, got = fetch_lines("h", "/l", state, runner=remote.runner)

    # Window start: 450 - 104 = 346, which is five bytes into record 38
    # (342..350). The fragment is "0038" plus its newline.
    assert all(len(line) == 8 for line in got), f"a fragment was counted: {got!r}"
    assert got[0] == "00000039", f"first whole record is {got[0]!r}"
    assert result.lines == len(got) == 11
    assert result.skipped_bytes == 351, result.skipped_bytes
    assert result.offset == 450, "the offset must end at the end of the file"


def test_a_capped_window_of_one_huge_record_still_advances(state, monkeypatch):
    """The degenerate case: the window's only newline is at its very end, so
    trimming the fragment leaves nothing whole. That must still advance the
    offset -- otherwise the same window is re-fetched forever -- and must
    not be reported as a stall."""
    monkeypatch.setattr("soc_core.ingest.pull.MAX_FETCH_BYTES", 100)
    remote = FakeRemote(b"x" * 300 + b"\n")

    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.error is None, result.error
    assert result.lines == 0
    assert result.offset == 301, "the offset did not advance past the fragment"
    assert state.offset("h", "/l") == 301

    remote.content += b'{"n": 1}\n'
    second, got = fetch_lines("h", "/l", state, runner=remote.runner)
    assert got == ['{"n": 1}']


# --- the fake, checked against a real shell -------------------------------
#
# FakeRemote has diverged from the real probe before, and when it did a
# whole class of failure became invisible to this file. These tests remove
# the guesswork for the cases that matter: they take the probe string the
# module actually builds and run it through /bin/sh against real files of
# each kind. No ssh, same shell, same coreutils.

shell_only = pytest.mark.skipif(not os.path.exists("/bin/sh"),
                                reason="needs a POSIX shell")


def shell_runner(env=None):
    """A `runner` that executes the remote command locally under /bin/sh.

    The timeout is deliberately short. The real `_ssh` would wait 90
    seconds on a blocking probe; if the regular-file guard ever regresses,
    a FIFO test should fail in five seconds rather than stall the suite.
    """
    def run(argv, capture_output=True, timeout=None):
        return subprocess.run(["/bin/sh", "-c", argv[-1]],
                              capture_output=True, timeout=5, env=env)
    return run


@shell_only
def test_the_real_probe_reads_a_real_file(tmp_path):
    log = tmp_path / "hp.ndjson"
    log.write_bytes(lines_of(40))

    stat = remote_stat("h", str(log), runner=shell_runner())
    assert stat is not None and stat.error is None
    assert stat.size == len(lines_of(40))
    assert stat.inode and stat.inode.isdigit()
    assert stat.fingerprint_usable, "no fingerprint from an ordinary file"
    assert stat.fingerprint_bytes == FINGERPRINT_BYTES


@shell_only
def test_the_real_probe_does_not_block_on_a_real_fifo(tmp_path, state):
    """The denial of service, against an actual FIFO with no writer.

    Unguarded, this is where the probe stopped: `[ -r ]` true, `stat`
    answers, `head -c` blocks. A TimeoutExpired escaping `shell_runner`
    here is the regression.
    """
    fifo = tmp_path / "hp.ndjson"
    os.mkfifo(fifo)

    result = fetch("h", str(fifo), state, runner=shell_runner())
    assert result.error is not None
    assert "not a regular file" in result.error
    assert result.skipped_bytes == 0


@shell_only
def test_the_real_probe_rejects_a_real_directory(tmp_path, state):
    target = tmp_path / "logdir"
    target.mkdir()

    result = fetch("h", str(target), state, runner=shell_runner())
    assert result.error is not None
    assert "not a regular file" in result.error
    assert result.fetched_bytes == 0


@shell_only
@pytest.mark.parametrize("mode", ["missing", "unreadable"])
def test_the_real_probe_reports_a_path_it_cannot_read(tmp_path, mode):
    target = tmp_path / "hp.ndjson"
    if mode == "unreadable":
        target.write_bytes(b"x\n")
        os.chmod(target, 0o000)
        if os.access(target, os.R_OK):      # running as root
            pytest.skip("root can read mode 000")

    assert remote_stat("h", str(target), runner=shell_runner()) is None


@shell_only
def test_a_real_remote_without_head_yields_no_fingerprint(tmp_path):
    """The silent degradation, with `head` genuinely absent.

    `head -c 256 f | cksum` then hashes empty input and prints
    `4294967295 0` -- the same for every file on the host. The byte count
    is the only thing that tells it from a real fingerprint.
    """
    binaries = {}
    for name in ("stat", "wc", "cksum"):
        found = shutil.which(name)
        if not found:
            pytest.skip(f"{name} not available")
        binaries[name] = found
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name, found in binaries.items():
        os.symlink(found, bindir / name)
    assert shutil.which("head", path=str(bindir)) is None

    log = tmp_path / "hp.ndjson"
    log.write_bytes(lines_of(40))
    runner = shell_runner(env={"PATH": str(bindir)})

    stat = remote_stat("h", str(log), runner=runner)
    assert stat is not None and stat.error is None
    assert stat.size == len(lines_of(40)), "size must still be read"
    assert stat.fingerprint_bytes == 0, (
        "expected cksum of empty input; got something else from the shell")
    assert stat.head is None, "the hash of nothing was passed on as a head"
    assert not stat.fingerprint_usable


@shell_only
def test_the_fake_agrees_with_the_shell(tmp_path):
    """Pins the fake itself. Same probe, same assertions, both sides."""
    log = tmp_path / "hp.ndjson"
    log.write_bytes(lines_of(40))
    real = remote_stat("h", str(log), runner=shell_runner())
    faked = remote_stat("h", "/l", runner=FakeRemote(lines_of(40)).runner)

    assert real.size == faked.size
    assert (real.inode is None) == (faked.inode is None)
    assert real.fingerprint_bytes == faked.fingerprint_bytes
    assert real.fingerprint_usable == faked.fingerprint_usable is True
    assert real.error is faked.error is None


# --- skipped_bytes needs a reader -----------------------------------------

def test_cmd_pull_prints_what_it_skipped(tmp_path, capsys, monkeypatch):
    """`grep -rn skipped soc_core/ --include=*.py` found no reader at all:
    `fetch` computed the skip, `PullResult` carried it, and nothing printed
    it. A run that dropped a month of observations because the backlog
    exceeded the fetch cap exited 0 with no mention of the loss.

    Driven through `cmd_pull` with no lines, so this exercises the printing
    and the exit status without reaching the store.
    """
    import argparse

    from soc_core.ingest import cli as cli_mod
    from soc_core.ingest import pull as pull_mod

    def fake_fetch_lines(host, path, state, **kw):
        return pull_mod.PullResult(host, 0, 0, False, 500,
                                   skipped_bytes=41_000_000), []

    monkeypatch.setattr(pull_mod, "fetch_lines", fake_fetch_lines)
    args = argparse.Namespace(
        host="vps", path="/l", identity=None, ssh_port=22,
        state=str(tmp_path / "s.json"), db=str(tmp_path / "db.sqlite"))

    assert cli_mod.cmd_pull(args) == 0
    captured = capsys.readouterr()
    combined = captured.out + captured.err
    assert "41000000" in combined, (
        f"the skip had no reader; output was: {combined!r}")
    assert "skipped" in combined.lower()


def test_cmd_pull_prints_a_degraded_fingerprint_warning(tmp_path, capsys,
                                                        monkeypatch):
    """The warning must reach the operator, not just the result object."""
    import argparse

    from soc_core.ingest import cli as cli_mod
    from soc_core.ingest import pull as pull_mod

    def fake_fetch_lines(host, path, state, **kw):
        return pull_mod.PullResult(
            host, 0, 0, False, 0,
            warnings=["no usable head fingerprint from vps"]), []

    monkeypatch.setattr(pull_mod, "fetch_lines", fake_fetch_lines)
    args = argparse.Namespace(
        host="vps", path="/l", identity=None, ssh_port=22,
        state=str(tmp_path / "s.json"), db=str(tmp_path / "db.sqlite"))

    assert cli_mod.cmd_pull(args) == 0
    captured = capsys.readouterr()
    assert "no usable head fingerprint" in captured.out + captured.err


# --- concurrent saves must not lose each other's offsets ------------------

def test_a_save_merges_rather_than_overwriting(tmp_path):
    """`save()` rewrote the whole dict from the snapshot taken at
    construction, so two processes polling two hosts through one state file
    -- the obvious cron layout -- lost each other's offsets. Silently: the
    cost is re-reading a log, which duplicates work rather than corrupting
    anything, and nothing says it happened.
    """
    path = str(tmp_path / "s.json")

    # Both built before either saves, as two cron jobs starting together.
    one = PullState(path)
    two = PullState(path)
    one.record("host-a", "/l", 111, "1")
    two.record("host-b", "/l", 222, "2")
    one.save()
    two.save()        # this one used to erase host-a

    reloaded = PullState(path)
    assert reloaded.offset("host-a", "/l") == 111, "host-a's offset was lost"
    assert reloaded.offset("host-b", "/l") == 222
    assert reloaded.inode("host-a", "/l") == "1"
    assert reloaded.inode("host-b", "/l") == "2"


def test_a_save_does_not_resurrect_a_stale_offset(tmp_path):
    """The merge must not go the other way either. A key this object only
    *read* must keep whatever is on disk now, so re-saving an old snapshot
    cannot push a host's offset backwards and replay its log."""
    path = str(tmp_path / "s.json")
    first = PullState(path)
    first.record("h", "/l", 100, "1")
    first.save()

    stale = PullState(path)            # snapshot: offset 100
    advanced = PullState(path)
    advanced.record("h", "/l", 900, "1")
    advanced.save()

    stale.record("other", "/l", 5, "9")   # touches a different key only
    stale.save()

    reloaded = PullState(path)
    assert reloaded.offset("h", "/l") == 900, (
        "a stale snapshot pushed an offset backwards and replayed the log")
    assert reloaded.offset("other", "/l") == 5


# --- symlinked log path ---------------------------------------------------

@shell_only
def test_a_symlinked_log_is_not_re_read_on_every_run(tmp_path, state):
    """`[ -f ]`, `head` and `tail` follow a symlink; bare `stat` does not.

    For the ordinary /var/log/honeypot.ndjson -> /srv/current.log layout
    that meant the size and inode of the *link* with the data of the
    target, so every run after the first saw size < offset, declared a
    rotation, reset to zero and re-transferred the whole file -- growing
    without bound, telling the operator it had rotated every time, and
    never storing a fingerprint.
    """
    import subprocess as _sp

    target = tmp_path / "current.log"
    target.write_bytes(lines_of(20))
    link = tmp_path / "honeypot.ndjson"
    link.symlink_to(target.name)

    def shell_runner(argv, capture_output=True, timeout=None):
        return _sp.run(["/bin/sh", "-c", argv[-1]], capture_output=True,
                       timeout=timeout)

    first = fetch("h", str(link), state, runner=shell_runner)
    assert first.lines == 20
    assert first.rotated is False

    with open(target, "ab") as handle:
        handle.write(lines_of(2, "later"))

    second = fetch("h", str(link), state, runner=shell_runner)
    assert second.rotated is False, (
        "a symlinked log was reported as rotated on an ordinary append")
    assert second.lines == 2, (
        f"{second.lines} lines re-read instead of 2 -- the whole file was "
        f"transferred again")


def test_the_lock_does_not_spin_on_an_unstattable_lock_file(tmp_path):
    """A dangling symlink at the lock path: O_EXCL says it exists, getmtime
    says it does not. That branch used to `continue` without touching the
    deadline or sleeping -- an unbounded spin at 100% CPU, in the one
    function whose timeout is documented as bounding exactly this.
    """
    import time as _time

    path = tmp_path / "s.json"
    lock = tmp_path / (path.name + ".lock")
    lock.symlink_to(tmp_path / "does-not-exist")

    state = PullState(str(path))
    state.record("h", "/l", 10, "1")

    began = _time.monotonic()
    state.save()
    elapsed = _time.monotonic() - began

    assert elapsed < PullState.LOCK_TIMEOUT_SECONDS + 3, (
        f"save() took {elapsed:.1f}s -- the stale-lock deadline was bypassed")


def test_records_written_just_before_a_rotation_are_recovered(state):
    """create + delaycompress leaves the old file at `.1` with its inode;
    the lines appended to it after the last pull used to be lost silently."""
    remote = FakeRemote(lines_of(100, "before"))
    fetch("h", "/l", state, runner=remote.runner)
    remote.rotate_create(lines_of(50, "after"), appended=lines_of(7, "gap"),
                         keep_previous=True)
    result, got = fetch_lines("h", "/l", state, runner=remote.runner)
    assert result.rotated is True
    assert result.lines == 57
    assert sum("gap" in line for line in got) == 7
    assert got[:7] == [line for line in got if "gap" in line], "gap lines come first"
    assert any("recovered 7" in w for w in result.warnings)


def test_an_unrecoverable_rotation_says_so(state):
    remote = FakeRemote(lines_of(100, "before"))
    fetch("h", "/l", state, runner=remote.runner)
    remote.rotate_create(lines_of(50, "after"), appended=lines_of(7, "gap"))
    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.lines == 50
    assert any("not collected" in w for w in result.warnings)


def test_copytruncate_rotation_warns_about_the_gap(state):
    remote = FakeRemote(lines_of(100, "before"))
    fetch("h", "/l", state, runner=remote.runner)
    remote.rotate_copytruncate(lines_of(20, "after"))
    result = fetch("h", "/l", state, runner=remote.runner)
    assert result.rotated is True
    assert any("in place" in w for w in result.warnings)


# --- review finding 4: records split only on b"\n" ---------------------------

@pytest.mark.parametrize("sep", ["\u2028", "\u2029", "\u0085"])
def test_a_unicode_line_separator_in_a_payload_does_not_split_the_record(state, sep):
    """The honeypot writes ensure_ascii=False, so these reach the log raw.
    `str.splitlines()` broke on every one of them, the record became two
    fragments that both failed to parse, and the observation was lost: an
    attacker could erase their own record by ending a payload with U+2028."""
    import json

    record = json.dumps({"payload": "${jndi:ldap://x}" + sep + "tail"},
                        ensure_ascii=False).encode() + b"\n"
    remote = FakeRemote(record + lines_of(2))
    result, got = fetch_lines("vps", "/l", state, runner=remote.runner)
    assert result.lines == 3
    assert json.loads(got[0])["payload"].endswith(sep + "tail")


def test_crlf_is_still_one_record(state):
    remote = FakeRemote(b'{"n": 1}\r\n{"n": 2}\n')
    _, got = fetch_lines("vps", "/l", state, runner=remote.runner)
    assert got == ['{"n": 1}', '{"n": 2}']


def test_the_ssh_argv_turns_off_forwarding():
    """The far end is assumed compromised: an operator's ForwardAgent yes
    must not reach it."""
    from soc_core.ingest.pull import _ssh

    seen = []
    _ssh("vps", "true", runner=lambda argv, **kw: seen.append(argv))
    argv = " ".join(seen[0])
    for opt in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes"):
        assert opt in argv


# --- review finding 2: the IPS log on the VPS has a route into the SIEM -----

IPS_LOG = (
    b"[2026-12-14 10:00:00.000] [INFO] IPS started on interface eth0\n"
    b"[2026-12-14 10:00:01.000] [ALERT] Detected SQL Injection (Union Based) "
    b"from 192.0.2.9:80 in 0.01ms | SRC_IP: 192.0.2.9 | ATTACK: SQL Injection "
    b"(Union Based) | PORT: 80 | RESPONSE_TIME: 0.01ms\n"
    b"[2026-12-14 10:00:02.000] [ERROR] Failed to block IP: 192.0.2.9 | SRC_IP: 192.0.2.9\n"
)


def test_cmd_pull_source_ips_ingests_detections_and_ops(tmp_path, capsys, monkeypatch):
    import argparse

    from soc_core.ingest import cli as cli_mod
    from soc_core.ingest import pull as pull_mod
    from soc_core.store import EventStore

    remote = FakeRemote(IPS_LOG)
    seen_paths = []

    def fake_fetch_lines(host, path, st, **kw):
        seen_paths.append(path)
        return fetch_lines(host, path, st, runner=remote.runner)

    monkeypatch.setattr(pull_mod, "fetch_lines", fake_fetch_lines)
    monkeypatch.setenv("SOC_IPS_LOG_TZ", "UTC")
    db = str(tmp_path / "db.sqlite")
    args = argparse.Namespace(
        host="vps", source="ips", path=None, identity=None, ssh_port=2222,
        state=str(tmp_path / "s.json"), db=db)
    assert cli_mod.cmd_pull(args) == 0
    assert seen_paths == ["/var/log/ipsd/ips_events.log"]
    with EventStore(db) as store:
        assert store.count() == 1
        assert len(store.ops_events(limit=10)) == 2
    out = capsys.readouterr().out
    assert "1 new" in out

    # A bad zone stops the pull before anything is fetched. It used to reject
    # every line and then save the offset past them.
    monkeypatch.setenv("SOC_IPS_LOG_TZ", "Not/AZone")
    args.state, args.db = str(tmp_path / "s2.json"), str(tmp_path / "db2.sqlite")
    seen_paths.clear()
    assert cli_mod.cmd_pull(args) == 1
    assert seen_paths == []


def test_pull_parser_defaults_to_the_honeypot():
    from soc_core.ingest import cli as cli_mod

    args = cli_mod.build_parser().parse_args(["pull", "--host", "vps"])
    assert args.source == "honeypot" and args.path is None
