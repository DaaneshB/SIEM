"""The VPS collector, its helper on the VPS, and the health records."""
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from soc_core import credhash
from soc_core.ingest import remote as remote_mod
from soc_core.ingest.remote import (LocalError, Remote, RemoteError, State, collect,
                                    collect_sensor)
from soc_core.mappers import honeypot, vps

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "deploy" / "vps" / "soc-logread"
LOG = "honeypot.ndjson"


def observation(n: int, src: str = "198.51.100.7") -> bytes:
    return (json.dumps({"time_ms": 1_760_000_000_000 + n, "service": "http",
                        "src_ip": src, "src_port": 1024 + n, "dst_port": 80,
                        "payload": f"GET /{n} HTTP/1.1"}) + "\n").encode()


class FakeVps:
    """Answers like soc-logread, from memory. Files are [name, inode, bytes]."""

    def __init__(self):
        self.files = {s: [] for s in remote_mod.SENSORS}
        self.missing = set()
        self.reads = 0
        self.fail_reads_after = None

    def __call__(self, argv, timeout, limit):
        words = argv[-1].split(" ")
        if words[1] in self.missing:
            return subprocess.CompletedProcess(argv, 2, b"", b"soc-logread: not installed\n")
        files = self.files[words[1]]
        if words[0] == "list":
            out = json.dumps({"files": [
                {"name": n, "inode": i, "size": len(d), "mtime_ns": k,
                 "head": hashlib.sha256(d[:256]).hexdigest() if len(d) >= 256 else None}
                for k, (n, i, d) in enumerate(files)]}).encode()
        else:
            self.reads += 1
            if self.fail_reads_after is not None and self.reads > self.fail_reads_after:
                return subprocess.CompletedProcess(argv, 255, b"", b"Connection reset\n")
            data = next(d for n, i, d in files if n == words[2] and i == int(words[3]))
            out = data[int(words[4]):int(words[4]) + int(words[5])]
        assert len(out) <= limit
        return subprocess.CompletedProcess(argv, 0, out, b"")


@pytest.fixture
def box(store, tmp_path):
    class Box:
        vps = FakeVps()
        state_path = str(tmp_path / "state.json")

        def run(self, sensor="honeypot", removed=()):
            state = State(self.state_path)
            state.removed("socpull@vps").extend(map(list, removed))
            report = collect_sensor(Remote("socpull@vps", port=62222, runner=self.vps),
                                    store, state, sensor)
            # What collect_and_record does once the result is stored.
            state.unreported("socpull@vps").clear()
            state.save()
            return report

        def count(self):
            return store.stats()["total_events"]

    return Box()


def test_growth_is_read_once(box):
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(5)))]]
    assert box.run().events == 5
    assert box.run().bytes_read == 0
    box.vps.files["honeypot"][0][2] += observation(5)
    assert box.run().events == 1
    assert box.count() == 6


def test_every_file_of_several_rotations_is_read(box):
    """A laptop that was off for days comes back to several rotated files."""
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    box.run()
    box.vps.files["honeypot"] = [
        [LOG + "-20251001", 1, observation(0) + observation(1)],
        [LOG + "-20251002", 2, observation(2)],
        [LOG + "-20251003", 3, observation(3)],
        [LOG, 4, observation(4)]]
    report = box.run()
    assert (report.events, report.lost_bytes) == (4, 0)


def test_a_deleted_file_with_unread_data_is_reported_lost(box, monkeypatch):
    monkeypatch.setattr(remote_mod, "RUN_BYTES", len(observation(0)))
    box.vps.files["honeypot"] = [[LOG, 1, observation(0) + observation(1)]]
    assert box.run().behind_bytes == len(observation(1))
    box.vps.files["honeypot"] = [[LOG, 2, b""]]
    assert box.run().lost_bytes == len(observation(1))
    assert box.run().lost_bytes == 0, "counted twice"


def test_a_file_deleted_before_it_was_ever_seen_is_reported_lost(box):
    assert box.run(removed=[("honeypot", 77, 5000), ("cowrie", 78, 1)]).lost_bytes == 5000


def grow_and_delete(box, late):
    """Read 3 records of a file, let it grow by 7 and be deleted, its inode
    taken over by a new log. `late` runs once before the VPS mentions it."""
    old = b"".join(map(observation, range(10)))
    box.vps.files["honeypot"] = [[LOG, 5, old[:3 * len(observation(0))]]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 5, b"".join(map(observation, range(50, 54)))]]
    lost = box.run().lost_bytes if late else 0
    lost += box.run(removed=[("honeypot", 5, len(old))]).lost_bytes
    return lost + box.run().lost_bytes, len(old) - 3 * len(observation(0))


@pytest.mark.parametrize("late", [False, True])
def test_loss_is_exact_when_the_inode_was_reused(box, late):
    lost, expected = grow_and_delete(box, late)
    assert lost == expected
    assert box.count() == 3 + 4


def test_a_file_read_to_the_end_and_deleted_is_no_loss(box):
    data = observation(0)
    box.vps.files["honeypot"] = [[LOG + "-1", 5, data], [LOG, 6, b""]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 6, b""]]
    assert box.run().lost_bytes == 0
    assert box.run(removed=[("honeypot", 5, len(data))]).lost_bytes == 0


def test_a_deletion_is_still_counted_after_a_failed_run(box):
    box.vps.files["health"] = [["health.ndjson", 1, (json.dumps(
        {"time_ms": 1, "sensors": [{"name": "honeypot", "active": True, "removed": [
            {"inode": 9, "size": 1234}], "removed_more_bytes": 10}]}) + "\n").encode()]]
    box.run("health")
    assert box.run("honeypot").lost_bytes == 1244
    assert box.run("honeypot").lost_bytes == 0


def test_a_bad_key_stops_the_run_before_anything_is_read(box, store, tmp_path, monkeypatch):
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    monkeypatch.setenv("SOC_CREDENTIAL_KEY_FILE", str(tmp_path / "bad"))
    (tmp_path / "bad").write_text("")
    credhash.reset_cache()
    remote = Remote("socpull@vps", port=1, runner=box.vps)
    with pytest.raises(RemoteError, match="holds 0 bytes of key"):
        remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert box.vps.reads == 0
    assert status(store)["collector"] == "down"


def test_loss_stays_visible_after_a_good_run(box, store):
    remote = Remote("socpull@vps", port=1, runner=box.vps)
    box.vps.files["honeypot"] = [[LOG, 1, b"not a record\n"]]
    remote_mod.collect_and_record(remote, store, State(box.state_path))
    remote_mod.collect_and_record(remote, store, State(box.state_path))
    row = next(s for s in store.sensor_health(900) if s["sensor"] == "collector")
    assert row["status"] == "degraded" and "1 unreadable" in row["detail"]


def test_no_room_at_home_stops_before_reading(box, monkeypatch):
    monkeypatch.setattr(remote_mod, "MIN_FREE_BYTES", 1 << 62)
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    with pytest.raises(LocalError, match="GB free"):
        box.run()
    monkeypatch.undo()
    assert box.run().events == 1


def test_the_store_limit_counts_data_and_not_freed_space(box, store, monkeypatch):
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(400)))]]
    box.run()
    full = store.used_bytes()
    store.prune(int(time.time() * 1000))
    assert store.used_bytes() < full / 2
    monkeypatch.setattr(remote_mod, "MAX_STORE_BYTES", full // 2)
    box.vps.files["honeypot"][0][2] += observation(400)
    assert box.run().events == 1


def test_loss_survives_a_run_that_died(box, store, monkeypatch):
    remote = Remote("socpull@vps", port=1, runner=box.vps)
    box.vps.files["honeypot"] = [[LOG, 1, b"not a record\n" + observation(0)]]
    box.vps.files["cowrie"] = [["cowrie.json", 2, b"{}\n"]]
    real, calls = store.insert_many, []

    def locked(events):
        calls.append(1)
        if len(calls) == 2:
            raise sqlite3.OperationalError("database is locked")
        return real(events)

    monkeypatch.setattr(store, "insert_many", locked)
    with pytest.raises(LocalError, match="database is locked"):
        remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert status(store)["collector"] == "down"
    monkeypatch.undo()
    reports = remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert next(r for r in reports if r.sensor == "honeypot").unparsed == 1
    assert status(store)["collector"] == "degraded"
    again = remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert not any(r.lossy for r in again), "reported twice"


def test_an_error_that_cost_nothing_does_not_linger(box, store):
    remote = Remote("socpull@vps", port=1, runner=box.vps)
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    box.vps.fail_reads_after = 0
    remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert status(store)["collector"] == "degraded"
    box.vps.fail_reads_after = None
    remote_mod.collect_and_record(remote, store, State(box.state_path))
    assert status(store)["collector"] == "healthy"


def test_a_short_file_whose_inode_was_reused_is_read_from_the_top(box):
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(10, 14)))]]
    assert box.run().events == 4


def test_an_ips_line_from_the_future_does_not_hide_a_dead_sensor(box, store):
    box.vps.files["ips"] = [["ips_events.log", 1,
                            b"[2099-12-23 08:19:00.337] [INFO] Pattern matcher initialized using Aho-Corasick algorithm\n"]]
    box.run("ips")
    row = store.ops_events(limit=1)
    assert row and row[0]["time_ms"] <= time.time() * 1000


def test_collect_deletes_nothing_unless_asked(monkeypatch, tmp_path, box):
    from soc_core.ingest import cli
    from soc_core.store import EventStore

    db = str(tmp_path / "e.db")
    with EventStore(db) as store:
        store.insert_many([honeypot.map_line(observation(0).decode())])
    monkeypatch.setattr(remote_mod, "run_capped", None)
    monkeypatch.setattr(remote_mod.Remote, "_call",
                        lambda self, command, limit: b'{"files": []}')
    argv = ["--db", db, "collect", "--host", "socpull@vps", "--state", str(tmp_path / "s")]
    assert cli.main(argv) == 0
    with EventStore(db) as store:
        assert store.count() == 1
    assert cli.main(argv + ["--keep-days", "30"]) == 0
    with EventStore(db) as store:
        assert store.count() == 0


def run_cli(monkeypatch, tmp_path, vps_, *extra):
    from soc_core.ingest import cli

    init = remote_mod.Remote.__init__
    monkeypatch.setattr(remote_mod.Remote, "__init__",
                        lambda self, host, **kw: init(self, host, **{**kw, "runner": vps_}))
    code = cli.main(["--db", str(tmp_path / "cli.db"), "collect", "--host", "socpull@vps",
                     "--state", str(tmp_path / "cli.json"), *extra])
    monkeypatch.undo()
    return code


def test_keep_days_frees_a_store_that_is_full(monkeypatch, tmp_path, box):
    from soc_core.store import EventStore

    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(400)))]]
    assert run_cli(monkeypatch, tmp_path, box.vps) == 0
    with EventStore(str(tmp_path / "cli.db")) as store:
        full = store.used_bytes()
    box.vps.files["honeypot"][0][2] += observation(400)
    monkeypatch.setattr(remote_mod, "MAX_STORE_BYTES", full // 2)
    assert run_cli(monkeypatch, tmp_path, box.vps) == 1
    monkeypatch.setattr(remote_mod, "MAX_STORE_BYTES", full // 2)
    assert run_cli(monkeypatch, tmp_path, box.vps, "--keep-days", "30") == 0


def test_a_negative_age_is_refused(monkeypatch, tmp_path, box):
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, tmp_path, box.vps, "--keep-days", "-1")


def test_an_old_attack_is_found_after_a_run_that_was_cut_short(monkeypatch, tmp_path, box):
    from soc_core.store import EventStore

    def login(at_ms):
        return (json.dumps({"time_ms": at_ms, "service": "ssh", "src_ip": "198.51.100.7",
                            "src_port": at_ms % 60000, "dst_port": 22,
                            "credentials": [["root", "x"]]}) + "\n").encode()

    now = int(time.time() * 1000)
    old = b"".join(login(now - 10 * 86_400_000 + n * 1000) for n in range(200))
    box.vps.files["honeypot"] = [[LOG, 1, old + login(now)]]
    box.vps.files["ips"] = [["ips_events.log", 2, b"x\n"]]
    real = remote_mod._read_file

    def stops_at_ips(remote, store, state, sensor, *rest):
        if sensor == "ips":
            raise LocalError("disk full")
        return real(remote, store, state, sensor, *rest)

    monkeypatch.setattr(remote_mod, "_read_file", stops_at_ips)
    assert run_cli(monkeypatch, tmp_path, box.vps) == 1
    assert run_cli(monkeypatch, tmp_path, box.vps) == 0
    with EventStore(str(tmp_path / "cli.db")) as store:
        assert store.query(source="correlation")


def test_local_trouble_is_a_message_and_not_a_traceback(monkeypatch, tmp_path, box):
    for damaged in ('{"honeypot": []}', '{"honeypot": {"5": []}}', '{"removed": [1]}',
                    '{"waiting": {"oldest_ms": null}}'):
        (tmp_path / "cli.json").write_text('{"socpull@vps": %s}' % damaged)
        assert run_cli(monkeypatch, tmp_path, box.vps) == 1
    (tmp_path / "cli.json").unlink()
    (tmp_path / "cli.db").unlink()
    (tmp_path / "cli.db").mkdir()
    assert run_cli(monkeypatch, tmp_path, box.vps) == 1


def test_a_short_log_read_and_deleted_is_no_loss_when_its_number_is_reused(box):
    data = observation(0)
    box.vps.files["honeypot"] = [[LOG, 5, data]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 5, observation(1) + observation(2)]]
    assert box.run(removed=[("honeypot", 5, len(data))]).lost_bytes == 0
    assert box.count() == 3


def test_a_successor_with_the_same_number_is_settled_for_itself(box):
    box.vps.files["honeypot"] = [[LOG, 5, b"".join(map(observation, range(3)))]]
    box.run()
    new = b"".join(map(observation, range(10, 20)))
    box.vps.files["honeypot"] = [[LOG, 5, new]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 6, b""]]
    assert box.run(removed=[("honeypot", 5, len(new))]).lost_bytes == 0


def test_an_address_cannot_carry_text(box):
    line = json.loads(observation(0))
    line["src_ip"] = "fe80::1%\x1b[2J"
    event = honeypot.map_line(json.dumps(line))
    assert "\x1b" not in str(event) and "[2J" not in str(event)


def test_a_rotation_between_list_and_read_is_retried(box):
    box.vps.files["honeypot"] = [[LOG, 1, observation(0)]]
    real, calls = box.vps, []

    def runner(argv, timeout, limit):
        if argv[-1].startswith("read") and not calls:
            calls.append(1)
            return subprocess.CompletedProcess(argv, 2, b"", b"soc-logread: file was rotated\n")
        return real(argv, timeout, limit)

    box.vps = runner
    report = box.run()
    assert (report.error, report.events) == (None, 1)


def test_connections_in_one_millisecond_are_all_kept(box):
    base = json.loads(observation(0))
    lines = [json.dumps({**base, "src_port": port, "service": service}) + "\n"
             for port in range(5) for service in ("http", "rdp")]
    box.vps.files["honeypot"] = [[LOG, 1, "".join(lines).encode()]]
    assert box.run().events == 10


def test_a_long_attack_stays_one_finding_and_an_old_one_is_found(store):
    from soc_core.detect import load_rules
    from soc_core.detect.threshold import hit_to_finding, run_thresholds
    from soc_core.mappers import cowrie

    rules = [r for r in load_rules() if "Stuffing" in r.title]
    start = int(time.time()) - 80 * 3600

    def attempts(first, last):
        store.insert_many(cowrie.map_record({
            "eventid": "cowrie.login.failed", "session": f"s{n}", "protocol": "ssh",
            "src_ip": "198.51.100.7", "dst_port": 22, "username": "root", "password": str(n),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start + n * 20))})
            for n in range(first, last))

    def findings():
        store.upsert_many(map(hit_to_finding, run_thresholds(store, rules)))
        return store.query(source="correlation")

    per_hour = 180
    for hour in range(0, 30, 6):
        attempts(hour * per_hour, (hour + 6) * per_hour)
        found = findings()
        assert len(found) == 1 and found[0]["count"] == (hour + 6) * per_hour
    # Something newer moves the usual lookback past all of it.
    assert len(run_thresholds(store, rules, lookback_seconds=90 * 3600)) == 1


def test_a_reused_inode_is_a_new_file(box):
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(5)))]]
    box.run()
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(10, 20)))]]
    assert box.run().events == 10


def test_a_backlog_over_the_limit_is_finished_later_not_skipped(box, monkeypatch):
    monkeypatch.setattr(remote_mod, "RUN_BYTES", 1000)
    monkeypatch.setattr(remote_mod, "CHUNK_BYTES", 400)
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(40)))]]
    first = box.run()
    assert first.behind_bytes > 0 and first.lost_bytes == 0
    for _ in range(20):
        box.run()
    assert box.count() == 40


def test_an_unfinished_line_waits_and_a_dead_files_last_line_does_not(box):
    whole = observation(1)
    box.vps.files["honeypot"] = [[LOG, 1, observation(0) + whole[:-1]]]
    assert box.run().events == 1
    box.vps.files["honeypot"] = [[LOG + "-20251001", 1, observation(0) + whole[:-1]],
                                 [LOG, 2, b""]]
    box.run()
    assert box.run().events + box.count() >= 2
    assert box.count() == 2


def test_a_line_longer_than_a_chunk_costs_only_itself(box, monkeypatch):
    monkeypatch.setattr(remote_mod, "CHUNK_BYTES", 300)
    data = observation(0) + b"x" * 1000 + b"\n" + observation(1)
    box.vps.files["honeypot"] = [[LOG, 1, data]]
    report = box.run()
    assert box.count() == 2
    assert report.lost_bytes >= 600


def test_a_dropped_connection_resumes_without_repeating_or_losing(box, monkeypatch):
    monkeypatch.setattr(remote_mod, "CHUNK_BYTES", 400)
    box.vps.files["honeypot"] = [[LOG, 1, b"".join(map(observation, range(20)))]]
    box.vps.fail_reads_after = 3
    assert box.run().error == "Connection reset"
    box.vps.fail_reads_after = None
    box.run()
    assert box.count() == 20


def test_our_own_checks_are_dropped_and_nothing_else_from_loopback(box):
    box.vps.files["honeypot"] = [[LOG, 1, observation(0, vps.CHECK_ADDRESS)
                                  + observation(1, "127.0.0.1")]]
    report = box.run()
    assert (report.own_checks, report.events) == (1, 1)


@pytest.mark.parametrize("entry", [
    {"name": "../../etc/shadow"}, {"name": "honeypot.ndjson 1 0 5;id"}, {"inode": "1"},
    {"size": -1}, {"size": True}, {"head": "zz"}, {"mtime_ns": None}, {"name": None}])
def test_a_lying_vps_is_refused(entry, store, tmp_path):
    good = {"name": LOG, "inode": 1, "size": 1, "mtime_ns": 1, "head": None}

    def runner(argv, timeout, limit):
        assert argv[-1].startswith("list "), "asked for a file with a bad entry"
        return subprocess.CompletedProcess(
            argv, 0, json.dumps({"files": [{**good, **entry}]}).encode(), b"")

    report = collect_sensor(Remote("h", port=1, runner=runner), store,
                            State(str(tmp_path / "s")), "honeypot")
    assert "makes no sense" in report.error


def test_an_absent_sensor_is_not_an_error(box):
    box.vps.missing.add("cowrie")
    report = box.run("cowrie")
    assert not report.installed and report.error is None


def test_an_unreachable_vps_is_asked_once(store, tmp_path):
    calls = []

    def runner(argv, timeout, limit):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 255, b"", b"No route to host\n")

    reports = collect(Remote("h", port=1, runner=runner), store, State(str(tmp_path / "s")))
    assert len(calls) == 1 and reports[0].error == "No route to host"


def test_a_damaged_state_file_is_not_silently_replaced(tmp_path):
    (tmp_path / "s").write_text("{")
    with pytest.raises(RemoteError, match="cannot read"):
        State(str(tmp_path / "s"))


def test_output_over_the_limit_is_cut_off():
    code = "import sys\nwhile True: sys.stdout.write('x' * 65536)"
    with pytest.raises(RemoteError, match="more than"):
        remote_mod.run_capped([sys.executable, "-c", code], timeout=30, limit=1000)


def test_a_silent_peer_is_timed_out():
    with pytest.raises(RemoteError, match="no answer"):
        remote_mod.run_capped([sys.executable, "-c", "import time; time.sleep(60)"],
                              timeout=1)


def test_only_one_collector_runs_at_a_time(tmp_path):
    lock = str(tmp_path / "lock")
    with remote_mod.run_lock(lock):
        with pytest.raises(RemoteError, match="already running"):
            with remote_mod.run_lock(lock):
                pass
    with remote_mod.run_lock(lock):
        pass


# -- the helper on the VPS ---------------------------------------------------

posix = pytest.mark.skipif(os.name == "nt", reason="runs on the VPS, which is Linux")


@pytest.fixture
def helper(tmp_path):
    root = tmp_path / "log"
    (root / "honeypot").mkdir(parents=True)
    (root / "cowrie").mkdir()
    script = tmp_path / "soc-logread"
    source = HELPER.read_text(encoding="utf-8")
    assert 'LOG_ROOT = "/var/log"' in source
    script.write_text(source.replace('LOG_ROOT = "/var/log"', f"LOG_ROOT = {str(root)!r}"),
                      encoding="utf-8")

    def call(command, timeout=20, limit=None):
        return subprocess.run([sys.executable, "-I", str(script)], capture_output=True,
                              env={"SSH_ORIGINAL_COMMAND": command}, timeout=timeout)

    call.root = root
    return call


@posix
def test_the_real_helper_and_collector_work_together(helper, store, tmp_path):
    log = helper.root / "honeypot" / LOG
    log.write_bytes(b"".join(map(observation, range(30))))
    remote = Remote("h", port=1, runner=lambda argv, timeout, limit: helper(argv[-1]))
    state = tmp_path / "s"
    assert collect_sensor(remote, store, State(str(state)), "honeypot").events == 30
    log.rename(log.with_name(LOG + "-20251001"))
    log.write_bytes(observation(30))
    report = collect_sensor(remote, store, State(str(state)), "honeypot")
    assert (report.events, report.lost_bytes, report.error) == (1, 0, None)
    assert not collect_sensor(remote, store, State(str(state)), "ips").installed


@posix
@pytest.mark.parametrize("command", [
    "", "id", "sh -c id", "list", "list ../..", "list honeypot; id", "list honeypot\nid",
    "read honeypot ../../etc/passwd 1 0 10", "read honeypot honeypot.ndjson 1 0",
    "read cowrie auth_random.json 1 0 10", "read honeypot honeypot.ndjson 1 -5 10",
    "read honeypot honeypot.ndjson\n 1 0 10", "read honeypot status.json 1 0 10"])
def test_the_helper_refuses_everything_else(helper, command):
    done = helper(command)
    assert done.returncode == 2 and done.stdout == b""


@posix
def test_the_helper_is_not_fooled_by_links_and_pipes(helper):
    folder = helper.root / "honeypot"
    (folder / LOG).symlink_to("/etc/passwd")
    os.mkfifo(folder / (LOG + ".1"))
    assert json.loads(helper("list honeypot").stdout)["files"] == []
    inode = os.stat("/etc/passwd").st_ino
    assert helper(f"read honeypot {LOG} {inode} 0 100").returncode == 2


# -- health ------------------------------------------------------------------

def health_line(now_ms, **sensor):
    entry = {"name": "honeypot", "ok": True, "active": True, "disk_used": 0.1,
             "ports": [{"port": 80, "service": "http", "ok": True, "detail": "replied"}],
             **sensor}
    return json.dumps({"time_ms": now_ms, "sensors": [entry]})


def status(store):
    return {s["sensor"]: s["status"] for s in store.sensor_health(900)}


def test_health_states(store):
    now = int(time.time() * 1000)
    store.insert_ops_many(vps.map_line(health_line(now - 3000)))
    assert status(store)["honeypot"] == "quiet"
    bad = [{"port": 80, "service": "http", "ok": False, "detail": "timed out"}]
    store.insert_ops_many(vps.map_line(health_line(now - 2000, ports=bad)))
    assert status(store)["honeypot"] == "down"
    store.insert_ops(vps.record("collector", "ERROR", "pull_failed", "No route", now - 1000))
    assert status(store)["honeypot"] == "unreachable"
    store.insert_ops(vps.record("collector", "INFO", "pull_ok", "fine", now - 500))
    store.insert_ops_many(vps.map_line(health_line(now)))
    assert status(store) == {"honeypot": "quiet", "collector": "healthy"}


@pytest.mark.parametrize("line", [
    "", "[]", "{}", "null", '{"time_ms": 1, "sensors": [1, null, {"name": "evil"}]}',
    '{"time_ms": "x", "sensors": []}', '{"time_ms": 1e999, "sensors": []}', "[" * 100000])
def test_bad_health_lines_make_no_records(line):
    assert vps.map_line(line) == []
    assert vps.removed_files(line) == []


def test_prune_keeps_what_is_recent(store):
    now = int(time.time() * 1000)
    for age_days in (1, 100):
        store.insert_ops(vps.record("collector", "INFO", "pull_ok", "x",
                                    now - age_days * 86_400_000))
    assert store.prune(now - 90 * 86_400_000) == 1
