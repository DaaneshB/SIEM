"""The files that go to the VPS. The deploy itself needs a real machine; these
catch what a change can break without one."""
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from soc_core.ingest import check
from soc_core.mappers import cowrie, vps
from soc_core.store import sqlite_store

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
SCRIPT = (DEPLOY / "honeypot-vps.sh").read_text(encoding="utf-8")

posix = pytest.mark.skipif(os.name == "nt", reason="runs on the VPS, which is Linux")


@posix
def test_the_script_parses():
    subprocess.run([shutil.which("bash"), "-n", str(DEPLOY / "honeypot-vps.sh")], check=True)


def test_vps_programs_have_unix_line_ends_and_compile():
    for name in ("soc-logread", "soc-health", "soc-selftest"):
        data = (DEPLOY / "vps" / name).read_bytes()
        assert b"\r" not in data
        compile(data, name, "exec")
    assert b"\r" not in (DEPLOY / "honeypot-vps.sh").read_bytes()


def test_no_setting_opens_a_way_out_for_the_sensors():
    assert re.search(r'for user in \("honeypot", "cowrie", "ipsd", "socpull"\)', SCRIPT)
    assert "ufw default deny outgoing" in SCRIPT
    assert 'restrict,command="/usr/local/sbin/soc-logread"' in SCRIPT


def test_ipsd_reads_the_plain_http_on_443():
    """No rule is compiled for 443, and our listener does not speak TLS there."""
    assert re.search(r"^Environment=IPS_EXTRA_PORTS=443:80$", SCRIPT, re.M)
    rules = ROOT / "IPS" / "Configurations" / "rules.json"
    if rules.exists():
        ports = {p for r in json.loads(rules.read_text(encoding="utf-8")) for p in r["ports"]}
        assert 443 not in ports


def test_ipsd_blocks_through_its_own_nftables_table():
    assert "IPS_FIREWALL" not in SCRIPT, "ipsd has no such choice any more"
    assert re.search(r"install -y [^>]*\bnftables conntrack\b", SCRIPT)
    # A second run must not take that table for a stranger's.
    assert "^table inet ipsd " in SCRIPT


@posix
@pytest.mark.parametrize("install,mode,lifts", [
    ("yes", "alert", True), ("yes", "block", False), ("no", "block", True)])
def test_bans_do_not_outlive_blocking(tmp_path, install, mode, lifts):
    """Switched to watching, or off: the kernel would keep the bans."""
    start = SCRIPT.index("# Bans outlive the ipsd that made them.")
    lines = SCRIPT[start:SCRIPT.index("\nfi\n", start) + 4]
    for tool in ("nft", "ipsd"):
        stub = tmp_path / tool
        stub.write_text(f'#!/bin/sh\necho {tool} "$@" >> "{tmp_path}/calls"\nexit 1\n')
        stub.chmod(0o755)
    (tmp_path / "calls").touch()
    script = "set -euo pipefail\nnote() { echo \"$*\"; }\n" + lines.replace(
        "/usr/local/bin/ipsd", f"{tmp_path}/ipsd") + "echo went on\n"
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={
        "PATH": f"{tmp_path}:/usr/bin:/bin", "INSTALL_IPSD": install, "IPSD_MODE": mode})
    calls = (tmp_path / "calls").read_text().splitlines()
    assert calls == (["ipsd unblock --all", "nft delete table inet ipsd"] if lifts else [])
    assert ("WARNING" in done.stdout) is lifts, "ipsd failed here, and that is said"
    assert "went on" in done.stdout, done.stderr


def test_cowrie_is_pinned_by_hash():
    lock = (DEPLOY / "cowrie" / "requirements.lock").read_text(encoding="utf-8")
    pins = re.findall(r"^[a-z][\w.-]*==\S+ \\\n    --hash=sha256:[0-9a-f]{64}", lock, re.M)
    assert len(pins) == len(re.findall(r"^[a-z].*==", lock, re.M)) > 10
    assert "--require-hashes --only-binary :all:" in SCRIPT


def test_the_ports_agree_everywhere():
    config = (DEPLOY / "cowrie" / "cowrie.cfg").read_text(encoding="utf-8")
    cowrie_ports = {int(p) for p in re.findall(r"tcp:(\d+):", config)}
    ours = {int(p) for p in re.findall(r"(\d+):\w+", re.search(
        r'INSTALL_COWRIE\}" = yes \]; then\n    PORTS="([^"]+)"', SCRIPT).group(1))}
    assert cowrie_ports == set(sqlite_store.COWRIE_PORTS)
    assert check.PORTS == {**{p: "cowrie" for p in cowrie_ports},
                           **{p: "honeypot" for p in ours}}


def test_the_check_address_agrees():
    source = (DEPLOY / "vps" / "soc-health").read_text(encoding="utf-8")
    assert f'CHECK_FROM = "{vps.CHECK_ADDRESS}"' in source


def load_health():
    from importlib.machinery import SourceFileLoader
    from importlib.util import module_from_spec, spec_from_loader

    loader = SourceFileLoader("soc_health", str(DEPLOY / "vps" / "soc-health"))
    module = module_from_spec(spec_from_loader("soc_health", loader))
    sys.dont_write_bytecode, before = True, sys.dont_write_bytecode
    try:
        loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


@posix
def test_make_room_deletes_oldest_first_and_never_the_live_log(tmp_path, monkeypatch):
    health = load_health()
    for age, name in enumerate(["honeypot.ndjson", "honeypot.ndjson-3", "honeypot.ndjson-2",
                                "honeypot.ndjson-1"]):
        (tmp_path / name).write_text("x")
        os.utime(tmp_path / name, (1000 - age, 1000 - age))
    outside = tmp_path.parent / "outside"
    outside.write_text("keep")
    (tmp_path / "honeypot.ndjson-0").symlink_to(outside)
    shares = iter([0.9, 0.9, 0.5, 0.5])
    monkeypatch.setattr(health, "KEEP_DAYS", 100_000)
    monkeypatch.setattr(health, "disk_share", lambda path: next(shares))
    oldest = [os.stat(tmp_path / f"honeypot.ndjson-{n}").st_ino for n in (1, 2)]
    removed, more = health.make_room({"log_dir": str(tmp_path), "rotated": r"honeypot\.ndjson[.-][0-9-]+"})
    assert ([r["inode"] for r in removed], more) == (oldest, 0)
    assert outside.read_text() == "keep"
    assert (tmp_path / "honeypot.ndjson").exists()
    # What it deleted is what the collector reports as lost.
    line = json.dumps({"time_ms": 1, "sensors": [{"name": "honeypot", "removed": removed}]})
    assert [(s, size) for s, _, size in vps.removed_files(line)] == [("honeypot", 1)] * 2


@posix
def test_a_hostile_status_file_cannot_hang_or_mislead(tmp_path):
    health = load_health()
    path = tmp_path / "status.json"
    os.mkfifo(path)
    assert health.sensor_status({"status_file": str(path)}) == {}
    path.unlink()
    path.write_text('{"lost": "many", "accepted": -1, "recorded": 7, "evil": 1}')
    assert health.sensor_status({"status_file": str(path)}) == {"recorded": 7}


@posix
def test_the_logs_of_a_switched_off_sensor_still_age(tmp_path, monkeypatch):
    health = load_health()
    (tmp_path / "log").mkdir()
    for name, age in (("cowrie.json", 40), ("cowrie.json-1", 40), ("cowrie.json-2", 1)):
        (tmp_path / "log" / name).write_text("x")
        when = time.time() - age * 86400
        os.utime(tmp_path / "log" / name, (when, when))
    config = tmp_path / "health.json"
    config.write_text(json.dumps({"sensors": [{
        "name": "cowrie", "log_dir": str(tmp_path / "log"), "ports": [],
        "rotated": r"cowrie\.json([.-][0-9-]+)?"}]}))
    monkeypatch.setattr(health, "CONFIG", str(config))
    monkeypatch.setattr(health, "OUT", str(tmp_path / "health.ndjson"))
    monkeypatch.setattr(health, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(health, "disk_share", lambda path: 0.1)
    monkeypatch.setattr(sys, "argv", ["soc-health"])
    health.main()
    assert os.listdir(tmp_path / "log") == ["cowrie.json-2"]
    line = (tmp_path / "health.ndjson").read_text()
    assert len(vps.removed_files(line)) == 2 and vps.map_line(line) == []


def test_the_command_rules_are_loaded():
    assert len(cowrie.command_rules()) == 4


@posix
def test_captured_files_cannot_crowd_out_the_log(tmp_path, monkeypatch):
    health = load_health()
    monkeypatch.setattr(health, "CAPTURES_BYTES", 250)
    monkeypatch.setattr(health, "disk_share", lambda path: 0.1)
    for n in range(5):
        (tmp_path / str(n)).write_bytes(b"x" * 100)
        os.utime(tmp_path / str(n), (n, n))
    health.trim_captures({"captures": str(tmp_path), "log_dir": str(tmp_path)})
    assert sorted(os.listdir(tmp_path)) == ["3", "4"]


@posix
def test_a_link_anywhere_in_the_path_is_refused(tmp_path):
    health = load_health()
    (tmp_path / "real" / "downloads").mkdir(parents=True)
    (tmp_path / "state").symlink_to(tmp_path / "real")
    os.close(health.open_folder(str(tmp_path / "real" / "downloads")))
    with pytest.raises(OSError):
        health.open_folder(str(tmp_path / "state" / "downloads"))


def test_a_sensor_that_is_switched_off_is_not_reported_as_broken():
    line = json.dumps({"time_ms": 1, "sensors": [
        {"name": "cowrie", "removed": [{"inode": 3, "size": 10}], "removed_more_bytes": 0}]})
    assert vps.map_line(line) == []
    assert vps.removed_files(line) == [("cowrie", 3, 10)]


@posix
@pytest.mark.parametrize("code,ok,level", [(0, True, "INFO"), (1, True, "WARNING"),
                                           (2, False, "ERROR"), (124, False, "ERROR")])
def test_ipsd_is_judged_by_its_own_status(tmp_path, monkeypatch, code, ok, level):
    """It has no port to try. Losing packets is reported but not restarted:
    a restart would only lose more."""
    health = load_health()
    config = tmp_path / "health.json"
    config.write_text(json.dumps({"sensors": [{
        "name": "ipsd", "unit": "ipsd.service", "ports": [], "log_dir": str(tmp_path),
        "rotated": "none", "status": ["ipsd", "status"]}]}))
    calls = []

    def run(*argv):
        calls.append(argv)
        out = {"is-active": "active\n"}.get(argv[1], "Health: as told\n")
        return subprocess.CompletedProcess(argv, code if argv[0] == "ipsd" else 0, out, "")

    monkeypatch.setattr(health, "run", run)
    monkeypatch.setattr(health, "CONFIG", str(config))
    monkeypatch.setattr(health, "OUT", str(tmp_path / "health.ndjson"))
    monkeypatch.setattr(health, "STATE", str(tmp_path / "state.json"))
    monkeypatch.setattr(sys, "argv", ["soc-health"])
    for _ in range(3):
        health.main()
    lines = (tmp_path / "health.ndjson").read_text().splitlines()
    entry = json.loads(lines[-1])["sensors"][0]
    assert entry["ok"] is ok and entry["restarted"] is not ok
    records = vps.map_line(lines[-1])
    assert records[0]["source"] == "ips" and records[0]["level"] == level
    assert ("as told" in records[0]["message"]) == (code != 0)


@posix
def test_a_full_disk_is_no_reason_to_restart_ipsd(tmp_path, monkeypatch):
    health = load_health()
    config = tmp_path / "health.json"
    config.write_text(json.dumps({"sensors": [{
        "name": "ipsd", "unit": "ipsd.service", "ports": [], "log_dir": str(tmp_path),
        "rotated": "none", "status": ["ipsd", "status"]}]}))
    restarts = []

    def run(*argv):
        if argv[:2] == ("systemctl", "restart"):
            restarts.append(argv)
        return subprocess.CompletedProcess(argv, 2 if argv[0] == "ipsd" else 0, "active\n", "")

    monkeypatch.setattr(health, "run", run)
    monkeypatch.setattr(health, "disk_share", lambda path: 1.0)
    for name, value in (("CONFIG", config), ("OUT", tmp_path / "o"), ("STATE", tmp_path / "s")):
        monkeypatch.setattr(health, name, str(value))
    monkeypatch.setattr(sys, "argv", ["soc-health"])
    for _ in range(4):
        health.main()
    assert not restarts


def test_a_check_that_got_no_answer_says_so():
    line = json.dumps({"time_ms": 1, "sensors": [{
        "name": "ipsd", "active": True, "ports": [], "report": {"code": 124, "text": ""}}]})
    assert vps.map_line(line)[0]["message"] == "no answer (code 124)"


def test_the_first_alerts_of_a_burst_reach_every_count_rule():
    """ipsd writes 10 lines for one source and rule before it folds the rest,
    so no rule that counts alerts may need more than that."""
    gate = ROOT / "IPS" / "ipsd" / "src" / "alertgate.rs"
    if not gate.exists():
        pytest.skip("the IPS repository is not checked out beside this one")
    burst = int(re.search(r"BURST: u32 = (\d+)", gate.read_text(encoding="utf-8")).group(1))
    needs = [int(n) for path in (ROOT / "rules").glob("*.yml") for n in
             re.findall(r"^    count: (\d+)$", path.read_text(encoding="utf-8"), re.M)]
    assert needs and max(needs) <= burst

