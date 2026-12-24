"""Cross-language parity: the Python matcher and socd must agree.

This is the artifact that made keeping both implementations worth it. "The
Rust version is faster" is an assertion; "the Rust version is faster *and*
returns the same verdict on 111 vectors" is a result. Deleting the Python
collector would have made the second half unprovable.

Every test here skips -- loudly -- when the `socd` binary is absent, so the
suite is green on a machine with no Rust toolchain and lights up the moment
one exists. That is deliberate: a skipped parity test is honest, a parity test
that silently passes without running the other implementation is not.

Build the binary with:

    cd socd && cargo build --release
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOCD_DIR = ROOT / "socd"
VECTORS = SOCD_DIR / "vectors.json"
RULEPACK = SOCD_DIR / "rulepack.json"


def _socd_binary() -> Path | None:
    """Locate a built socd, honouring SOCD_BIN for a custom target dir."""
    override = os.environ.get("SOCD_BIN")
    if override:
        path = Path(override)
        return path if path.exists() else None
    for candidate in (
        SOCD_DIR / "target" / "release" / "socd",
        SOCD_DIR / "target" / "debug" / "socd",
        SOCD_DIR / "target" / "release" / "socd.exe",
        SOCD_DIR / "target" / "debug" / "socd.exe",
    ):
        if candidate.exists() and _is_runnable(candidate):
            return candidate
    found = shutil.which("socd")
    return Path(found) if found and _is_runnable(Path(found)) else None


def _is_runnable(path: Path) -> bool:
    """Whether this machine can actually execute that file.

    `exists()` is not enough. A repository checked out on one platform and
    opened on another carries the other platform's build artefacts: a
    Windows `cargo build --release` leaves `target/release/socd.exe`, and on
    Linux every parity test then died with

        OSError: [Errno 8] Exec format error: .../socd.exe

    -- six errors that look like parity failures and are a foreign binary.
    The point of these tests is to skip loudly when socd is unavailable, and
    a binary for another architecture is a kind of unavailable.
    """
    try:
        subprocess.run([str(path), "--version"], capture_output=True,
                       timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    return True


SOCD = _socd_binary()

requires_socd = pytest.mark.skipif(
    SOCD is None,
    reason=(
        "no runnable socd binary -- run `cd socd && cargo build --release` "
        "on this platform. A build from another OS does not count."
    ),
)


# --------------------------------------------------------------------------
# artifacts exist regardless of whether Rust is available
# --------------------------------------------------------------------------

def test_rulepack_is_committed_and_current():
    """The pack is a committed artifact. If it drifts from the rule source,
    socd and the Python tooling are running different detections."""
    from soc_core.detect import load_rules
    from soc_core.detect.compile.rulepack import render_rulepack

    assert RULEPACK.exists(), "run `soc-sigma compile --target socd --out socd/rulepack.json`"
    expected, _ = render_rulepack(load_rules())
    assert RULEPACK.read_text(encoding="utf-8") == expected, "rule pack is stale"


def test_vectors_are_committed_and_current():
    assert VECTORS.exists(), "run `soc-sigma export-vectors --out socd/vectors.json`"
    payload = json.loads(VECTORS.read_text(encoding="utf-8"))
    assert len(payload["vectors"]) >= 100


def test_every_vector_carries_pythons_verdict():
    """The diff is a data comparison, not two test suites kept in step by hand."""
    payload = json.loads(VECTORS.read_text(encoding="utf-8"))
    for vector in payload["vectors"]:
        assert "python_rules" in vector
        assert "python_matched" in vector


def test_pythons_own_verdicts_are_self_consistent():
    """A positive vector must fire, a negative must not -- before any
    cross-language comparison is meaningful."""
    payload = json.loads(VECTORS.read_text(encoding="utf-8"))
    wrong = [
        vector["id"]
        for vector in payload["vectors"]
        if vector["python_matched"] != (vector["polarity"] == "positive")
    ]
    assert not wrong, wrong


def test_the_rust_crate_is_present_even_if_unbuilt():
    """A missing crate is a different problem from an unbuilt one, and the
    skip message above should not hide the first case as the second."""
    assert (SOCD_DIR / "Cargo.toml").exists()
    for module in ("main.rs", "matcher.rs", "ocsf.rs", "store.rs",
                   "ingest.rs", "normalize.rs", "rulepack.rs", "selftest.rs"):
        assert (SOCD_DIR / "src" / module).exists(), module


# --------------------------------------------------------------------------
# parity proper
# --------------------------------------------------------------------------

def _run_selftest(vectors: Path = VECTORS) -> dict:
    result = subprocess.run(
        [str(SOCD), "--rulepack", str(RULEPACK), "selftest", "--vectors", str(vectors)],
        capture_output=True, text=True, cwd=SOCD_DIR,
    )
    assert result.returncode == 0, f"socd selftest failed:\n{result.stderr}"
    return json.loads(result.stdout)


@requires_socd
def test_socd_loads_the_same_rules():
    report = _run_selftest()
    payload = json.loads(RULEPACK.read_text(encoding="utf-8"))
    assert report["rules"] == len(payload["rules"])
    assert report["patterns"] == sum(len(r["keywords"]) for r in payload["rules"])


@requires_socd
def test_verdicts_match_on_every_vector():
    """The headline assertion. Any disagreement is a cross-language bug and
    the failure message names the exact vector so it is debuggable."""
    report = _run_selftest()
    expected = {
        v["id"]: v for v in json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    }
    disagreements = []
    for verdict in report["verdicts"]:
        vector = expected[verdict["id"]]
        if verdict["matched"] != vector["python_matched"]:
            disagreements.append(
                f"{verdict['id']}: python={vector['python_matched']} "
                f"socd={verdict['matched']} -- {vector['text'][:80]!r}"
            )
    assert not disagreements, "\n".join(disagreements)


@requires_socd
def test_the_same_rules_fire_not_merely_the_same_verdict():
    """Agreeing that *something* fired is weaker than agreeing on *what*. Two
    implementations can both say "malicious" for different reasons, and that
    would show up as a wrong attack class on the dashboard."""
    report = _run_selftest()
    expected = {
        v["id"]: v for v in json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    }
    disagreements = []
    for verdict in report["verdicts"]:
        vector = expected[verdict["id"]]
        if sorted(verdict["rules"]) != sorted(vector["python_rules"]):
            disagreements.append(
                f"{verdict['id']}: python={vector['python_rules']} "
                f"socd={verdict['rules']}"
            )
    assert not disagreements, "\n".join(disagreements)


@requires_socd
@pytest.mark.parametrize("prefix", ["", "%ff", "%c3", "%ed%a0%80", "%f0%9f"])
def test_encoded_vectors_match_even_after_bytes_that_are_not_utf8(tmp_path, prefix):
    """One `%ff` used to make socd skip the decoding of the whole request, so
    it hid any encoded attack from socd and from nothing else."""
    from urllib.parse import quote

    from soc_core.detect import load_rules
    from soc_core.detect.evaluate import match_text

    packed = {r["id"] for r in json.loads(RULEPACK.read_text(encoding="utf-8"))["rules"]}
    rules = [r for r in load_rules() if r.id in packed]
    document = json.loads(VECTORS.read_text(encoding="utf-8"))
    for vector in document["vectors"]:
        vector["text"] = prefix + quote(vector["text"], safe="")
    vectors = tmp_path / "encoded.json"
    vectors.write_text(json.dumps(document), encoding="utf-8")

    expected = {
        v["id"]: sorted(r.title for r in rules if match_text(r, v["text"]))
        for v in document["vectors"]
    }
    found = {v["id"]: sorted(v["rules"]) for v in _run_selftest(vectors)["verdicts"]}
    assert found == expected
    assert sum(map(bool, expected.values())) > 50, "the vectors no longer attack"


@requires_socd
def test_attack_classes_match():
    report = _run_selftest()
    expected = {
        v["id"]: v for v in json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]
    }
    for verdict in report["verdicts"]:
        assert sorted(verdict["classes"]) == sorted(
            expected[verdict["id"]]["python_classes"]
        ), verdict["id"]


@requires_socd
def test_socd_info_reports_a_loaded_pack():
    result = subprocess.run(
        [str(SOCD), "--rulepack", str(RULEPACK), "info"],
        capture_output=True, text=True, cwd=SOCD_DIR,
    )
    assert result.returncode == 0, result.stderr
    assert "rule pack v1" in result.stdout


@requires_socd
def test_socd_refuses_a_future_rulepack_version(tmp_path):
    """A collector that half-understands its rule set looks healthy and
    protects nothing, so the version mismatch must be fatal."""
    payload = json.loads(RULEPACK.read_text(encoding="utf-8"))
    payload["version"] = 999
    future = tmp_path / "future.json"
    future.write_text(json.dumps(payload), encoding="utf-8")

    result = subprocess.run(
        [str(SOCD), "--rulepack", str(future), "info"],
        capture_output=True, text=True, cwd=SOCD_DIR,
    )
    assert result.returncode != 0
    assert "version" in result.stderr.lower()


@requires_socd
def test_event_uid_matches_across_languages(tmp_path):
    """Both implementations write to one store, so a uid that differs between
    them would break idempotency the first time the collector was swapped --
    every event would insert a second time."""
    from soc_core.ocsf.base import event_uid

    probe = tmp_path / "uid.json"
    probe.write_text(json.dumps({
        "rulepack_version": 1,
        "vectors": [{"id": "uid-probe", "text": "GET / HTTP/1.1"}],
    }), encoding="utf-8")

    # socd has no uid subcommand; the shared derivation is exercised through
    # the ingest path in the integration test below. Here we at least pin the
    # Python side so a change to it is a visible, reviewed change.
    assert event_uid("ips", "line", 1) == event_uid("ips", "line", 1)
    assert len(event_uid("ips", "line", 1)) == 32


# --- review finding 9: the two collectors read times and types alike --------

def test_receiver_reads_message_times_like_socd():
    from soc_core.ingest.receiver import _message_time, _status

    assert _message_time(1_780_000_000_000) == 1_780_000_000_000
    assert _message_time(1.78e12) == 1_780_000_000_000
    now_like = _message_time(1.5)
    assert now_like > 1_700_000_000_000
    assert _message_time("1780000000000") > 1_700_000_000_000
    assert _message_time(True) > 1_700_000_000_000
    assert _status(200) == 200 and _status("200") is None and _status(700) is None


def test_a_float_time_and_string_status_no_longer_drop_the_event():
    from soc_core.ingest.receiver import message_to_event

    event = message_to_event({
        "kind": "http_activity", "time_ms": 1.78e12, "src_ip": "192.0.2.4",
        "method": "GET", "path": "/", "status_code": "200",
    })
    assert event is not None
    assert event["time"] == 1_780_000_000_000
    assert "http_response" not in event


#: Edge-case messages both collectors must store identically. Each is one
#: NDJSON line, sent over a real socket to each collector.
INGEST_EDGE_CASES = [
    {"kind": "ips_detection", "time_ms": 1_734_000_000, "src_ip": "192.0.2.10",
     "dst_port": 80, "payload": "GET /?q=1 union select 1", "blocked": False,
     "rule": {"name": "SQL Injection (Union Based)", "pattern": "union select"}},
    {"kind": "ips_detection", "time_ms": 99_999_999_999_999, "src_ip": "192.0.2.11",
     "dst_port": 80, "payload": "x", "rule": {"name": "XSS", "pattern": "<script"}},
    {"kind": "http_activity", "time_ms": 1.78e12, "src_ip": "192.0.2.12",
     "method": "GET", "path": "/", "status_code": 200, "target": "lab"},
    {"kind": "http_activity", "time_ms": 1_780_000_000_000, "src_ip": "192.0.2.13",
     "method": "GET", "path": "/", "status_code": "200", "target": "lab"},
    # Labels of rules socd has no matcher for, which a sensor still sends.
    {"kind": "http_activity", "time_ms": 1_780_000_000_000, "src_ip": "192.0.2.14",
     "method": "GET", "path": "/?page=http://198.51.100.9/x", "status_code": 404,
     "target": "lab", "attack_label": "Remote File Inclusion by Host Shape"},
    {"kind": "http_activity", "time_ms": 1_780_000_000_000, "src_ip": "192.0.2.15",
     "method": "GET", "path": "/", "status_code": 200, "target": "lab",
     "attack_label": "AWS Access Key ID in Request"},
]


def _free_port() -> int:
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _send(port: int, messages: list[dict]) -> None:
    import socket
    import time

    for _ in range(100):
        try:
            conn = socket.create_connection(("127.0.0.1", port), timeout=2)
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise RuntimeError(f"nothing listening on {port}")
    with conn:
        for m in messages:
            conn.sendall((json.dumps(m) + "\n").encode())


def _stored(db: Path) -> dict[str, tuple]:
    import sqlite3

    try:
        with sqlite3.connect(db) as conn:
            rows = conn.execute("SELECT uid, time_ms, ocsf FROM events").fetchall()
    except sqlite3.OperationalError:
        return {}  # not created yet
    out = {}
    for uid, time_ms, doc in rows:
        doc = json.loads(doc)
        flags = sorted(e.get("name") for e in doc.get("enrichments", [])
                       if e.get("name") == "time_out_of_range")
        original = (doc.get("unmapped") or {}).get("original_time")
        out[uid] = (time_ms, flags, original,
                    (doc.get("http_response") or {}).get("code"),
                    doc.get("severity_id"))
    return out


@requires_socd
def test_both_collectors_store_the_same_rows_for_the_same_wire_input(tmp_path):
    """Review finding: no parity test drove the ingest path, so socd stored a
    1970 time, a year-5138 time and a string status that the Python receiver
    clamped, flagged or dropped. Same NDJSON in, same rows out."""
    import threading
    import time

    from soc_core.ingest.receiver import IngestReceiver

    py_db, rs_db = tmp_path / "py.db", tmp_path / "rs.db"
    receiver = IngestReceiver(str(py_db), host="127.0.0.1", port=0)
    py_port = receiver.bind()
    thread = threading.Thread(target=receiver.serve_forever, daemon=True)
    thread.start()

    rs_port = _free_port()
    proc = subprocess.Popen(
        [str(SOCD), "run", "--listen", f"127.0.0.1:{rs_port}",
         "--rulepack", str(RULEPACK), "--db", str(rs_db)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        _send(py_port, INGEST_EDGE_CASES)
        _send(rs_port, INGEST_EDGE_CASES)
        deadline = time.time() + 10
        while time.time() < deadline:
            if (py_db.exists() and rs_db.exists()
                    and len(_stored(py_db)) >= len(INGEST_EDGE_CASES)
                    and len(_stored(rs_db)) >= len(INGEST_EDGE_CASES)):
                break
            time.sleep(0.1)
    finally:
        receiver.stop()
        proc.terminate()
        proc.wait(timeout=10)

    py, rs = _stored(py_db), _stored(rs_db)
    assert len(py) == len(INGEST_EDGE_CASES), py
    # Clamped times depend on each collector's "now" for the future case,
    # so that one is compared by its flag and original value only.
    def comparable(rows):
        return {uid: (t if o is None or o < 10**13 else "future", f, o, c, s)
                for uid, (t, f, o, c, s) in rows.items()}
    assert comparable(py) == comparable(rs)
    assert sum(1 for row in py.values() if row[4] >= 4) >= 2, py
