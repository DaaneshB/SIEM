"""`soc-ingest tail`: whole lines only, and one bad line never ends the tail."""
import argparse, threading, time
from soc_core.ingest import cli
from soc_core.store.sqlite_store import EventStore

GOOD = '198.51.100.23 - - [03/Jul/2026:12:00:%02d +0000] "GET /x%d HTTP/1.1" 200 1 "-" "ua"\n'
BAD = '198.51.100.23 - - [03/Jul/2026:12:00:09 +0000] "GET /bad HTTP/1.1" 999 1 "-" "ua"\n'

def test_a_half_written_line_waits_and_a_bad_line_is_skipped(tmp_path, monkeypatch):
    log = tmp_path / "a.log"; db = tmp_path / "s.db"
    log.write_text(GOOD % (1, 1) + BAD)
    calls = {"n": 0}
    line2 = GOOD % (2, 2)
    def fake_sleep(_):
        calls["n"] += 1
        if calls["n"] == 1:
            with open(log, "a") as f: f.write(line2[:20])   # half a line
        elif calls["n"] == 2:
            with open(log, "a") as f: f.write(line2[20:])
        elif calls["n"] > 3:
            raise KeyboardInterrupt
    monkeypatch.setattr(cli.time, "sleep", fake_sleep)
    args = argparse.Namespace(path=str(log), source="labctl", db=str(db), poll=0,
                              from_start=True, target=None, verbose=False)
    cli.cmd_tail(args)
    with EventStore(str(db)) as s:
        assert s.count() == 2
