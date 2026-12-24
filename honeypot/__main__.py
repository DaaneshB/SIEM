"""Run the honeypot.

    python -m honeypot --log /var/log/honeypot/honeypot.ndjson
    python -m honeypot --ports 2222:ssh,2323:telnet --host 127.0.0.1

Binds 0.0.0.0 by default, because a honeypot nobody can reach collects
nothing. That is the one place in this project where binding to all
interfaces is correct, and it is correct only because of where this runs: a
disposable box with nothing of yours on it. Running it on a machine you care
about is the mistake this whole design exists to avoid.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import time

from honeypot.service import DEFAULT_PORTS, Honeypot

_log = logging.getLogger("honeypot")


def _configure_logging() -> None:
    """Set up logging for the listener threads.

    Prefers `soc_core.logging`, so the honeypot and the collector produce the
    same shape of line and honour the same two environment variables. Falls
    back to the stdlib when `soc_core` is not importable, which is the normal
    case in production: deploy/honeypot-vps.sh copies `honeypot/` and
    `deploy/` to the VPS and nothing else, by design -- the honeypot box gets
    no part of the SIEM. The fallback is kept deliberately equivalent in the
    two things that matter, the level variable and the stream.
    """
    try:
        from soc_core.logging import configure
    except ImportError:
        level = os.environ.get("SOC_LOG_LEVEL", "INFO").upper()
        logging.basicConfig(
            level=getattr(logging, level, logging.INFO),
            format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
            stream=sys.stderr)
    else:
        configure()


def _parse_ports(spec: str) -> list[tuple[int, str]]:
    out = []
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" in item:
            port_text, service = item.split(":", 1)
        else:
            port_text, service = item, ""
        try:
            port = int(port_text)
        except ValueError:
            raise SystemExit(f"error: {port_text!r} is not a port number")
        service = service.strip() or DEFAULT_PORTS.get(port, "")
        if not service:
            raise SystemExit(
                f"error: port {port} has no default service; "
                f"write it as {port}:ssh")
        out.append((port, service))
    return out


def _write_status(path: str, totals: dict[str, int]) -> None:
    """Replace the status file. A failure is logged: it must not stop the
    listeners."""
    try:
        with open(path + ".new", "w", encoding="utf-8") as handle:
            json.dump(totals, handle)
        os.replace(path + ".new", path)
    except OSError as exc:
        _log.error("could not write the status file: %s", exc.strerror)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="honeypot", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--log", default="honeypot.ndjson",
                        help="NDJSON observation log (append-only)")
    parser.add_argument("--ports", default="22:ssh,23:telnet,80:http,"
                                           "443:https,445:smb,3389:rdp",
                        help="comma-separated port:service list")
    parser.add_argument("--host", default="0.0.0.0",
                        help="bind address (default: all interfaces -- this "
                             "is intentional, see the module docstring)")
    parser.add_argument("--status-interval", type=float, default=300.0,
                        help="seconds between status lines (0 to disable)")
    parser.add_argument("--status-file", default=None,
                        help="also keep the counters in this file, as JSON, "
                             "for the VPS health check")
    args = parser.parse_args(argv)
    _configure_logging()

    # Where the line is drawn, in this file and the collector's: what the
    # operator asked to see goes to stdout with `print()`; what the service
    # says about itself goes to `logging`. The banner below, the port list
    # and the status line are the first -- someone typed `python -m
    # honeypot` and is reading the result. A port that failed to bind, a
    # connection refused at the cap, a record that could not be written are
    # the second, and are emitted by honeypot/service.py, which has no
    # terminal to print to and under systemd no reader for one either.
    honeypot = Honeypot(args.log, host=args.host)
    for port, service in _parse_ports(args.ports):
        honeypot.add(port, service)

    print(f"honeypot -> {args.log}")
    started = honeypot.start()
    if not started:
        print("error: no listener could bind; nothing to do", file=sys.stderr)
        return 1
    for listener in started:
        print(f"  {listener.service:7} {args.host}:{listener.port}")
    if args.host == "0.0.0.0":
        print("  bound to all interfaces -- intended here, and only here")
    print("  Ctrl+C to stop")

    stopping = {"now": False}

    def _stop(signum, frame):  # noqa: ARG001
        stopping["now"] = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    last = time.monotonic()
    last_file = None
    try:
        while not stopping["now"]:
            time.sleep(0.5)
            if args.status_file and (
                    last_file is None or time.monotonic() - last_file >= 60):
                last_file = time.monotonic()
                _write_status(args.status_file, honeypot.totals())
            if args.status_interval and (
                    time.monotonic() - last >= args.status_interval):
                last = time.monotonic()
                totals = honeypot.totals()
                print(f"  accepted {totals['accepted']}  "
                      f"recorded {totals['recorded']}  "
                      f"refused {totals['refused']}", flush=True)
    finally:
        honeypot.stop()

    totals = honeypot.totals()
    print(f"\nstopped: {totals['recorded']} observation(s) recorded, "
          f"{totals['refused']} refused at the concurrency cap, "
          f"of {totals['accepted']} accepted")
    if totals["lost"]:
        # Also logged at ERROR when it happens. Repeated here because the
        # operator watching this run should not have to read the log to find
        # out that the observations were not kept.
        print(f"  WARNING: {totals['lost']} observation(s) could not be "
              f"written to {args.log} and are lost", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
