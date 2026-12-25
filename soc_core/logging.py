"""One place that configures logging for the long-running processes.

Two modules already did `logging.getLogger(__name__)` and nothing ever
configured a handler for them, so their records went to the `logging`
last-resort handler -- WARNING and above, to stderr, with no timestamp. This
module is the missing half: it decides where those records go and what they
look like, without taking anything away from a caller who embeds `soc_core`
in their own application.

Design, and the reasons, because each of these was a decision:

**Configuration comes from the environment, not from argparse.** The daemons
are started by systemd units under deploy/, and a unit file sets environment
variables; it does not want to grow a flag per knob. `SOC_LOG_LEVEL` and
`SOC_LOG_FORMAT` are read here and nowhere else.

**Handlers attach to the package loggers, never to root.** `configure()` is
reachable from a library import path -- anyone who imports `soc_core.ingest`
and calls it gets logging set up. Installing a handler on the root logger
there would reformat, re-level and duplicate the log output of whatever
application did the importing. So the handler goes on `soc_core` and
`honeypot`, with `propagate = False` so records stop there instead of also
reaching a host application's root handlers. The cost is that a host app
which *wants* our records in its own pipeline has to call
`logging.getLogger("soc_core").propagate = True` itself; that is the right
direction for the default to fail.

**Idempotent.** `configure()` is safe to call from every entry point and from
every test. A second call with the same arguments is a no-op; a call with
different arguments re-applies, because a test that asks for JSON after a
test that asked for text must get JSON.

**stderr, not stdout.** The CLIs print their results to stdout and an
operator pipes that into `grep`, `jq` or a file. Diagnostics on the same
stream would corrupt it. This is the same split the code makes elsewhere by
hand with `file=sys.stderr`.

**JSON output is a first-class mode, not a nicety.** This is a SIEM; its own
collector logs are exactly the kind of thing it should be able to ingest.
The JSON shape carries timestamp, level, logger name and message, plus any
correlation id, and is one object per line -- the same NDJSON convention the
ingest protocol and the honeypot observation log already use.

**Correlation ids: yes, per connection and per pull, and here is why.** The
receiver is threaded and interleaves lines from several sensors; the honeypot
interleaves connections from a port scan. Without an id, "rejected a
malformed line" and "dropped a client that sent no newline" are two lines an
operator cannot join to one peer, which is precisely the question being asked
when those lines appear. The id is short (8 hex chars), per connection rather
than per record, and does not need to be globally unique -- it only has to
distinguish the connections alive at the same moment in the same log. The
cheap alternative, logging the peer address instead, is worse: a single
source opens many connections and they are the interesting case.

**What must never appear in a log line.** Everything this project collects is
attacker-controlled, and several rounds of work went into keeping harvested
credentials and exploit payloads out of stored events. A log line is the
obvious place for them to come back -- a rejected record logged with its
body, a connection logged with its first bytes. `safe_summary()` below is
what a log line uses when it wants to describe a whole record: it allowlists
the fields that are safe, so a new field added to a message shape is excluded
until someone deliberately adds it here. It is not a filter on log output --
nothing here can stop a call site interpolating a payload directly, which is
why tests/test_ingest_protocol.py and honeypot/tests/test_service_log.py each
send a credential through the real path and assert it appears in no log line
at DEBUG.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import sys
import time
from typing import Any, Optional

#: Loggers that get our handler. These are package names, so every
#: `logging.getLogger(__name__)` under them inherits the configuration.
PACKAGE_LOGGERS = ("soc_core", "honeypot")

ENV_LEVEL = "SOC_LOG_LEVEL"
ENV_FORMAT = "SOC_LOG_FORMAT"

DEFAULT_LEVEL = "INFO"
DEFAULT_FORMAT = "text"

VALID_FORMATS = ("text", "json")

#: Human-readable form. Time first so `sort` works, then level, then which
#: component spoke -- the three things you need before the message itself.
TEXT_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
TEXT_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"

#: Attribute `LogRecord` carries a correlation id under. Set it with
#: `extra={CORRELATION_FIELD: cid}` or via `bind()`.
CORRELATION_FIELD = "cid"

#: Standard `LogRecord` attributes, so the JSON formatter can tell a caller's
#: `extra=` apart from the machinery.
_RESERVED = frozenset(
    logging.LogRecord("", 0, "", 0, "", (), None).__dict__
) | {"message", "asctime", "taskName"}

#: Fields of an ingest message or honeypot observation that may be logged.
#: An allowlist rather than a denylist on purpose: `payload`, `payload_hex`,
#: `credentials`, `detail` (which holds Authorization headers and attempted
#: usernames), `raw` and an ops record's free-text `message` all carry
#: attacker-supplied content, and so does any field added next year that
#: nobody remembered to exclude.
SAFE_FIELDS = (
    "kind",
    "service",
    "src_ip",
    "src_port",
    "dst_port",
    "time_ms",
    "bytes_received",
    "bytes_captured",
    "truncated",
    "blocked",
    "status_code",
    "response_size",
)

_state: dict[str, Any] = {"level": None, "fmt": None}


class JsonFormatter(logging.Formatter):
    """One JSON object per line: ingestible by the thing this log describes."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            # RFC 3339 in UTC. The text format uses local time with an
            # offset, which is friendlier to read; a machine format should
            # not make a reader think about where the process runs.
            "ts": time.strftime(
                "%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)
            ) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__
        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue
            payload[key] = value
        return json.dumps(payload, separators=(",", ":"), default=str)


def _resolve_level(level: Optional[str]) -> int:
    name = (level or os.environ.get(ENV_LEVEL) or DEFAULT_LEVEL).strip().upper()
    resolved = logging.getLevelName(name)
    if not isinstance(resolved, int):
        # An unreadable level must not silence the logs. Fall back loudly
        # enough to be noticed, quietly enough not to crash a collector over
        # a typo in a unit file.
        resolved = logging.getLevelName(DEFAULT_LEVEL)
        logging.getLogger(__name__).warning(
            "unknown %s %r, using %s", ENV_LEVEL, name, DEFAULT_LEVEL)
    return int(resolved)


def _resolve_format(fmt: Optional[str]) -> str:
    chosen = (fmt or os.environ.get(ENV_FORMAT) or DEFAULT_FORMAT).strip().lower()
    if chosen not in VALID_FORMATS:
        logging.getLogger(__name__).warning(
            "unknown %s %r, using %s", ENV_FORMAT, chosen, DEFAULT_FORMAT)
        chosen = DEFAULT_FORMAT
    return chosen


def configure(level: Optional[str] = None, fmt: Optional[str] = None,
              stream: Any = None) -> None:
    """Configure logging for the daemons. Idempotent; never touches root.

    `level` and `fmt` override the environment, which is what the tests use;
    in production both come from `SOC_LOG_LEVEL` and `SOC_LOG_FORMAT`.
    """
    resolved_level = _resolve_level(level)
    resolved_format = _resolve_format(fmt)

    if (_state["level"] == resolved_level
            and _state["fmt"] == resolved_format
            and stream is None):
        return

    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(
        JsonFormatter() if resolved_format == "json"
        else logging.Formatter(TEXT_FORMAT, TEXT_DATE_FORMAT))
    # Tagged so a re-configure replaces our own handler and leaves any
    # handler someone else attached in place.
    handler.set_name("soc-core")

    for name in PACKAGE_LOGGERS:
        logger = logging.getLogger(name)
        for existing in list(logger.handlers):
            if existing.get_name() == "soc-core":
                logger.removeHandler(existing)
                existing.close()
        logger.addHandler(handler)
        logger.setLevel(resolved_level)
        # See the module docstring: stopping here is what keeps a host
        # application's root logger from being handed our records.
        logger.propagate = False

    _state["level"] = resolved_level
    _state["fmt"] = resolved_format


def reset() -> None:
    """Remove our handlers and forget the configuration. For tests."""
    for name in PACKAGE_LOGGERS:
        logger = logging.getLogger(name)
        for existing in list(logger.handlers):
            if existing.get_name() == "soc-core":
                logger.removeHandler(existing)
                existing.close()
        logger.propagate = True
        logger.setLevel(logging.NOTSET)
    _state["level"] = None
    _state["fmt"] = None


def new_correlation_id() -> str:
    """A short id for one connection or one pull run.

    Not a UUID: it exists to separate interleaved connections in one log, not
    to be unique across hosts or across time, and eight hex characters is
    both enough for that and short enough to read in a terminal.
    """
    return secrets.token_hex(4)


def bind(logger: logging.Logger, cid: str) -> logging.LoggerAdapter:
    """A logger whose every record carries `cid`.

    Returned as an adapter so call sites stay `log.info("...", arg)` and
    cannot forget the `extra=`.
    """
    return logging.LoggerAdapter(logger, {CORRELATION_FIELD: cid})


def safe_summary(record: Any) -> dict[str, Any]:
    """The loggable fields of an ingest message or honeypot observation.

    Allowlisted (see SAFE_FIELDS). Anything carrying attacker-supplied text
    -- payloads, credentials, headers, raw lines -- is absent, and a field
    this module has not heard of is absent too. `src_ip` is included
    deliberately: it is attacker-chosen but it is also the entire point of
    the log line, and it is already in every stored event.
    """
    if not isinstance(record, dict):
        record = getattr(record, "__dict__", {})
    return {k: record[k] for k in SAFE_FIELDS
            if k in record and record[k] is not None}


def safe_kv(record: Any) -> str:
    """`safe_summary` as `key=value` pairs, for interpolating into a message.

    A dict's `repr` would also be readable, but it puts Python quoting inside
    a JSON string field and is awkward to grep for; `src_ip=198.51.100.9` is
    the form the rest of this project's log-like output already uses.
    """
    return " ".join(f"{k}={v}" for k, v in safe_summary(record).items())
