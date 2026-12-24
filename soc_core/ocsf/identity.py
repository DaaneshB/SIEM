"""Event identity: one definition, used by every path that creates an event.

Why this module exists.

`soc_core/emit.py` (the in-process import hook) and
`soc_core/ingest/receiver.py` (the TCP collector) each grew their own uid
function. Same hash, different inputs -- and the receiver's HTTP uid used
four fields:

    class_uid, time, src_ip, path

An NCSA access log has one-second resolution, so over the socket that uid
reduced to ``(ip, path, second)``. Every request from one address to one
path inside the same second collapsed into a single row.

Measured, 20 brute-force ``POST /login`` attempts from one address over two
seconds, 19 failures and one success:

===================  ======  ===========================================
path                 stored  outcome
===================  ======  ===========================================
``soc-ingest tail``  20      threshold rule fires: Brute Force Indicator
live push            2       no finding; the successful login discarded
===================  ======  ===========================================

The rule fires at 8 hits in 60 seconds. Over the socket it saw 2. The 200
that meant *the attacker got in* lost a tie against a 401 and was dropped.
Eighteen events vanished and no counter moved: the collector printed
``received``, ``stored`` and ``rejected``, and the gap fell between them.

Worse than losing them, the two live paths disagreed: the same request
pushed over the socket and emitted through the import hook produced
different uids, so it stored twice -- while ``labctl watch --from-start``
promises in its own help text that a replay is deduplicated because ids are
"derived from content". They were not.

So: one function, derived from the whole content of the event, here, with
both callers using it.

Note this is deliberately NOT the same derivation as
``soc_core.ocsf.base.event_uid``, which hashes ``(source, time_ms, raw)``.
That one is for events mapped from a log line, where the raw line *is* the
content and is the best identity available. This one is for events pushed
as structured messages, where there is no raw line -- only fields.
"""
from __future__ import annotations

import hashlib
from typing import Any, Optional

#: Separator that cannot occur in any field, so ``("a", "bc")`` and
#: ``("ab", "c")`` cannot hash alike.
_SEP = "\x00"


def event_uid(*parts: Any) -> str:
    """A deterministic 128-bit id over the given parts."""
    payload = _SEP.join("" if p is None else str(p) for p in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def http_activity_uid(
    *,
    source: str,
    time_ms: int,
    src_ip: Optional[str],
    method: Optional[str],
    path: Optional[str],
    status_code: Optional[int] = None,
    user_agent: Optional[str] = None,
    response_size: Optional[int] = None,
    referrer: Optional[str] = None,
    target: Optional[str] = None,
) -> str:
    """Identity for one HTTP request.

    Every field a combined access log carries. Two requests are the same
    event only if they agree on all of them -- as close to "the same line" as
    the format allows, since it has no request id.

    `status_code` and `user_agent` matter most: without them a failed and a
    successful login one second apart are indistinguishable, and so are a
    browser request and a scanner hitting the same path.
    """
    return event_uid("http", source, time_ms, src_ip, method, path,
                     status_code, user_agent, response_size, referrer, target)


def detection_uid(
    *,
    source: str,
    rule_name: Optional[str],
    src_ip: Optional[str],
    dst_port: Optional[int],
    time_ms: int,
    payload: Optional[str] = None,
) -> str:
    """Identity for one sensor detection."""
    return event_uid(source, rule_name, src_ip, dst_port, time_ms, payload)
