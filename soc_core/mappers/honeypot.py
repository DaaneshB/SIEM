"""Honeypot observations into OCSF.

The deliberate choice here is that a honeypot event is **not a new kind of
event**. It uses the same attack taxonomy, the same OCSF classes and the same
uid derivation as the lab range, so one query spans both and the dashboard
needs no special case. A credential-stuffing attempt against the honeypot and
one against a lab target are the same `brute_force` class; the only thing
that differs is where it came from.

What is genuinely new is the *source*: these events come from the public
internet rather than from traffic someone generated on purpose. That is what
makes them worth geolocating, and it is the one field the lab range can never
produce.

Classification follows the data, not the port:

* HTTP requests go through the same Sigma evaluation the lab's access logs
  use, so a Log4Shell probe arriving at the honeypot classifies exactly as it
  would arriving at juice-shop -- no second rule set to maintain.
* Credential attempts (telnet, RDP) are `brute_force` when repeated and
  `credential_access` for a single pair.
* A connection that sends nothing is `scanner`: somebody mapping the port,
  which is information even though no payload followed.
* SMB1 is called out as `exploit_public_app` -- in 2026 that dialect is
  exploit tooling, not a host.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any, Iterator, Optional

from soc_core import credhash, taxonomy
from soc_core.ocsf import base as ocsf_base
from soc_core.ocsf import identity
from soc_core.ocsf.constants import ActionId, DispositionId, Severity
from soc_core.ocsf.detection_finding import build_detection_finding
from soc_core.ocsf.http_activity import build_http_activity

SOURCE = "honeypot"

#: Payload characters kept in an event. Matches the truncation in
#: build_detection_finding, so the length a redaction reports is the length
#: of something that was actually there.
MAX_PAYLOAD_CHARS = 512

#: Longest free-text field this mapper will copy out of a record. A record
#: is written on a host assumed to be compromised, so an unbounded string
#: in any field is an unbounded string in the store.
MAX_FIELD_CHARS = 256


def _scalar(value: Any, limit: int = MAX_FIELD_CHARS) -> Optional[str]:
    """A record field as a bounded string, or None if it is not a scalar.

    A dict or a list is described by nothing at all rather than by
    `str()`-ing it: a secret one level down (`{"phase": {"password": "x"}}`)
    was being formatted into `finding_info.data_sources` in full. `True`
    counts as a non-scalar for this purpose too -- a boolean where a method
    or a hostname was expected is not a value worth carrying.
    """
    if value is None or isinstance(value, (dict, list, tuple, set, bool)):
        return None
    if isinstance(value, str):
        return value[:limit]
    return str(value)[:limit]


def _ip(value: Any) -> Optional[str]:
    """An address or nothing: the field is printed and grouped by."""
    # An IPv6 address may end in `%` and any text at all.
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: Any) -> Optional[int]:
    """A port if the record's value is one, else None.

    `dst_port` was copied through unchecked. A list or a dict reached
    `dst_endpoint.port`, which is an indexed store column, and the insert
    failed with `InterfaceError: Error binding parameter` -- past the
    mapper, so the whole batch went down with it rather than the one
    record.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= 65_535 else None

#: A honeypot has no legitimate traffic. Every connection is unsolicited, so
#: nothing here is ever "benign" the way a lab request can be -- the floor is
#: reconnaissance, not noise.
_SCANNER = taxonomy.BY_UID["scanner"]
_BRUTE_FORCE = taxonomy.BY_UID["brute_force"]
_CREDENTIAL = taxonomy.BY_UID["credential_access"]
_EXPLOIT = taxonomy.BY_UID["exploit_public_app"]
_DISCOVERY = taxonomy.BY_UID["network_discovery"]


def _classify(record: dict[str, Any]) -> taxonomy.AttackClass:
    service = record.get("service", "")
    detail = record.get("detail")
    # A truthy non-mapping ("oops", [1, 2]) used to reach .get() and raise.
    detail = detail if isinstance(detail, dict) else {}
    credentials = record.get("credentials")
    # The container type matters as much as the entry type. A JSON object
    # here -- the most natural alternative encoding of a credential list --
    # made `credentials[:5]` raise "unhashable type: 'slice'". A bare string
    # iterated into one entry per character.
    if isinstance(credentials, dict):
        credentials = [[k, v] for k, v in credentials.items()]
    elif not isinstance(credentials, list):
        credentials = []

    if credentials:
        return _BRUTE_FORCE if len(credentials) > 1 else _CREDENTIAL

    if service == "smb" and detail.get("dialect") == "smb1":
        return _EXPLOIT

    if service in ("smb", "rdp"):
        return _DISCOVERY

    if detail.get("phase") == "connect_only":
        return _SCANNER

    return _SCANNER


def _http_event(record: dict[str, Any], raw: str) -> Optional[dict[str, Any]]:
    """An HTTP observation, classified by the same rules as the lab range."""
    from soc_core.mappers import labctl as labctl_mapper

    detail = record.get("detail")
    # A truthy non-mapping ("oops", [1, 2]) used to reach .get() and raise.
    detail = detail if isinstance(detail, dict) else {}
    # Scalars only. `detail` is parsed from a file on a host this module's
    # own threat model assumes is compromised, so a dict where a method was
    # expected is an ordinary input here: `{"method": {"x": 1}}` reached
    # `"".join` inside the uid derivation and raised TypeError straight out
    # of the mapper, which is the shape that used to wedge the collector.
    path = _scalar(detail.get("path"), MAX_PAYLOAD_CHARS) or ""
    method = _scalar(detail.get("method")) or ""
    if not path and not method:
        return None

    # Redacted ONCE, here, before anything else reads them.
    #
    # The first attempt redacted only the dict handed to the classifier and
    # left `path` itself untouched, so the classifier saw a clean string
    # and the *stored* event kept the password -- in url.path, in
    # observables, and in the uid input. Redacting at the boundary means
    # there is no second copy to forget.
    src_ip = _ip(record.get("src_ip"))
    raw_referrer = _scalar(detail.get("referer")) or ""
    raw_user_agent = _scalar(detail.get("user-agent")) or ""
    raw_request_line = _scalar(detail.get("request_line"), MAX_PAYLOAD_CHARS) or ""

    # CLASSIFY on the original bytes, STORE the redacted ones.
    #
    # Redacting before classification was a detection hole, not a safety
    # measure. `_SECRET_WORDS` is substring-matched against the parameter
    # *name*, so any payload in a parameter whose name contains pass, pw,
    # auth, token, secret or api_key had its value replaced before the
    # classifier ever saw it:
    #
    #   /?q=<script>alert(1)</script>         -> xss,                sev 3
    #   /?authors=<script>alert(1)</script>   -> scanner,            sev 2
    #   /?x=${jndi:ldap://h/a}                -> exploit_public_app, sev 5
    #   /?token=${jndi:ldap://h/a}            -> scanner,            sev 2
    #
    # The second of each pair is the same attack renamed to
    # reconnaissance, with the payload gone from the store so there is
    # nothing left to hunt on. `?token=${jndi:...}` is a canonical
    # Log4Shell delivery parameter, and `Authorization: ${jndi:...}` is the
    # most common header for it.
    #
    # The split is the same one the uid already makes: what is *counted*
    # and what is *stored* are different questions. Classification runs in
    # memory and is discarded; redaction decides what persists to a store
    # served by an endpoint with no authentication.
    synthetic = {
        "method": method,
        "path": path,
        "user_agent": raw_user_agent,
        "referer": raw_referrer,
        "raw_request": raw_request_line,
        "status": 404,
    }
    label = labctl_mapper.classify(synthetic)

    # Only now, for everything that will be written down.
    path = _redact_query_secrets(path)
    referrer = _redact_query_secrets(raw_referrer)
    user_agent = _redact_query_secrets(raw_user_agent)
    attack = taxonomy.classify_labctl_label(label) if label else None
    if attack is None:
        attack = _SCANNER

    event = build_http_activity(
        time_ms=record["time_ms"],
        src_ip=src_ip,
        method=method or "GET",
        path=path or "/",
        status_code=404,
        response_size=0,
        user_agent=user_agent,
        referrer=referrer,
        target=SOURCE,
        severity_id=attack.severity_id,
        attack=attack,
        # Observed, never allowed: the honeypot answers, but nothing is
        # actually served and nothing is actually blocked.
        action_id=ActionId.OBSERVED,
        disposition_id=DispositionId.ALLOWED,
        is_alert=True,
        source=SOURCE,
    )
    # Hashed from the *unredacted* strings on purpose. The uid is a one-way
    # digest, so nothing is disclosed by it, and two probes that differ only
    # in a secret of the same length stay two events instead of collapsing
    # into one. Identity has to distinguish everything the sensor could
    # distinguish; redaction decides what is stored, not what is counted.
    uid_path = _scalar(detail.get("path"), MAX_PAYLOAD_CHARS) or path
    event["metadata"]["uid"] = identity.http_activity_uid(
        source=SOURCE, time_ms=record["time_ms"], src_ip=src_ip,
        method=method, path=uid_path, status_code=404,
        user_agent=_scalar(detail.get("user-agent")) or "",
        response_size=0, referrer=_scalar(detail.get("referer")) or "",
        # Two connections in one millisecond differ only in their ports.
        target=f"{SOURCE}:{record.get('dst_port')}:{record.get('src_port')}",
    )
    port = _port(record.get("dst_port"))
    if port:
        # 80, 443 and 8080 are three doors; the event should say which.
        event.setdefault("dst_endpoint", {})["port"] = port
    return event


#: Words whose *value* is a secret, whatever the protocol calls it. The
#: telnet and RDP handlers put the typed password in the raw payload as
#: well as in `credentials`, so redacting only the parsed list left the
#: plaintext one field away. Any handler that captures a credential into
#: the payload but not into `credentials` leaked it in full.
#:
#: Matched as a *substring* of the parameter or label name, not as a
#: prefix of it. Prefix matching looked thorough and was not: the list
#: contained "pass", so `pass=` and `password=` were caught while
#: `passphrase=`, `user_password=` and `old-pwd=` were not -- the marker
#: it searched for was the literal `pass=`, which does not occur in
#: `passphrase=hunter2`. Substring matching over-redacts (`author=` goes
#: too), and that is the right direction to be wrong in: a mangled
#: parameter name costs a little classification detail, a missed one
#: publishes a working credential on an endpoint with no authentication.
#: Each entry is a regex fragment, not a literal, so a compound name is
#: matched however it is punctuated -- `X-Api-Key`, `api_key` and `apikey`
#: are one header spelt three ways, and a list of literals caught whichever
#: spelling someone happened to write down.
_SECRET_WORDS = (
    r"passwords?", r"passwd", r"passphrase", r"pass", r"pwd", r"pw",
    r"secret", r"tokens?", r"api[-_]?keys?", r"authorization", r"auth",
    r"credentials?", r"psd",
)

#: Characters that can appear in a parameter or header name around the
#: secret word. `%` is included so a percent-encoded name still matches.
_NAME_CHARS = r"[A-Za-z0-9_.%+\-\[\]]"

#: What a redaction looks like once applied. Matched so that redacting an
#: already-redacted string is a no-op -- `_redact_payload` runs two passes
#: over the same line, and the second must not eat the first's marker.
_MARKER = r"\(\d+ chars? redacted\)"

#: `name=value` in a query string, a form body or a header line, where the
#: name contains a secret word. The value ends at the next separator, which
#: includes the percent-encoded forms: a probe sending
#: `/l?user=a%26password%3Dhunter2` carries no literal `password=` at all,
#: and matching only the decoded shape missed it entirely.
_SECRET_PARAM_RE = re.compile(
    r"(?P<lead>\A|[?&;#\s/\"']|%26|%3[Bb])"
    r"(?P<name>" + _NAME_CHARS + r"*?(?:" + "|".join(_SECRET_WORDS) + r")"
    + _NAME_CHARS + r"*?)"
    r"(?P<eq>=|%3[Dd])"
    r"(?!" + _MARKER + r")"
    r"(?P<value>(?:(?!%26|%3[Bb])[^&;#\s\"'])+)",
    re.IGNORECASE,
)

#: `LABEL value` with no `=` at all: the line-oriented protocol shape, as
#: in FTP's `PASS hunter2` or a telnet prompt echo. The label must stand as
#: its own word, so `passing the test` is left alone.
#:
#: The value runs to the end of the line rather than to the end of the
#: first token, because a header's secret is not always its first word:
#: `Authorization: Basic aGk6aGk=` with a one-token value redacted
#: "Basic" and published the base64 credential next to it.
_SECRET_LABEL_RE = re.compile(
    r"(?P<label>(?<![A-Za-z0-9_])(?:" + "|".join(_SECRET_WORDS) + r"))"
    r"(?P<sep>[ \t]*:[ \t]*|[ \t]+)"
    r"(?!" + _MARKER + r"\s*$)"
    r"(?P<value>\S[^\r\n]*)",
    re.IGNORECASE,
)


def _redaction(match: "re.Match[str]") -> str:
    """Replace the matched value with its length, keeping everything else."""
    value = match.group("value")
    prefix = "".join(
        match.group(name) for name in ("lead", "name", "eq", "label", "sep")
        if name in match.groupdict() and match.group(name) is not None
    )
    return f"{prefix}({len(value)} chars redacted)"


#: `scheme://user:password@host`, which open-proxy scans put in the path.
_URL_LOGIN_RE = re.compile(r"(://[^\s/:@]{0,64}:)[^\s/@]{1,256}@")


def _redact_query_secrets(text: Any) -> str:
    """Replace the value of any secret-looking query parameter with a length.

    Deliberately operates on the raw string rather than parsing and
    re-encoding: a URL that round-trips through urlencode is no longer the
    bytes the attacker sent, and the detection content matches on those
    bytes. Only the value is touched, so an injection payload elsewhere in
    the same URL -- and the parameter name the classifier reads -- are
    preserved exactly.

    Every parameter is handled, not just the first: `?password=a&password=b`
    is a real shape, and so is a secret in a fragment.

    One regex pass rather than the previous nested scan over a lowercased
    copy of the string. That copy was the subtler defect: `str.casefold()`
    is not length-preserving (the German sharp s lowercases to two
    characters), so one such character earlier in a URL shifted every
    index found in the lowercased
    copy against the string being sliced -- which cuts the replacement in
    the wrong place and can leave part of the secret behind.
    """
    if not isinstance(text, str):
        return "" if text is None else str(text)
    text = _URL_LOGIN_RE.sub(r"\1(redacted)@", text)
    return _SECRET_PARAM_RE.sub(_redaction, text)


def _redact_payload(payload: Any) -> str:
    """A captured payload with anything that looks like a secret removed.

    Two passes per line, because one shape does not cover the protocols a
    honeypot actually sees:

      * `name=value`, including a whole HTTP request line captured raw --
        `GET /login?password=hunter2 HTTP/1.1` is a payload, not a URL, and
        the previous version read only as far as the line's first
        separator, so it never looked at the query string at all.
      * `LABEL value` or `LABEL: value` anywhere on the line. The previous
        version partitioned on the first `:`, `=` or space and required the
        head to be exactly a known word, so `USER root PASS hunter2` -- one
        line, two tokens, which is what a telnet session looks like --
        matched on `user` and published the password.

    It will not catch a secret with no label, and it is not meant to: the
    goal is that the labelled shapes do not reach a store served by an
    endpoint with no authentication. The full payload stays in the
    honeypot's own log on the disposable host, where looking at it is a
    deliberate act.
    """
    if not isinstance(payload, str):
        payload = "" if payload is None else str(payload)
    out = []
    for line in payload[:MAX_PAYLOAD_CHARS].splitlines(keepends=True):
        line = _SECRET_PARAM_RE.sub(_redaction, line)
        line = _SECRET_LABEL_RE.sub(_redaction, line)
        out.append(line)
    return "".join(out)[:MAX_PAYLOAD_CHARS]


def _describe_credential(entry: Any) -> str:
    """One credential attempt, rendered without its secret and without trust.

    Every shape is tolerated because this parses a file on a host the
    module's own threat model assumes is compromised. The previous version
    was `for u, p in credentials[:5]`, which raises on any entry that is not
    a 2-sequence -- and `map_line` guards only `json.loads`, so the
    exception escaped the mapper, escaped the ingest loop, and the offset
    was never advanced. The next pull re-fetched the same line and crashed
    again: one hostile log line wedged all honeypot ingest permanently, and
    took every good record in the same batch with it.

    A sensor cannot be a denial-of-service vector against its own
    collector. Anything unparseable is described as such and the pull
    continues.
    """
    if isinstance(entry, (list, tuple)):
        if len(entry) >= 2:
            user, password = entry[0], entry[1]
        elif len(entry) == 1:
            # A one-element list whose element is the credential mapping:
            # [[{"user": "root", "password": "..."}]]. Unwrapping to the
            # user slot printed the whole dict -- password included -- and
            # labelled it "(no password)". Recurse so the mapping is read
            # as a mapping wherever it is nested.
            return _describe_credential(entry[0])
        else:
            return "(empty entry)"
    elif isinstance(entry, dict):
        # Some protocol handlers may record a mapping. Read it rather than
        # unpacking the keys, which is what the old code silently did --
        # {"username": ..., "password": ...} rendered as "username(8 chars)".
        user = entry.get("username", entry.get("user"))
        password = entry.get("password", entry.get("pass"))
    else:
        user, password = entry, None

    # Only a scalar is rendered. A dict or list in the user slot is
    # described by shape, never by value: a password hidden one level down
    # (`[{"pw": "secret"}, "x"]`) was being str()-ed out in full.
    #
    # Bots mix up the two slots, so a name that does not look like an account
    # name is stored as a keyed code (see soc_core.credhash).
    name = "(unparseable)" if user is None else credhash.username(user)
    if password is None or password == "":
        return f"{name}(no password)"
    # len() of a non-string raised TypeError. Measure the text form.
    return f"{name}({len(str(password))} chars)"


def _password_code(entry: Any) -> Optional[str]:
    """The keyed code of an attempt's password, or None if there is none."""
    if isinstance(entry, (list, tuple)):
        if len(entry) == 1:
            return _password_code(entry[0])
        password = entry[1] if len(entry) >= 2 else None
    elif isinstance(entry, dict):
        password = entry.get("password", entry.get("pass"))
    else:
        return None
    if password in (None, "") or isinstance(password, (dict, list)):
        return None
    return credhash.code(password)


def _detection_event(record: dict[str, Any], raw: str) -> dict[str, Any]:
    """Everything that is not HTTP becomes a Detection Finding."""
    attack = _classify(record)
    service = record.get("service", "unknown")
    detail = record.get("detail")
    # A truthy non-mapping ("oops", [1, 2]) used to reach .get() and raise.
    detail = detail if isinstance(detail, dict) else {}
    credentials = record.get("credentials")
    # The container type matters as much as the entry type. A JSON object
    # here -- the most natural alternative encoding of a credential list --
    # made `credentials[:5]` raise "unhashable type: 'slice'". A bare string
    # iterated into one entry per character.
    if isinstance(credentials, dict):
        credentials = [[k, v] for k, v in credentials.items()]
    elif not isinstance(credentials, list):
        credentials = []

    if credentials:
        # Usernames only. The password is replaced by a length, never the
        # value.
        #
        # This used to render "{user}/{password}" straight into the payload,
        # which lands in the `ocsf` column, is returned whole by
        # EventStore.query(), and is served by /api/event/<uid> -- an
        # endpoint with no authentication. A comment a few lines below
        # claimed passwords were kept somewhere "a casual query cannot
        # accidentally surface"; they were in the most queryable field in
        # the row.
        #
        # Honeypot captures are full of credentials people really use
        # elsewhere, so this is a disclosure question, not a formatting one.
        # The username is the fingerprint that makes a campaign recognisable
        # across sessions; the password adds nothing a length does not.
        shown = ", ".join(_describe_credential(entry) for entry in credentials[:5])
        title = f"{service.upper()} credential attempt"
        payload = f"{len(credentials)} pair(s): {shown}"
    elif detail.get("phase") == "connect_only":
        title = f"{service.upper()} connection, no payload"
        payload = ""
    else:
        title = f"{service.upper()} probe"
        # `record["payload_hex"]` is deliberately never read.
        #
        # The honeypot writes both: `payload` decoded best-effort, and
        # `payload_hex` as the authority, hex over the *same bytes*. So
        # every secret `_redact_payload` just removed is still sitting in
        # the record, one field away, in a form that reads as inert and
        # decodes in one line -- `PASS hunter2` is
        # `race204153532068756e74657232`. Carrying it would undo the
        # redaction completely and less visibly than the plaintext did.
        #
        # The cost is that a payload which does not decode to text (a
        # binary exploit stage) reaches the event as little or nothing.
        # That is the right side to err on: the bytes are kept in the
        # honeypot's own log on the disposable host, and a finding that
        # under-describes a payload is recoverable, while a published
        # credential is not. If a binary summary is ever wanted it has to
        # be something non-reversible -- a length and a digest -- not the
        # bytes themselves.
        payload = _redact_payload(record.get("payload", ""))

    src_ip = _ip(record.get("src_ip"))
    dst_port = _port(record.get("dst_port"))
    phase = _scalar(detail.get("phase"))
    finding_uid = identity.detection_uid(
        source=SOURCE, rule_name=title, src_ip=src_ip,
        dst_port=dst_port, time_ms=record["time_ms"],
        payload=f"{record.get('src_port')}|{payload}")
    event = build_detection_finding(
        time_ms=record["time_ms"],
        finding_uid=finding_uid,
        title=title,
        attack=attack,
        src_ip=src_ip,
        dst_port=dst_port,
        rule_name=title,
        # `phase` goes into finding_info.analytic as "signature:<phase>".
        # A mapping there was being formatted in full, so
        # `{"phase": {"password": "x"}}` published the secret in a field
        # nothing redacts.
        rule_pattern=phase,
        payload=payload,
        # A honeypot never blocks. It has nothing to protect, and a block
        # would end the conversation that is the entire point.
        blocked=False,
        source=SOURCE,
    )
    # The store keys on metadata.uid, and only `finding_info.uid` was being
    # set -- so these events fell through to the store's fallback, which
    # derives an id from `id(event)`, a memory address. Re-ingesting the
    # same log inserted the whole file again, which is exactly what the
    # pull collector does after a crash between fetch and write.
    event.setdefault("metadata", {})["uid"] = finding_uid
    return event


def map_record(record: dict[str, Any], raw: str = "") -> Optional[dict[str, Any]]:
    """One honeypot observation into one OCSF event."""
    if not isinstance(record, dict):
        return None
    if "time_ms" not in record or "service" not in record:
        return None

    # Presence was guarded, type was not: `service` as an int reached
    # `.upper()`, `detail` as a string reached `.get()`, `payload` as a dict
    # reached a slice, and `time_ms` as a string reached the OCSF builder.
    # Each raised a different exception out of the mapper.
    service = record.get("service")
    if not isinstance(service, str) or len(service) > 32:
        return None
    time_ms = record.get("time_ms")
    if not isinstance(time_ms, int) or isinstance(time_ms, bool):
        return None
    # A value that is not a date at all -- a wrapped counter, a fuzz value,
    # random bytes read as a number. `validate()` rejects it, and raising
    # out of here would cost the batch rather than the record, which is the
    # failure this mapper's whole error policy exists to prevent.
    if not 0 <= time_ms <= ocsf_base.TIME_ABSURD_MAX_MS:
        return None
    if service in ("http", "https"):
        event = _http_event(record, raw)
        if event is not None:
            return _annotate(event, record)

    return _annotate(_detection_event(record, raw), record)


def _annotate(event: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """Attach the honeypot-specific facts the taxonomy has no slot for."""
    enrichments = event.setdefault("enrichments", [])
    enrichments.append({
        "name": "honeypot_service",
        "value": record.get("service", ""),
        "provider": SOURCE,
    })
    if record.get("truncated"):
        enrichments.append({
            "name": "payload_truncated",
            "value": _scalar(record.get("bytes_received"), 20) or "0",
            "provider": SOURCE,
        })
    credentials = record.get("credentials")
    # The container type matters as much as the entry type. A JSON object
    # here -- the most natural alternative encoding of a credential list --
    # made `credentials[:5]` raise "unhashable type: 'slice'". A bare string
    # iterated into one entry per character.
    if isinstance(credentials, dict):
        credentials = [[k, v] for k, v in credentials.items()]
    elif not isinstance(credentials, list):
        credentials = []
    if credentials:
        enrichments.append({
            "name": "credentials_attempted",
            "value": str(len(credentials)),
            "provider": SOURCE,
        })
        codes = [c for c in map(_password_code, credentials[:5]) if c]
        if codes:
            # Same password, same code: shows one list used by many bots.
            enrichments.append({
                "name": "password_code",
                "value": ", ".join(codes),
                "provider": SOURCE,
            })
        # Usernames are the fingerprint. Password *values* never reach the
        # event at all -- see the payload construction above, which renders
        # a length instead. They remain in the honeypot's own NDJSON log on
        # the disposable host, which is the only place they are needed and
        # the only place access to them is deliberate.
        event.setdefault("finding_info", {})["src_url"] = None
    return event


def map_line(line: str) -> Optional[dict[str, Any]]:
    line = line.strip()
    if not line:
        return None
    try:
        record = json.loads(line)
    except (ValueError, TypeError):
        return None
    return map_record(record, raw=line)


def map_file(path: str) -> Iterator[dict[str, Any]]:
    """Every observation in an NDJSON log, skipping what will not parse.

    "Will not parse" means anything at all, not just malformed JSON. This
    reads a file written on a host assumed to be compromised; one record
    that raises must cost one record, not the rest of the file.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    event = map_line(line)
                except Exception:  # noqa: BLE001 - see the docstring
                    continue
                if event is not None:
                    yield event
    except FileNotFoundError:
        return
