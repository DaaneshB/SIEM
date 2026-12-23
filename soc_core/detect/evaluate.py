"""Evaluate Sigma rules against OCSF events.

This is the SIEM-side engine, not the sensor path. It runs over events already
in the store, so it can afford the full condition grammar -- AND, NOT, `1 of`,
field-bound selections -- none of which belongs on a 10k pps packet path.

Two things this module owns that the compiled sensor artefacts cannot:

  * **Field mapping.** Sigma's `webserver` taxonomy uses W3C extended-log
    field names (`c-uri`, `c-useragent`, `cs-method`, `sc-status`). OCSF uses
    its own. The mapping lives here, in one place.
  * **Normalization.** Percent-decoding the request before matching. This is
    the fix for the Week 2 gap where `1%27%20OR%20%271%27=%271` sailed past
    every SQLi signature -- and it is a normalization problem, not a rule
    problem. No pattern list fixes it.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Optional
from urllib.parse import unquote, unquote_plus

from soc_core.detect.sigma import SigmaError, SigmaRule


# ---------------------------------------------------------------------------
# normalization
# ---------------------------------------------------------------------------

def normalize_request(text: str) -> str:
    """Return the searchable form of a request string.

    Percent-decodes **once**, then returns the raw and decoded forms joined,
    so a pattern matches whether or not the attacker encoded it.

    Decoding once and not recursively is deliberate. Recursive decoding is its
    own vulnerability class: `%2525` becomes `%25` becomes `%`, and the
    matcher ends up inspecting a string the client never sent -- inventing
    detections for attacks that did not happen. One pass covers the real case
    (a scanner URL-encoding its payload) without fabricating anything.

    Both forms are kept rather than replacing the raw text, because a literal
    `%` in a payload is itself sometimes the signal.
    """
    if not text:
        return ""
    try:
        decoded = unquote_plus(text)
    except Exception:  # noqa: BLE001 - malformed encoding must not kill matching
        try:
            decoded = unquote(text)
        except Exception:  # noqa: BLE001
            decoded = text
    if decoded == text:
        return text
    return f"{text}\n{decoded}"


# ---------------------------------------------------------------------------
# OCSF -> Sigma field mapping
# ---------------------------------------------------------------------------

def _http_request(event: dict[str, Any]) -> dict[str, Any]:
    return event.get("http_request") or {}


def _url_path(event: dict[str, Any]) -> str:
    return ((_http_request(event).get("url") or {}).get("path")) or ""


#: Sigma `webserver` taxonomy field -> extractor over an OCSF event.
#: These are the W3C extended-log-format names real SigmaHQ webserver rules
#: use, not names invented for this project -- so a rule written here is
#: recognisable to anyone who has read SigmaHQ.
FIELD_MAP: dict[str, Callable[[dict[str, Any]], Any]] = {
    "c-uri": _url_path,
    "c-uri-query": lambda e: _url_path(e).partition("?")[2],
    "c-uri-stem": lambda e: _url_path(e).partition("?")[0],
    "c-useragent": lambda e: _http_request(e).get("user_agent") or "",
    "cs-method": lambda e: _http_request(e).get("http_method") or "",
    "cs-referer": lambda e: _http_request(e).get("referrer") or "",
    "sc-status": lambda e: (e.get("http_response") or {}).get("code"),
    "src_ip": lambda e: (e.get("src_endpoint") or {}).get("ip") or "",
    "dst_port": lambda e: (e.get("dst_endpoint") or {}).get("port"),
    "rule_name": lambda e: ((e.get("finding_info") or {}).get("analytic") or {}).get("name") or "",
    #: The command typed into the honeypot's fake shell. Sigma's own name for
    #: a process command line.
    "CommandLine": lambda e: (
        ((e.get("evidences") or [{}])[0].get("process") or {}).get("cmd_line")
    ),
    "payload": lambda e: (
        ((e.get("evidences") or [{}])[0].get("data") or {}).get("payload")
        or e.get("raw_data")
        or ""
    ),
}

#: Fields whose values are attacker-controlled request text and therefore get
#: percent-decoded before matching.
NORMALIZED_FIELDS = frozenset({
    "c-uri", "c-uri-query", "c-uri-stem", "cs-referer", "payload",
})


def extract_field(event: dict[str, Any], name: str) -> Any:
    getter = FIELD_MAP.get(name)
    value = getter(event) if getter else event.get(name)
    if name in NORMALIZED_FIELDS and isinstance(value, str):
        return normalize_request(value)
    return value


def searchable_text(event: dict[str, Any]) -> str:
    """The blob an unbound `keywords:` selection searches.

    Sigma keyword search is defined over the whole log record. Here that means
    the request line, the user-agent, the raw source line, and -- for IPS
    findings -- the captured payload and the rule that fired. Normalized once,
    at the end, so an encoded payload matches wherever it appeared.
    """
    request = _http_request(event)
    parts = [
        _url_path(event),
        request.get("http_method") or "",
        request.get("user_agent") or "",
        request.get("referrer") or "",
        event.get("raw_data") or "",
        event.get("message") or "",
        ((event.get("finding_info") or {}).get("analytic") or {}).get("name") or "",
    ]
    evidences = event.get("evidences") or []
    if evidences:
        parts.append(str((evidences[0].get("data") or {}).get("payload") or ""))
    return normalize_request("\n".join(p for p in parts if p))


# ---------------------------------------------------------------------------
# value matching
# ---------------------------------------------------------------------------

def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _match_value(actual: Any, expected: Any, modifiers: set[str]) -> bool:
    if actual is None:
        return False

    if "re" in modifiers:
        flags = 0 if "cased" in modifiers else re.IGNORECASE
        return re.search(str(expected), str(actual), flags) is not None

    if isinstance(actual, (int, float)) and not isinstance(actual, bool):
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return False

    haystack = str(actual)
    needle = str(expected)
    if "cased" not in modifiers:
        haystack, needle = haystack.casefold(), needle.casefold()

    if "contains" in modifiers:
        return needle in haystack
    if "startswith" in modifiers:
        return haystack.startswith(needle)
    if "endswith" in modifiers:
        return haystack.endswith(needle)
    return haystack == needle


def _match_field(event: dict[str, Any], key: str, expected: Any) -> bool:
    parts = key.split("|")
    name, modifiers = parts[0], set(parts[1:])
    actual = extract_field(event, name)
    expected_values = _as_list(expected)

    # `|all` means every listed value must be present; default is any.
    reducer = all if "all" in modifiers else any
    modifiers.discard("all")
    return reducer(_match_value(actual, value, modifiers) for value in expected_values)


def _match_selection(event: dict[str, Any], selection: Any) -> bool:
    # Unbound keyword list, or a list of maps (an OR across sub-selections).
    if isinstance(selection, list):
        if all(not isinstance(item, dict) for item in selection):
            text = searchable_text(event)
            return any(str(k).casefold() in text.casefold() for k in selection)
        return any(_match_selection(event, item) for item in selection)

    if isinstance(selection, dict):
        # A map is an implicit AND across its keys.
        return all(_match_field(event, key, value) for key, value in selection.items())

    return str(selection).casefold() in searchable_text(event).casefold()


# ---------------------------------------------------------------------------
# condition evaluation
# ---------------------------------------------------------------------------

_TOKEN_RE = re.compile(r"\(|\)|\b(?:and|or|not|of|them|all|1)\b|[A-Za-z_][\w]*\*?")


def _resolve_wildcard(pattern: str, names: Iterable[str]) -> list[str]:
    if pattern.endswith("*"):
        prefix = pattern[:-1]
        return [n for n in names if n.startswith(prefix)]
    return [pattern] if pattern in names else []


def evaluate_condition(condition: str, results: dict[str, bool]) -> bool:
    """Evaluate a Sigma condition string against per-selection results.

    Hand-written rather than eval()'d. `eval` on a rule file is arbitrary code
    execution from a data file -- which, in a security tool that will happily
    load rules from a shared repo, is not a theoretical concern.
    """
    tokens = _TOKEN_RE.findall(condition.strip())
    if not tokens:
        raise SigmaError(f"empty condition: {condition!r}")

    pos = 0

    def peek() -> Optional[str]:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        token = tokens[pos]
        pos += 1
        return token

    def parse_or() -> bool:
        value = parse_and()
        while peek() == "or":
            take()
            value = parse_and() or value
        return value

    def parse_and() -> bool:
        value = parse_not()
        while peek() == "and":
            take()
            value = parse_not() and value
        return value

    def parse_not() -> bool:
        if peek() == "not":
            take()
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        token = take()
        if token == "(":
            value = parse_or()
            if peek() == ")":
                take()
            return value
        if token in {"1", "all"}:
            quantifier = token
            if peek() == "of":
                take()
            target = take() if peek() is not None else "them"
            names = list(results) if target == "them" else _resolve_wildcard(target, results)
            if not names:
                raise SigmaError(f"condition '{condition}' matched no selections")
            chosen = [results[n] for n in names]
            return any(chosen) if quantifier == "1" else all(chosen)
        if token not in results:
            raise SigmaError(f"condition references unknown selection '{token}'")
        return results[token]

    value = parse_or()
    if pos != len(tokens):
        raise SigmaError(f"trailing tokens in condition {condition!r}: {tokens[pos:]}")
    return value


# ---------------------------------------------------------------------------
# public API
# ---------------------------------------------------------------------------

def matches(rule: SigmaRule, event: dict[str, Any]) -> bool:
    """True if a rule fires on one OCSF event.

    An aggregate-only threshold rule (kind: threshold, no keywords) never
    fires on a single event: its detection block only says what the rule is
    about, and the count is evaluated over the store by soc-sigma thresholds.
    """
    if rule.custom.get("kind") == "threshold" and not rule.is_keyword_rule:
        return False
    results = {
        name: _match_selection(event, selection)
        for name, selection in rule.detection.items()
    }
    return evaluate_condition(rule.condition, results)


def evaluate(
    rules: Iterable[SigmaRule],
    events: Iterable[dict[str, Any]],
) -> list[tuple[SigmaRule, dict[str, Any]]]:
    """Every (rule, event) pair where the rule fires.

    All matching rules are returned, not just the first. Two rules firing on
    one event is information -- it usually means the payload is a
    multi-stage attempt, or that two rules overlap and one should be tightened.
    Returning only the first hides both.
    """
    rules = list(rules)
    hits: list[tuple[SigmaRule, dict[str, Any]]] = []
    for event in events:
        for rule in rules:
            if matches(rule, event):
                hits.append((rule, event))
    return hits


def match_text(rule: SigmaRule, text: str) -> bool:
    """Run a rule against a bare request string.

    Used by the rule test harness, where the vectors are raw request lines
    rather than full OCSF events. Wrapping the text as a minimal event keeps
    the harness on exactly the same code path as production -- a test that
    exercises a different matcher than the one that ships proves nothing.
    """
    method, _, rest = text.partition(" ")
    path = rest.split(" ")[0] if rest else ""
    synthetic = {
        "raw_data": text,
        "evidences": [{"process": {"cmd_line": text}}],
        "http_request": {
            "http_method": method if method.isupper() and method.isalpha() else "",
            "url": {"path": path or text},
            "user_agent": _sniff_user_agent(text),
        },
    }
    return matches(rule, synthetic)


_UA_RE = re.compile(r'(?:User-Agent:\s*|"[^"]*"\s+")([^"\r\n]+)', re.IGNORECASE)


def _sniff_user_agent(text: str) -> str:
    """Best-effort UA extraction from a test vector.

    Vectors are written as request lines, which may carry a `User-Agent:`
    header or a quoted combined-log UA field. Kept deliberately simple -- it
    only feeds the test harness, never production parsing.
    """
    match = _UA_RE.search(text)
    return match.group(1) if match else text
