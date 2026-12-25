"""One event in words, for a reader who does not want the OCSF document.

What happened, from where, which rule matched and what the IPS did. The
document is still shown below it, so nothing here has to be complete.
"""
from __future__ import annotations

from typing import Any, Optional

from soc_core import geoip
from soc_core.ocsf.constants import DispositionId


def describe(event: dict[str, Any], ips: Optional[dict[str, Any]] = None,
             block: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """`{"headline": ..., "blocked": ..., "facts": [{"label", "value", ...}]}`.

    `ips` is `EventStore.ips_record()` for the source address, if it has one, and
    `block` the event of the BLOCK line that answered this alert. A fact may also
    carry `address`, to link, or `time_ms`, for the browser to put in the
    reader's own time zone. Every value is text an attacker may have written.
    """
    source = (event.get("metadata") or {}).get("log_provider")
    finding = event.get("finding_info") or {}
    http = event.get("http_request") or {}
    evidence = (event.get("evidences") or [{}])[0]
    extra = {e.get("name"): e.get("value") for e in event.get("enrichments") or []}
    label = next((e["data"].get("label") for e in event.get("enrichments") or []
                  if e.get("name") == "attack_class" and e.get("data")), None)
    title = finding.get("title") or event.get("message") or event.get("class_name") or "Event"
    command = (evidence.get("process") or {}).get("cmd_line")
    protocol = str(extra.get("honeypot_service") or "").upper()

    facts: list[dict[str, Any]] = []

    def fact(name: str, value: Any, **more: Any) -> None:
        if value not in (None, "", "-"):
            facts.append({"label": name, "value": str(value), **more})

    # --- what happened -----------------------------------------------------
    if http:
        request = f"{http.get('http_method') or ''} {(http.get('url') or {}).get('text') or ''}"
        headline = "Web request"
        fact("Request", request.strip())
        fact("Answered", (event.get("http_response") or {}).get("code"))
        fact("User agent", http.get("user_agent"))
    elif extra.get("username") is not None:
        headline = f"Tried to log in over {protocol}"
        fact("Username", extra["username"])
        fact("Login", {"true": "Let in by the honeypot", "false": "Refused"}.get(
            str(extra.get("login_accepted"))))
    elif command:
        headline = f"Ran a command over {protocol}"
        fact("Command", command)
    else:
        headline = title
        if not evidence.get("url"):   # a download's payload is its URL again
            fact("Payload", (evidence.get("data") or {}).get("payload"))
        if source == "ips" and event.get("message") != title:
            fact("Message", event.get("message"))
    fact("File", (evidence.get("url") or {}).get("url_string"))
    for digest in (evidence.get("file") or {}).get("hashes") or []:
        fact(digest.get("algorithm") or "Hash", digest.get("value"))

    fact("Attack type", label or "None recognised")

    # --- from where, to where ----------------------------------------------
    src_ip = (event.get("src_endpoint") or {}).get("ip")
    if src_ip:
        fact("From", geoip.place_name(src_ip), address=src_ip)
    target = event.get("dst_endpoint") or {}
    port = target.get("port")
    fact("To", ", ".join(filter(None, [
        str(target.get("hostname") or ""), f"port {port}" if port else ""])))

    # --- which rule --------------------------------------------------------
    rule = (finding.get("analytic") or {}).get("name")
    also = extra.get("also_matched") or ", ".join(
        str(name) for name in (event.get("unmapped") or {}).get("also_matched") or [])
    if http and label is None:
        rule = "None matched"
    elif http and source == "honeypot" and extra.get("attack_class") == "scanner":
        # What a web request to the honeypot is called when no rule matched,
        # and also when a rule for scanners did.
        rule = "None recorded"
    elif http:
        rule = f"One for {label}. Web events do not record its name."
    elif source == "honeypot" and not (command and title != f"{protocol} command"):
        # Its titles sit where a rule's name would, but outside web requests
        # it has rules for commands only.
        rule = "None. The honeypot records every connection."
    elif rule and also:
        rule = f"{rule}, {also}"
    fact("Rule", rule)
    technique = next((a.get("technique") or {} for a in event.get("attacks") or []), {})
    fact("Technique", " ".join(filter(None, [technique.get("uid"), technique.get("name")])))

    # --- what the IPS did --------------------------------------------------
    # An alert is written before the IPS decides, so it never says "did not
    # block"; and what is pushed to the collector is only the decision. A
    # block is proven by a BLOCK line, the only kind with the line itself.
    if source == "ips" and event.get("disposition_id") == DispositionId.BLOCKED:
        fact("IPS", "Blocked the address" if event.get("raw_data")
             else "Decided to block the address. Its log says if that worked.")
    elif block:
        fact("IPS", "Reported it, then blocked the address", time_ms=block["time"])
        fact("Block log line", block.get("raw_data"))
    elif src_ip:
        did = "Reported it. " if source == "ips" else ""
        record = ips or {}
        if record.get("last_block_ms"):
            fact("IPS", f"{did}Last blocked this address", time_ms=record["last_block_ms"])
        elif record.get("last_decision_ms"):
            fact("IPS", f"{did}Last decided to block this address",
                 time_ms=record["last_decision_ms"])
        elif record.get("events"):
            fact("IPS", f"{did}No block of this address recorded")
        else:
            fact("IPS", "Never reported this address")

    return {"headline": headline, "blocked": block is not None, "facts": facts}
