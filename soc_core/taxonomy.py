"""The unified attack taxonomy.

The problem this module exists to solve, stated concretely:

    IPS   emits "SQL Injection (Union Based)"
    labctl emits "SQL Injection"

Rendered on one dashboard those are two different wedges of the same pie.
Normalising vendor-specific detection labels into one controlled vocabulary
-- and attaching a MITRE ATT&CK technique to each -- is the core of SIEM
content engineering, and it is the reason this package exists at all.

Design rules:
  * One canonical id per attack class. Ids are stable; captions are not.
  * Every class carries an ATT&CK technique + tactic and a default OCSF
    severity, so severity is a property of the *class*, never of the
    individual signature. That keeps triage priorities consistent.
  * Alias tables are exhaustive and tested: tests/test_taxonomy.py asserts
    every rule in the IPS rules.json and every labctl label resolves. Adding
    a signature without classifying it fails CI.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from soc_core.ocsf.constants import Severity


@dataclass(frozen=True)
class AttackClass:
    """A normalized attack class and its ATT&CK / severity metadata."""

    uid: str
    label: str
    technique_uid: str
    technique_name: str
    tactic_uid: str
    tactic_name: str
    severity_id: int
    description: str

    def as_ocsf_attack(self) -> dict:
        """Render as an OCSF `attack` object (security_control.attacks[])."""
        return {
            "technique": {"uid": self.technique_uid, "name": self.technique_name},
            "tactic": {"uid": self.tactic_uid, "name": self.tactic_name},
            "version": ATTACK_VERSION,
        }


#: MITRE ATT&CK Enterprise matrix version the technique ids were taken from.
ATTACK_VERSION = "17.1"

#: Fallback for a detection whose label is not in any alias table. Emitting
#: this (rather than raising) means an unclassified signature still reaches
#: the analyst -- it is just visibly unclassified, which is the correct
#: failure mode for a detection pipeline.
UNKNOWN_UID = "unclassified"


_CLASSES: tuple[AttackClass, ...] = (
    AttackClass(
        uid="sqli",
        label="SQL Injection",
        technique_uid="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic_uid="TA0001",
        tactic_name="Initial Access",
        severity_id=Severity.HIGH,
        description="Injection of SQL syntax into an application parameter.",
    ),
    AttackClass(
        uid="xss",
        label="Cross-Site Scripting",
        technique_uid="T1059.007",
        technique_name="Command and Scripting Interpreter: JavaScript",
        tactic_uid="TA0002",
        tactic_name="Execution",
        severity_id=Severity.MEDIUM,
        description="Injection of script content intended to execute in a victim browser.",
    ),
    AttackClass(
        uid="path_traversal",
        label="Path Traversal",
        technique_uid="T1083",
        technique_name="File and Directory Discovery",
        tactic_uid="TA0007",
        tactic_name="Discovery",
        severity_id=Severity.HIGH,
        description="Relative or absolute path manipulation to reach files outside the web root.",
    ),
    AttackClass(
        uid="cmd_injection",
        label="Command Injection",
        technique_uid="T1059",
        technique_name="Command and Scripting Interpreter",
        tactic_uid="TA0002",
        tactic_name="Execution",
        severity_id=Severity.CRITICAL,
        description="Injection of OS shell syntax into an application parameter.",
    ),
    AttackClass(
        uid="webshell",
        label="Web Shell / Backdoor",
        technique_uid="T1505.003",
        technique_name="Server Software Component: Web Shell",
        tactic_uid="TA0003",
        tactic_name="Persistence",
        severity_id=Severity.CRITICAL,
        description="Upload or invocation of a server-side backdoor script.",
    ),
    AttackClass(
        uid="exploit_public_app",
        label="Public Application Exploitation",
        technique_uid="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic_uid="TA0001",
        tactic_name="Initial Access",
        severity_id=Severity.CRITICAL,
        description="Exploitation of a parser or library flaw in an exposed service "
                    "(Log4Shell, XXE, LDAP injection).",
    ),
    AttackClass(
        uid="file_inclusion",
        label="Local/Remote File Inclusion",
        technique_uid="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic_uid="TA0001",
        tactic_name="Initial Access",
        severity_id=Severity.HIGH,
        description="Coercing an application into including an attacker-controlled resource.",
    ),
    AttackClass(
        uid="credential_access",
        label="Credential / Secret Exposure",
        technique_uid="T1552.001",
        technique_name="Unsecured Credentials: Credentials In Files",
        tactic_uid="TA0006",
        tactic_name="Credential Access",
        severity_id=Severity.HIGH,
        description="Access to, or transit of, credential material: key files, "
                    "password files, cloud access keys, connection strings.",
    ),
    AttackClass(
        uid="scanner",
        label="Automated Scanning",
        technique_uid="T1595.002",
        technique_name="Active Scanning: Vulnerability Scanning",
        tactic_uid="TA0043",
        tactic_name="Reconnaissance",
        severity_id=Severity.LOW,
        description="Traffic attributable to an automated web vulnerability scanner.",
    ),
    AttackClass(
        uid="brute_force",
        label="Brute Force",
        technique_uid="T1110",
        technique_name="Brute Force",
        tactic_uid="TA0006",
        tactic_name="Credential Access",
        severity_id=Severity.MEDIUM,
        description="Repeated authentication attempts, or clients associated with them.",
    ),
    AttackClass(
        uid="network_discovery",
        label="Network Service Discovery",
        technique_uid="T1046",
        technique_name="Network Service Discovery",
        tactic_uid="TA0007",
        tactic_name="Discovery",
        severity_id=Severity.MEDIUM,
        description="Enumeration of reachable services, including via protocol abuse "
                    "such as the FTP bounce technique.",
    ),
    AttackClass(
        uid="shell_command",
        label="Shell Command",
        technique_uid="T1059.004",
        technique_name="Command and Scripting Interpreter: Unix Shell",
        tactic_uid="TA0002",
        tactic_name="Execution",
        severity_id=Severity.MEDIUM,
        description="A command run in the honeypot's fake shell after a login. "
                    "Used when no more specific command rule matches.",
    ),
    AttackClass(
        uid="tool_transfer",
        label="Malware Download",
        technique_uid="T1105",
        technique_name="Ingress Tool Transfer",
        tactic_uid="TA0011",
        tactic_name="Command and Control",
        severity_id=Severity.HIGH,
        description="Fetching a file onto the host, usually the next stage of an attack.",
    ),
    AttackClass(
        uid="ssh_key_persistence",
        label="SSH Key Planting",
        technique_uid="T1098.004",
        technique_name="Account Manipulation: SSH Authorized Keys",
        tactic_uid="TA0003",
        tactic_name="Persistence",
        severity_id=Severity.HIGH,
        description="Adding an SSH key so that access survives a password change.",
    ),
    AttackClass(
        uid="account_change",
        label="Password Change",
        technique_uid="T1098",
        technique_name="Account Manipulation",
        tactic_uid="TA0003",
        tactic_name="Persistence",
        severity_id=Severity.HIGH,
        description="Changing an account's password, often to lock out rival bots.",
    ),
    AttackClass(
        uid="cryptomining",
        label="Cryptomining",
        technique_uid="T1496",
        technique_name="Resource Hijacking",
        tactic_uid="TA0040",
        tactic_name="Impact",
        severity_id=Severity.HIGH,
        description="Running, or looking for, cryptocurrency mining software.",
    ),
    AttackClass(
        uid=UNKNOWN_UID,
        label="Unclassified Detection",
        technique_uid="T1595",
        technique_name="Active Scanning",
        tactic_uid="TA0043",
        tactic_name="Reconnaissance",
        severity_id=Severity.LOW,
        description="A signature fired that has no taxonomy entry. Present so the "
                    "detection still reaches an analyst, visibly unclassified.",
    ),
)

BY_UID: dict[str, AttackClass] = {c.uid: c for c in _CLASSES}

#: Somebody looking for something to attack, not yet attacking it. Nearly every
#: honeypot connection is one of these, so the dashboard counts them apart.
ROUTINE_SCANS = frozenset({"scanner", "network_discovery"})


# ---------------------------------------------------------------------------
# Alias tables
# ---------------------------------------------------------------------------
#
# Keys are matched case-insensitively after whitespace collapse, so a rule
# rename that only changes capitalisation does not silently unclassify it.

#: DaaneshB/IPS -- Configurations/rules.json `name` -> taxonomy uid.
#:
#: Two mappings here are deliberate re-classifications rather than mechanical
#: transliterations of the rule name, and both are worth defending:
#:
#:  * "Password File Access (Linux)" (/etc/passwd) reads like traversal but
#:    the analyst response is credential-access triage, not discovery.
#:  * "Nmap Service Scan" and "FTP Bounce Attack" are service enumeration
#:    (T1046), a different tactic from a web scanner spraying payloads
#:    (T1595.002) even though both look like "scanning".
IPS_RULE_ALIASES: dict[str, str] = {
    "SQL Injection (Union Based)": "sqli",
    "SQL Injection (Boolean Blind)": "sqli",
    "SQL Injection (Time-Based)": "sqli",
    "SQL Injection (Stacked Queries)": "sqli",
    "SQL Injection (Comment-Based)": "sqli",

    "Cross-Site Scripting (XSS)": "xss",
    "JavaScript Event Handler Injection": "xss",
    "SVG/XML Injection (XSS)": "xss",
    "HTML5 Event Handler Injection": "xss",

    # "Directory Traversal (Linux)" matches /etc/shadow. Week 1 classified it
    # as traversal while classifying "Password File Access (Linux)"
    # (/etc/passwd) as credential access -- inconsistent, since /etc/shadow is
    # the strictly more credential-sensitive of the two. Surfaced in Week 3
    # when the Sigma rewrite put both patterns in one rule and the
    # rule/taxonomy agreement check failed. Reclassified; the rule name is
    # left alone so historical log lines still resolve.
    "Directory Traversal (Linux)": "credential_access",
    "Directory Traversal (Windows)": "path_traversal",
    "Path Traversal Dot-Dot": "path_traversal",
    "Path Traversal (Absolute Path)": "path_traversal",

    "Password File Access (Linux)": "credential_access",
    "Private Key Theft (RSA)": "credential_access",
    "Private Key Theft (OpenSSH)": "credential_access",
    "AWS Credentials Exposure": "credential_access",
    "Database Connection String Leak": "credential_access",

    "Automated SQL Scanner (sqlmap)": "scanner",
    "Nikto Web Scanner": "scanner",
    "Burp Suite Scanner": "scanner",

    "Nmap Service Scan": "network_discovery",
    "FTP Bounce Attack": "network_discovery",

    "PHP Reverse Shell": "webshell",
    "PHP Web Shell Upload": "webshell",

    "Remote Code Execution (Log4j)": "exploit_public_app",
    "XML External Entity (XXE)": "exploit_public_app",
    "LDAP Injection": "exploit_public_app",

    "RCE (Bash Injection)": "cmd_injection",
    "Command Injection (Linux)": "cmd_injection",
    "Command Injection (Windows)": "cmd_injection",
    "Command Injection (Backtick)": "cmd_injection",
    "Perl Command Injection": "cmd_injection",

    "SSH Brute Force Indicator": "brute_force",

}

#: Sigma rule titles (Week 3) -> taxonomy uid.
#:
#: Both sensors now classify with labels that come from the rule set rather
#: than from a hand-written table, so both alias maps need these. Kept in one
#: dict and merged into both, because two copies is exactly the duplication
#: this package exists to eliminate.
#:
#: The compiler names a pattern after its legacy IPS rule when one exists and
#: after the Sigma rule title otherwise ("SQL Injection Attempt [2]"). Those
#: generated names must classify too, or every pattern added after the
#: migration lands in `unclassified` -- invisible until the dashboard grows an
#: unexplained wedge. The ` [n]` suffix is stripped by _lookup().
SIGMA_TITLE_ALIASES: dict[str, str] = {
    "SQL Injection Attempt": "sqli",
    "Cross-Site Scripting Attempt": "xss",
    "Path Traversal Attempt": "path_traversal",
    "Credential or Secret Exposure": "credential_access",
    "OS Command Injection Attempt": "cmd_injection",
    "Web Shell Upload or Invocation": "webshell",
    "Public Application Exploitation": "exploit_public_app",
    "Local or Remote File Inclusion": "file_inclusion",
    "Brute Force Indicator": "brute_force",
    "Network Service Discovery": "network_discovery",
    "Automated Scanner Payload Signature": "scanner",
    "Automated Scanner User-Agent": "scanner",
    "Internet Scanner User-Agent Keyword": "scanner",
    "Telnet IoT Default Credential": "brute_force",
    "Telnet Botnet Shell Command": "cmd_injection",
    "RDP Scanner Cookie": "network_discovery",
    "AWS Access Key ID in Request": "credential_access",
    "Remote File Inclusion by Host Shape": "file_inclusion",
    "Shell Download and Run": "tool_transfer",
    "Shell SSH Key Planting": "ssh_key_persistence",
    "Shell Password Change": "account_change",
    "Shell Cryptomining": "cryptomining",
}

IPS_RULE_ALIASES.update(SIGMA_TITLE_ALIASES)

#: Trailing pattern index the compiler appends to generated names.#: Trailing pattern index the compiler appends to generated names.
_GENERATED_SUFFIX_RE = __import__("re").compile(r"\s*\[\d+\]$")

#: DaaneshB/CLI_lab -- labctl.telemetry.classify() return values -> taxonomy uid.
LABCTL_ALIASES: dict[str, str] = {
    "SQL Injection": "sqli",
    "Cross-Site Scripting": "xss",
    "Path Traversal": "path_traversal",
    "Command Injection": "cmd_injection",
    "Local/Remote File Include": "file_inclusion",
    "Automated Scanner": "scanner",
}

LABCTL_ALIASES.update(SIGMA_TITLE_ALIASES)

_NORMALIZED_IPS = {k.casefold(): v for k, v in IPS_RULE_ALIASES.items()}
_NORMALIZED_LABCTL = {k.casefold(): v for k, v in LABCTL_ALIASES.items()}


def label_aliases() -> dict[str, str]:
    """Every sensor label this module resolves, case-folded, -> taxonomy uid.

    Compiled into the socd rule pack. A rule socd cannot match itself is not
    in the pack, but a sensor can still push its label, and socd stored those
    as `unclassified` while the Python receiver classified them.
    """
    return {**_NORMALIZED_LABCTL, **_NORMALIZED_IPS}


def classify_ips_rule(rule_name: Optional[str]) -> AttackClass:
    """Map an IPS rules.json rule name to a taxonomy class."""
    return _lookup(_NORMALIZED_IPS, rule_name)


def classify_labctl_label(label: Optional[str]) -> Optional[AttackClass]:
    """Map a labctl classify() label to a taxonomy class.

    Returns None for a benign request (classify() returned None), because
    'benign' is the absence of a detection, not a class of one.
    """
    if label is None:
        return None
    return _lookup(_NORMALIZED_LABCTL, label)


def _lookup(table: dict[str, str], key: Optional[str]) -> AttackClass:
    if not key:
        return BY_UID[UNKNOWN_UID]
    normalized = " ".join(key.split()).casefold()
    uid = table.get(normalized)
    if uid is None:
        # "SQL Injection Attempt [2]" -> "SQL Injection Attempt"
        stripped = _GENERATED_SUFFIX_RE.sub("", normalized).strip()
        uid = table.get(stripped, UNKNOWN_UID)
    return BY_UID.get(uid, BY_UID[UNKNOWN_UID])


def get(uid: str) -> AttackClass:
    """Look up a class by canonical uid, falling back to unclassified."""
    return BY_UID.get(uid, BY_UID[UNKNOWN_UID])


def all_classes() -> tuple[AttackClass, ...]:
    return _CLASSES
