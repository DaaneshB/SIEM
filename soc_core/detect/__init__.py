"""Detection as code: Sigma rules are the single source of truth.

`rules/*.yml` is the only place a signature is written down. From there:

  * `soc_core.detect.compile` emits each sensor's native format -- literal
    patterns + ports for the IPS's Aho-Corasick automaton, a substring table
    for labctl. Sensors run compiled artefacts, not a YAML interpreter; that
    is what compilation is for, and it is why the IPS keeps its 10k pps.
  * `soc_core.detect.evaluate` runs the full rule set against stored OCSF
    events, where richer conditions (AND / NOT / field-bound selections) are
    affordable because they are not on the packet path.
"""
from soc_core.detect.sigma import SigmaRule, load_rule, load_rules, RULES_DIR
from soc_core.detect.evaluate import evaluate, matches, normalize_request

__all__ = [
    "SigmaRule", "load_rule", "load_rules", "RULES_DIR",
    "evaluate", "matches", "normalize_request",
]
