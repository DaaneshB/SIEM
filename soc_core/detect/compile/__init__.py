"""Sigma -> native sensor formats.

Sensors run compiled artefacts, never a YAML interpreter. That is the whole
point: the IPS's throughput claim rests on an Aho-Corasick automaton over
literal patterns, and a generic evaluator on the packet path would trade a
measured property for an aesthetic one.

This mirrors how pySigma and sigma-cli work -- Sigma is the vendor-neutral
source, backends convert to each product's native query or rule format.
"""
from soc_core.detect.compile.ips_json import compile_ips
from soc_core.detect.compile.labctl_py import compile_labctl
from soc_core.detect.compile.rulepack import FORMAT_VERSION, compile_rulepack

BACKENDS = {
    "ips": compile_ips,
    "labctl": compile_labctl,
    "socd": compile_rulepack,
}

__all__ = [
    "compile_ips", "compile_labctl", "compile_rulepack",
    "BACKENDS", "FORMAT_VERSION",
]
