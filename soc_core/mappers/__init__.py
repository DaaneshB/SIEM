"""Log-format mappers: raw sensor output -> OCSF.

These parse the two projects' log files *from the outside*, so soc_core can
be developed and tested against the existing log corpus without either repo
changing. That is the Path A integration described in WEEK1_PLAN.md; the
lossless Path B lives in soc_core.emit.
"""
from soc_core.mappers import ips, labctl, ops

__all__ = ["ips", "labctl", "ops"]
