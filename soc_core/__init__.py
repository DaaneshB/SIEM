"""soc_core - the shared schema layer between DaaneshB/IPS and DaaneshB/CLI_lab.

Design constraint: this package depends on *neither* project. It parses their
log formats from the outside (see soc_core.mappers) and offers an optional
native hook (see soc_core.emit) that either project may call if installed.
A sensor must never fail to boot because the SIEM is missing.
"""

from soc_core.version import __version__  # noqa: F401 - re-exported on purpose

# Re-exported rather than redefined: `soc_core.__version__` is where most
# callers look for it, and `soc_core.version` is where it is written. One
# literal, two names for it, no way for them to disagree. See version.py for
# why the number is 0.4.0 and what pre-1.0 commits this project to.

# OCSF schema version these mappings were written against. Bump deliberately:
# the enum values in soc_core.ocsf.constants are verified against this tag.
OCSF_VERSION = "1.5.0"
