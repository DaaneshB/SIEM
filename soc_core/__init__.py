"""soc_core - the shared schema layer between DaaneshB/IPS and DaaneshB/CLI_lab.

Design constraint: this package depends on *neither* project. It parses their
log formats from the outside (see soc_core.mappers) and offers an optional
native hook (see soc_core.emit) that either project may call if installed.
A sensor must never fail to boot because the SIEM is missing.
"""

__version__ = "0.1.0"

# OCSF schema version these mappings were written against. Bump deliberately:
# the enum values in soc_core.ocsf.constants are verified against this tag.
OCSF_VERSION = "1.5.0"
