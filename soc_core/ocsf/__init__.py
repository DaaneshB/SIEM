"""OCSF event construction.

Only the two classes this platform produces are modelled:
  * HTTP Activity     (4002) - labctl web-request telemetry
  * Detection Finding (2004) - IPS signature detections and blocks
"""
from soc_core.ocsf.base import build_base, type_uid, validate
from soc_core.ocsf import constants

__all__ = ["build_base", "type_uid", "validate", "constants"]
