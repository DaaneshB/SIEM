"""OCSF enumerations, verified against github.com/ocsf/ocsf-schema @ main.

Every value in this module was read out of the upstream schema JSON rather
than guessed, because a mapper that emits plausible-but-wrong enum values is
worse than one that emits nothing: it corrupts every downstream aggregation
silently. Where a value could not be verified upstream it is deliberately
absent rather than approximated -- see DispositionId.
"""
from __future__ import annotations

from enum import IntEnum


class Category(IntEnum):
    """OCSF top-level categories (category_uid)."""

    FINDINGS = 2
    NETWORK_ACTIVITY = 4


class ClassUid(IntEnum):
    """OCSF event classes this platform emits."""

    DETECTION_FINDING = 2004   # category 2, class uid 4
    HTTP_ACTIVITY = 4002       # category 4, class uid 2


class Severity(IntEnum):
    """OCSF base_event.severity_id."""

    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6
    OTHER = 99


class FindingActivity(IntEnum):
    """detection_finding.activity_id (inherited from `finding`)."""

    CREATE = 1
    UPDATE = 2
    CLOSE = 3


class FindingStatus(IntEnum):
    """finding.status_id -- triage lifecycle, not success/failure."""

    NEW = 1
    IN_PROGRESS = 2
    SUPPRESSED = 3
    RESOLVED = 4
    ARCHIVED = 5
    DELETED = 6


class HttpActivity(IntEnum):
    """http_activity.activity_id.

    Note GET is 3 and POST is 6 -- *not* 1 and 2. This is the single most
    common error in hand-rolled OCSF mappers; the ordering is alphabetical
    over the IANA HTTP method registry, not by popularity.
    """

    UNKNOWN = 0
    CONNECT = 1
    DELETE = 2
    GET = 3
    HEAD = 4
    OPTIONS = 5
    POST = 6
    PUT = 7
    TRACE = 8
    PATCH = 9
    OTHER = 99


#: HTTP method string -> OCSF activity_id.
HTTP_METHOD_ACTIVITY: dict[str, int] = {
    "CONNECT": HttpActivity.CONNECT,
    "DELETE": HttpActivity.DELETE,
    "GET": HttpActivity.GET,
    "HEAD": HttpActivity.HEAD,
    "OPTIONS": HttpActivity.OPTIONS,
    "POST": HttpActivity.POST,
    "PUT": HttpActivity.PUT,
    "TRACE": HttpActivity.TRACE,
    "PATCH": HttpActivity.PATCH,
}


class ActionId(IntEnum):
    """security_control profile: action_id -- what the control did."""

    UNKNOWN = 0
    ALLOWED = 1
    DENIED = 2
    OBSERVED = 3
    MODIFIED = 4
    OTHER = 99


class DispositionId(IntEnum):
    """security_control profile: disposition_id -- the outcome.

    Only the low range is defined here. The upstream enum continues past 10
    (Custom Action, Approved, Restored, Exonerated, ...) but this platform
    produces exactly three outcomes, so encoding unverified values would add
    risk with no benefit.
    """

    UNKNOWN = 0
    ALLOWED = 1
    BLOCKED = 2
    DROPPED = 6


#: activity_id -> caption, per class. OCSF requires activity_name to be the
#: normalized caption of activity_id (and mandates it when activity_id == 99).
ACTIVITY_NAMES: dict[int, dict[int, str]] = {
    ClassUid.DETECTION_FINDING: {
        FindingActivity.CREATE: "Create",
        FindingActivity.UPDATE: "Update",
        FindingActivity.CLOSE: "Close",
    },
    ClassUid.HTTP_ACTIVITY: {
        HttpActivity.UNKNOWN: "Unknown",
        HttpActivity.CONNECT: "Connect",
        HttpActivity.DELETE: "Delete",
        HttpActivity.GET: "Get",
        HttpActivity.HEAD: "Head",
        HttpActivity.OPTIONS: "Options",
        HttpActivity.POST: "Post",
        HttpActivity.PUT: "Put",
        HttpActivity.TRACE: "Trace",
        HttpActivity.PATCH: "Patch",
        HttpActivity.OTHER: "Other",
    },
}

CLASS_NAMES: dict[int, str] = {
    ClassUid.DETECTION_FINDING: "Detection Finding",
    ClassUid.HTTP_ACTIVITY: "HTTP Activity",
}

CATEGORY_OF_CLASS: dict[int, int] = {
    ClassUid.DETECTION_FINDING: Category.FINDINGS,
    ClassUid.HTTP_ACTIVITY: Category.NETWORK_ACTIVITY,
}

CATEGORY_NAMES: dict[int, str] = {
    Category.FINDINGS: "Findings",
    Category.NETWORK_ACTIVITY: "Network Activity",
}

SEVERITY_NAMES: dict[int, str] = {
    Severity.UNKNOWN: "Unknown",
    Severity.INFORMATIONAL: "Informational",
    Severity.LOW: "Low",
    Severity.MEDIUM: "Medium",
    Severity.HIGH: "High",
    Severity.CRITICAL: "Critical",
    Severity.FATAL: "Fatal",
    Severity.OTHER: "Other",
}

ACTION_NAMES: dict[int, str] = {
    ActionId.UNKNOWN: "Unknown",
    ActionId.ALLOWED: "Allowed",
    ActionId.DENIED: "Denied",
    ActionId.OBSERVED: "Observed",
    ActionId.MODIFIED: "Modified",
    ActionId.OTHER: "Other",
}

DISPOSITION_NAMES: dict[int, str] = {
    DispositionId.UNKNOWN: "Unknown",
    DispositionId.ALLOWED: "Allowed",
    DispositionId.BLOCKED: "Blocked",
    DispositionId.DROPPED: "Dropped",
}
