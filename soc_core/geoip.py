"""Where an address is, when that can be answered honestly.

Three rules, in order of how often they get broken:

**Never plot an address you cannot locate.** The classic failure is
geolocating a private or documentation address to 0,0 and drawing a marker in
the Gulf of Guinea -- "Null Island". Every lab event in this project uses RFC
5737 documentation addresses, so a naive map would put the entire lab range
there. Those ranges resolve to a named *scope* here, never to coordinates.

**Country level, because that is what the data supports.** GeoLite2's
city-level accuracy is poor and its coordinates are frequently the centroid
of a country or a region. Drawing arcs between precise points implies a
precision the data does not have, which is why the dashboard draws
one dot per country, in the middle of it, and says so.

**Offline, always.** No lookup service is queried. Sending observed attacker
addresses to a third party is a privacy decision nobody asked for, and a
dashboard that needs the internet to render is a dashboard that breaks.

The GeoLite2 database is optional and not redistributed -- it is MaxMind's,
under their licence, and you download it yourself. Without it, every public
address resolves to `unknown` and the map renders an honest empty state
rather than invented dots.
"""
from __future__ import annotations

import ipaddress
import os
import threading
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Iterable, Optional

#: Where to find a GeoLite2 Country or City .mmdb, if you have one.
GEOIP_DB_ENV = "SOC_GEOIP_DB"


@dataclass(frozen=True)
class Location:
    """What we are willing to say about an address."""

    #: ISO 3166-1 alpha-2, or a scope name like "private" / "documentation".
    country_code: str
    country_name: str
    #: True when this is a real geographic answer rather than a scope label.
    mappable: bool


#: Special-purpose ranges, from the IANA registries. Small, exact, and the
#: reason the lab range never lands in the ocean.
_SPECIAL = (
    ("0.0.0.0/8", "this-network", "This network"),
    ("10.0.0.0/8", "private", "Private network"),
    ("100.64.0.0/10", "cgnat", "Carrier-grade NAT"),
    ("127.0.0.0/8", "loopback", "Loopback"),
    ("169.254.0.0/16", "link-local", "Link-local"),
    ("172.16.0.0/12", "private", "Private network"),
    ("192.0.0.0/24", "ietf", "IETF protocol assignments"),
    ("192.0.2.0/24", "documentation", "Documentation (TEST-NET-1)"),
    ("192.168.0.0/16", "private", "Private network"),
    ("198.18.0.0/15", "benchmark", "Benchmark testing"),
    ("198.51.100.0/24", "documentation", "Documentation (TEST-NET-2)"),
    ("203.0.113.0/24", "documentation", "Documentation (TEST-NET-3)"),
    ("224.0.0.0/4", "multicast", "Multicast"),
    ("240.0.0.0/4", "reserved", "Reserved"),
    ("255.255.255.255/32", "broadcast", "Broadcast"),
    ("::/128", "this-network", "This network"),
    ("::1/128", "loopback", "Loopback"),
    ("fc00::/7", "private", "Unique local address"),
    ("fe80::/10", "link-local", "Link-local"),
    ("ff00::/8", "multicast", "Multicast"),
    ("2001:db8::/32", "documentation", "Documentation"),
)

_SPECIAL_NETWORKS = tuple(
    (ipaddress.ip_network(cidr), code, name) for cidr, code, name in _SPECIAL
)

UNKNOWN = Location("unknown", "Unknown", mappable=False)

#: One name per scope code, where several ranges share a code.
_SCOPE_NAMES = {
    "unknown": "Country not known",
    **{code: name.split(" (")[0] for _, code, name in reversed(_SPECIAL)},
}


class _Reader:
    """Lazily opened GeoLite2 reader, or a null object.

    The import is deferred and optional: `geoip2` is not a dependency of this
    project, and the whole module has to work without it.
    """

    def __init__(self) -> None:
        self._reader = None
        self._tried = False
        self._lock = threading.Lock()
        self.path: Optional[str] = None
        self.error: Optional[str] = None

    def _open(self):
        # Locked: the dashboard serves on several threads, and one arriving
        # while another was still opening the file got None, which `locate`
        # then cached as "unknown" for good.
        with self._lock:
            if not self._tried:
                self._load()
                self._tried = True
            return self._reader

    def _load(self) -> None:
        path = os.environ.get(GEOIP_DB_ENV)
        if not path:
            self.error = f"{GEOIP_DB_ENV} is not set"
            return
        if not os.path.exists(path):
            self.error = f"{path} does not exist"
            return
        try:
            import geoip2.database  # noqa: PLC0415
        except ImportError:
            self.error = "geoip2 is not installed (pip install geoip2)"
            return
        try:
            reader = geoip2.database.Reader(path)
            kind = reader.metadata().database_type
            # geoip2 refuses a lookup of the wrong kind on every address,
            # which looked like a loaded database that knows no country.
            lookup = (reader.country if "Country" in kind
                      else reader.city if "City" in kind else None)
            if lookup is None:
                reader.close()
                self.error = f"{path} is a {kind} database, not Country or City"
                return
            self._reader = lookup
            self.path = path
        except Exception as exc:  # noqa: BLE001 - a bad file must not be fatal
            self.error = f"could not open {path}: {exc}"
            self._reader = None

    def country(self, address: str) -> Optional[Location]:
        lookup = self._open()
        if lookup is None:
            return None
        try:
            response = lookup(address)
        except Exception:  # noqa: BLE001 - AddressNotFound and friends
            return None
        code = (response.country.iso_code or "").upper()
        if not code:
            return None
        return Location(code, response.country.name or code, mappable=True)

    def reset(self) -> None:
        self._reader = None
        self._tried = False
        self.error = None
        self.path = None


_READER = _Reader()


def available() -> bool:
    """Whether real geolocation is possible right now."""
    return _READER._open() is not None


def status() -> str:
    """One line for the dashboard, so an empty map explains itself."""
    if available():
        return f"GeoLite2 loaded from {_READER.path}"
    return f"no geo database: {_READER.error}"


@lru_cache(maxsize=65536)
def locate(address: Optional[str]) -> Location:
    """Locate one address, or say honestly that we cannot.

    Special-purpose ranges are answered from the table above and never
    reach the database -- the lab's documentation addresses have no location
    and must not be given one.
    """
    if not address:
        return UNKNOWN
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return UNKNOWN

    # ::ffff:10.0.0.1 is 10.0.0.1, as a dual-stack socket writes it.
    parsed = getattr(parsed, "ipv4_mapped", None) or parsed

    for network, code, name in _SPECIAL_NETWORKS:
        if parsed.version == network.version and parsed in network:
            return Location(code, name, mappable=False)

    located = _READER.country(str(parsed))
    return located or UNKNOWN


def place_name(address: Optional[str]) -> str:
    """The country or scope of one address, for a sentence or a label."""
    place = locate(address)
    return "Country unknown" if place == UNKNOWN else place.country_name


def group_of(address: Optional[str]) -> Location:
    """What the map counts an address under. Its country, or else its kind,
    and the three documentation ranges are one kind."""
    if address is None:
        return Location("no-address", "No address recorded", mappable=False)
    place = locate(address)
    if place.mappable:
        return place
    return Location(place.country_code, _SCOPE_NAMES[place.country_code], mappable=False)


def by_country(totals: Iterable[tuple[Optional[str], int, int, int]]) -> dict[str, Any]:
    """Add up (address, events, alerts, high alerts) rows per country, for the
    map.

    Addresses with no country are grouped by scope and returned beside the
    countries, never dropped: the two lists add up to everything passed in.
    """
    countries: dict[str, dict[str, Any]] = {}
    scopes: dict[str, dict[str, Any]] = {}
    for address, events, alerts, high in totals:
        place = group_of(address)
        entry = (countries if place.mappable else scopes).setdefault(
            place.country_code, {"code": place.country_code, "name": place.country_name,
                                 "events": 0, "alerts": 0, "high": 0})
        entry["events"] += events
        entry["alerts"] += alerts
        entry["high"] += high

    def busiest(group: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
        return sorted(group.values(), key=lambda e: (-e["alerts"], -e["events"], e["code"]))

    return {
        "available": available(),
        "status": status(),
        "countries": busiest(countries),
        "scopes": busiest(scopes),
    }


def reset() -> None:
    """Forget the reader and the cache. For tests, and for reconfiguring."""
    _READER.reset()
    locate.cache_clear()
