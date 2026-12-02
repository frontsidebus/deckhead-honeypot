"""Offline address -> country and network, from two DB-IP Lite MMDB files on a read-only mount.

`mgmt/deploy.sh` fetches and verifies the files; this process never downloads anything. A file
that is missing, unreadable or not a DB-IP Lite database of the expected kind disables what depends
on it and nothing else: `open_geo` never raises, and the map endpoint says in plain words why it
has no nodes.

DB-IP Lite is CC BY 4.0 and asks for a visible link back to db-ip.com wherever its results are
shown. `Geo.info()` carries that attribution to the UI; do not drop it from the response.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from . import config
from .mmdb import MmdbError, Reader

log = logging.getLogger("console.geo")

ATTRIBUTION = {"name": "DB-IP Lite", "attribution": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}

# Never looked up and always "unlocated": private, loopback, link-local, CGNAT, documentation,
# benchmarking, multicast and reserved space. No database has anything true to say about these.
UNROUTABLE: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
        "224.0.0.0/4", "240.0.0.0/4",
        "::/127", "64:ff9b:1::/48", "100::/64", "2001:2::/48", "2001:db8::/32", "3fff::/20", "fc00::/7",
        "fe80::/10", "ff00::/8",
    )
)  # fmt: skip

_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")


@dataclass(frozen=True)
class Place:
    """What the databases say about one address. All three can be missing."""

    country: str | None = None  # ISO 3166-1 alpha-2, upper case
    asn: int | None = None
    org: str = ""  # third-party text: shown as text, clipped, never parsed


NOWHERE = Place()


def clean_org(v: Any) -> str:
    """An AS organisation name as bounded, single-line text."""
    if not isinstance(v, str):
        return ""
    return _CONTROL_RE.sub(" ", v).strip()[: config.GEO_ORG_MAX_CHARS]


def _load(path: Path, kind: str) -> tuple[Reader | None, str | None]:
    """(reader, None) or (None, why not). `kind` is the word the database type must contain."""
    try:
        reader = Reader.open(path)
    except FileNotFoundError:
        return None, "is not installed"
    except (OSError, MmdbError) as e:
        log.warning("geo: cannot read the %s database: %s", kind, type(e).__name__)
        return None, "could not be read"
    # The attribution, and the record layout read below, are DB-IP Lite's: refuse anything else.
    if not re.match(rf"^DBIP-{kind}-Lite\b", reader.database_type, flags=re.I):
        log.warning("geo: the %s database is not a DB-IP %s Lite file", kind, kind)
        return None, "is not a DB-IP Lite database of the expected kind"
    return reader, None


class Geo:
    def __init__(self, country: Reader | None, asn: Reader | None, problems: Iterable[str] = (),
                 unroutable: Iterable[ipaddress.IPv4Network | ipaddress.IPv6Network] = UNROUTABLE) -> None:  # fmt: skip
        self._country, self._asn = country, asn
        self.problems = tuple(problems)
        self._unroutable = tuple(unroutable)
        self.lookup = lru_cache(maxsize=config.GEO_CACHE_ENTRIES)(self._lookup)

    @property
    def available(self) -> bool:
        """Can addresses be placed in a country? Without that there is no map."""
        return self._country is not None

    @property
    def message(self) -> str | None:
        return "; ".join(self.problems) or None

    def info(self) -> dict[str, str] | None:
        """The `geo_db` object of the API, attribution included; None when there is no country database."""
        if self._country is None:
            return None
        return {"name": ATTRIBUTION["name"], "build": time.strftime("%Y-%m", time.gmtime(self._country.build_epoch)),
                "attribution": ATTRIBUTION["attribution"], "url": ATTRIBUTION["url"]}  # fmt: skip

    def _lookup(self, address: str) -> Place:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return NOWHERE
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if any(ip.version == n.version and ip in n for n in self._unroutable):
            return NOWHERE
        text = str(ip)
        country: str | None = None
        asn: int | None = None
        org = ""
        if self._country is not None:
            rec = self._country.get(text)
            code = rec.get("country") if isinstance(rec, dict) else None
            code = code.get("iso_code") if isinstance(code, dict) else None
            if isinstance(code, str) and _COUNTRY_RE.match(code):
                country = code
        if self._asn is not None:
            rec = self._asn.get(text)
            if isinstance(rec, dict):
                n = rec.get("autonomous_system_number")
                if isinstance(n, int) and not isinstance(n, bool) and 0 < n < 2**32:
                    asn, org = n, clean_org(rec.get("autonomous_system_organization"))
        return Place(country, asn, org)


def open_geo(country_db: Path, asn_db: Path) -> Geo:
    """Open both databases once. Never raises: what is missing is described in `Geo.problems`."""
    country, why_c = _load(country_db, "Country")
    asn, why_a = _load(asn_db, "ASN")
    problems = []
    if why_c:
        problems.append(f"the country database {why_c} ({country_db.name}): the map has no data until the next deploy installs it")
    if why_a:
        problems.append(f"the network (ASN) database {why_a} ({asn_db.name}): networks are not shown")
    for p in problems:
        log.warning("geo: %s", p)
    return Geo(country, asn, problems)
