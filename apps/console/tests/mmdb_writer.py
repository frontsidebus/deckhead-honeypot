"""A tiny MaxMind DB writer for tests: networks -> records, as an IPv6 tree with 24-bit records.

It writes the subset of the format the DB-IP Lite files use (maps, strings, unsigned integers,
booleans, arrays, doubles, and pointers for repeated strings, as real writers emit them). Fixtures
built with it use documentation ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24,
2001:db8::/32) and the AS numbers reserved for documentation (64496-64511), plus one real hosting
AS number (no address of that network) so the `hosting` flag has something to match.
"""

from __future__ import annotations

import ipaddress
import struct
from typing import Any

MARKER = b"\xab\xcd\xefMaxMind.com"


class Uint:
    """An unsigned integer of a stated width (16, 32 or 64 bits); plain ints get the narrowest that fits.
    libmaxminddb insists on the exact types of the metadata fields."""

    def __init__(self, bits: int, value: int) -> None:
        self.kind, self.value = {16: 5, 32: 6, 64: 9}[bits], value


class _Data:
    """The data section. Strings of three or more bytes are written once and pointed at afterwards."""

    def __init__(self, pointers: bool = True) -> None:
        self.buf = bytearray()
        self.pointers = pointers
        self._strings: dict[str, int] = {}

    @staticmethod
    def _head(kind: int, size: int) -> bytes:
        ext = bytes([kind - 7]) if kind > 7 else b""
        top = (kind << 5) if kind <= 7 else 0
        if size < 29:
            return bytes([top | size]) + ext
        if size < 285:
            return bytes([top | 29]) + ext + bytes([size - 29])
        return bytes([top | 30]) + ext + (size - 285).to_bytes(2, "big")

    def encode(self, v: Any, base: int | None = None) -> bytes:
        """`base`: where the returned bytes will sit in the data section (enables string pointers)."""
        if isinstance(v, bool):
            return self._head(14, int(v))
        if isinstance(v, str):
            raw = v.encode()
            at = self._strings.get(v)
            if self.pointers and at is not None:
                if at < 2048:
                    return bytes([0x20 | (at >> 8), at & 0xFF])
                at -= 2048
                return bytes([0x28 | (at >> 16)]) + (at & 0xFFFF).to_bytes(2, "big")
            if base is not None and len(raw) >= 3:
                self._strings[v] = base
            return self._head(2, len(raw)) + raw
        if isinstance(v, Uint):
            raw = v.value.to_bytes((v.value.bit_length() + 7) // 8, "big")
            return self._head(v.kind, len(raw)) + raw
        if isinstance(v, int):
            raw = v.to_bytes((v.bit_length() + 7) // 8, "big")
            return self._head(5 if len(raw) <= 2 else 6 if len(raw) <= 4 else 9, len(raw)) + raw
        if isinstance(v, float):
            return self._head(3, 8) + struct.pack(">d", v)
        if isinstance(v, dict):
            out = bytearray(self._head(7, len(v)))
            for k, x in v.items():
                out += self.encode(str(k), None if base is None else base + len(out))
                out += self.encode(x, None if base is None else base + len(out))
            return bytes(out)
        if isinstance(v, (list, tuple)):
            out = bytearray(self._head(11, len(v)))
            for x in v:
                out += self.encode(x, None if base is None else base + len(out))
            return bytes(out)
        raise TypeError(type(v).__name__)

    def add(self, record: Any) -> int:
        at = len(self.buf)
        self.buf += self.encode(record, at)
        return at


def build(networks: dict[str, Any], database_type: str, build_epoch: int = 1_793_500_000, pointers: bool = True,
          record_size: int = 24) -> bytes:  # fmt: skip
    """An MMDB file as bytes. IPv4 networks are placed under ::/96, as in an IPv6 database."""
    data = _Data(pointers)
    root: list[Any] = [None, None]  # a node is [left, right]; a child is None, a node or ("data", offset)
    for cidr, record in networks.items():
        net = ipaddress.ip_network(cidr)
        value, length = int(net.network_address), net.prefixlen
        if net.version == 4:
            length += 96
        leaf = ("data", data.add(record))
        node = root
        for i in range(length):
            bit = (value >> (127 - i)) & 1
            if i == length - 1:
                node[bit] = leaf
            else:
                if not isinstance(node[bit], list):
                    node[bit] = [None, None]
                node = node[bit]
    order: list[list[Any]] = []
    queue = [root]
    while queue:
        node = queue.pop(0)
        node.append(len(order))  # its number, in the third slot
        order.append(node)
        queue += [c for c in node[:2] if isinstance(c, list)]
    count = len(order)
    tree = bytearray()
    for node in order:
        left, right = (count if c is None else c[2] if isinstance(c, list) else count + 16 + c[1] for c in node[:2])
        if record_size == 24:
            tree += left.to_bytes(3, "big") + right.to_bytes(3, "big")
        elif record_size == 28:
            tree += (left & 0xFFFFFF).to_bytes(3, "big") + bytes([((left >> 24) << 4) | (right >> 24)]) + (right & 0xFFFFFF).to_bytes(3, "big")
        else:
            tree += left.to_bytes(4, "big") + right.to_bytes(4, "big")
    meta = {"binary_format_major_version": Uint(16, 2), "binary_format_minor_version": Uint(16, 0),
            "build_epoch": Uint(64, build_epoch), "database_type": database_type, "description": {"en": "test fixture"},
            "ip_version": Uint(16, 6), "languages": ["en"], "node_count": Uint(32, count), "record_size": Uint(16, record_size)}  # fmt: skip
    return bytes(tree) + bytes(16) + bytes(data.buf) + MARKER + _Data(False).encode(meta)


def country(code: str, name: str = "") -> dict[str, Any]:
    """A record shaped like DB-IP Country Lite's."""
    return {"continent": {"code": "XX", "geoname_id": 1, "names": {"en": "Somewhere"}},
            "country": {"geoname_id": 2, "is_in_european_union": False, "iso_code": code, "names": {"en": name or code}}}  # fmt: skip


def asn(number: int, org: str) -> dict[str, Any]:
    """A record shaped like DB-IP ASN Lite's."""
    return {"autonomous_system_number": number, "autonomous_system_organization": org}
