"""A minimal reader for MaxMind DB (MMDB) files, format 2.0, standard library only.

Why not the `maxminddb` package: it ships no pure-Python wheel, only per-platform wheels with a C
extension (the image installs with `--only-binary=:all:`), and the console needs one call from it.
The format is small and public (https://maxmind.github.io/MaxMind-DB/); this file implements the
read side of it and was checked against `maxminddb` on both DB-IP Lite databases (README, "Traffic
map"). The file is read into memory once and never written; a damaged file raises `MmdbError` when
it is opened or yields "not found" for a lookup, it cannot make a lookup loop or recurse without
bound.
"""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path
from typing import Any

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
MAX_FILE_BYTES = 128 * 1024 * 1024  # both DB-IP Lite files together are under 20 MB
MAX_DEPTH = 16  # nesting of maps and arrays in one record
_SEPARATOR = 16  # zero bytes between the search tree and the data section


class MmdbError(ValueError):
    pass


class Reader:
    def __init__(self, data: bytes) -> None:
        self._buf = data
        at = data.rfind(METADATA_MARKER, max(0, len(data) - 128 * 1024))
        if at < 0:
            raise MmdbError("not a MaxMind DB file (no metadata marker)")
        try:
            meta, _ = self._decode(at + len(METADATA_MARKER), at + len(METADATA_MARKER), 0)
        except (IndexError, struct.error, UnicodeDecodeError, RecursionError):
            raise MmdbError("unreadable metadata") from None
        if not isinstance(meta, dict):
            raise MmdbError("unreadable metadata")
        self.metadata: dict[str, Any] = meta
        nodes, size, version = meta.get("node_count"), meta.get("record_size"), meta.get("ip_version")
        if not isinstance(nodes, int) or size not in (24, 28, 32) or version not in (4, 6) or meta.get("binary_format_major_version") != 2:
            raise MmdbError("unsupported MaxMind DB layout")
        self._nodes, self._size, self._bits = nodes, size, 32 if version == 4 else 128
        self._node_bytes = size // 4
        self._tree_bytes = nodes * self._node_bytes
        self._data_start = self._tree_bytes + _SEPARATOR
        if nodes < 1 or self._data_start > at:
            raise MmdbError("search tree is larger than the file")
        # An IPv4 address in an IPv6 tree lives under ::/96: walk those 96 zero bits once.
        self._v4_start = 0
        if self._bits == 128:
            node = 0
            for _ in range(96):
                if node >= nodes:
                    break
                node = self._record(node, 0)
            self._v4_start = node

    @classmethod
    def open(cls, path: Path) -> "Reader":
        with open(path, "rb") as f:
            data = f.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise MmdbError("file is larger than the reader accepts")
        return cls(data)

    @property
    def database_type(self) -> str:
        v = self.metadata.get("database_type")
        return v if isinstance(v, str) else ""

    @property
    def build_epoch(self) -> int:
        v = self.metadata.get("build_epoch")
        return v if isinstance(v, int) else 0

    def _record(self, node: int, bit: int) -> int:
        b, o = self._buf, node * self._node_bytes
        if self._size == 24:
            o += 3 * bit
            return int.from_bytes(b[o : o + 3], "big")
        if self._size == 28:
            if bit == 0:
                return ((b[o + 3] & 0xF0) << 20) | int.from_bytes(b[o : o + 3], "big")
            return ((b[o + 3] & 0x0F) << 24) | int.from_bytes(b[o + 4 : o + 7], "big")
        o += 4 * bit
        return int.from_bytes(b[o : o + 4], "big")

    def get(self, address: str) -> Any:
        """The record for an address, or None. Raises ValueError for text that is not an address."""
        ip = ipaddress.ip_address(address)
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if ip.version == 6 and self._bits == 32:
            return None
        value, nbits = int(ip), ip.max_prefixlen
        node = self._v4_start if (ip.version == 4 and self._bits == 128) else 0
        nodes = self._nodes
        for i in range(nbits - 1, -1, -1):
            if node >= nodes:
                break
            node = self._record(node, (value >> i) & 1)
        if node <= nodes:  # == nodes: no data for this address; < nodes: the tree is deeper than an address
            return None
        try:
            at = node - nodes + self._tree_bytes  # = data section start + (record - node_count - 16)
            if not self._data_start <= at < len(self._buf):
                return None
            return self._decode(at, self._data_start, 0)[0]
        except (IndexError, struct.error, UnicodeDecodeError, RecursionError):
            return None

    def _decode(self, at: int, base: int, depth: int) -> tuple[Any, int]:
        """(value, offset after it). `base` is what pointers are relative to."""
        if depth > MAX_DEPTH:
            raise RecursionError
        b = self._buf
        ctrl = b[at]
        at += 1
        kind = ctrl >> 5
        if kind == 1:  # pointer
            psize = (ctrl >> 3) & 3
            if len(b) < at + psize + 1:
                raise IndexError
            raw = int.from_bytes(b[at : at + psize + 1], "big")
            target = raw if psize == 3 else (((ctrl & 7) << (8 * (psize + 1))) | raw) + (0, 2048, 526336)[psize]
            return self._decode(base + target, base, depth + 1)[0], at + psize + 1
        if kind == 0:  # extended type
            kind = 7 + b[at]
            at += 1
        size = ctrl & 0x1F
        if size == 29:
            size, at = 29 + b[at], at + 1
        elif size == 30:
            size, at = 285 + int.from_bytes(b[at : at + 2], "big"), at + 2
        elif size == 31:
            size, at = 65821 + int.from_bytes(b[at : at + 3], "big"), at + 3
        if kind == 7:  # map
            out: dict[str, Any] = {}
            for _ in range(size):
                key, at = self._decode(at, base, depth + 1)
                value, at = self._decode(at, base, depth + 1)
                out[str(key)] = value
            return out, at
        if kind == 11:  # array
            items = []
            for _ in range(size):
                value, at = self._decode(at, base, depth + 1)
                items.append(value)
            return items, at
        if kind == 14:  # boolean: the size is the value
            return bool(size), at
        end = at + size
        if end > len(b):
            raise IndexError
        chunk = b[at:end]
        if kind == 2:
            return chunk.decode("utf-8"), end
        if kind in (5, 6, 9, 10):  # unsigned integers of up to 2, 4, 8, 16 bytes
            return int.from_bytes(chunk, "big"), end
        if kind == 8:
            return int.from_bytes(chunk, "big", signed=size == 4), end
        if kind == 3:
            return struct.unpack(">d", chunk)[0], end
        if kind == 15:
            return struct.unpack(">f", chunk)[0], end
        if kind == 4:
            return bytes(chunk), end
        raise IndexError  # data cache container, end marker, unknown: not valid inside a record
