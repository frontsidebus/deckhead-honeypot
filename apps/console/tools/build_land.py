#!/usr/bin/env python3
"""Build static/js/geo/land.js, the world outline behind the console's traffic map.

Input is Natural Earth 1:110m (public domain, https://www.naturalearthdata.com/about/terms-of-use/),
fetched by hand from the official natural-earth-vector repository:

    curl -fLO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_land.geojson
    curl -fLO https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_admin_0_boundary_lines_land.geojson
    python3 -I apps/console/tools/build_land.py ne_110m_land.geojson ne_110m_admin_0_boundary_lines_land.geojson \
        > apps/console/app/static/js/geo/land.js

The script refuses input whose sha256 differs from the pins below, so the committed module can be
reproduced byte for byte. To take a newer Natural Earth release, review it and update the pins.

What it does: drops Antarctica (nothing connects from there and it would cost a fifth of the map's
height), simplifies each line with Douglas-Peucker, snaps to 1/SCALE of a degree and delta-encodes.
Output is longitude/latitude, not projected: the browser projects it (js/geo/mapmath.js).
Standard library only; nothing is fetched at run time.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

BASE = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/"
PINS = {
    "ne_110m_land.geojson": "9e0729ee253ca7d7a5c4ae9395fb1902264c5377c52e224d13dd85010e2835d9",
    "ne_110m_admin_0_boundary_lines_land.geojson": "d42479fd79552cca4eec7f85fcdca717a790d29ff06be7676f1af0568c6d3f7c",
}
SCALE = 20  # integer units per degree: 0.05 degrees, about 5 km, a seventh of a pixel on a 1000-unit-wide map
TOLERANCE = 0.04  # degrees, Douglas-Peucker
SOUTH_LIMIT = -60.0  # lines wholly south of this are left out (Antarctica)
MIN_RING = 4  # points; smaller rings are specks at this scale


def _simplify(pts: list[tuple[float, float]], tol: float) -> list[tuple[float, float]]:
    """Douglas-Peucker without recursion. The first and last points are always kept."""
    if len(pts) < 3:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    while stack:
        a, b = stack.pop()
        (ax, ay), (bx, by) = pts[a], pts[b]
        dx, dy = bx - ax, by - ay
        norm = (dx * dx + dy * dy) ** 0.5
        worst, at = 0.0, -1
        for i in range(a + 1, b):
            px, py = pts[i]
            d = abs(dy * (px - ax) - dx * (py - ay)) / norm if norm else ((px - ax) ** 2 + (py - ay) ** 2) ** 0.5
            if d > worst:
                worst, at = d, i
        if worst > tol:
            keep[at] = True
            stack += [(a, at), (at, b)]
    return [p for p, k in zip(pts, keep) if k]


def _encode(pts: list[tuple[float, float]], closed: bool) -> list[int] | None:
    """[x0, y0, dx1, dy1, ...] in 1/SCALE degrees; None when too little is left to draw."""
    if closed and pts[0] == pts[-1]:
        pts = pts[:-1]
    if closed:
        # simplify the ring as an open line from its first point back to itself, so that point survives
        pts = _simplify(pts + [pts[0]], TOLERANCE)[:-1]
    else:
        pts = _simplify(pts, TOLERANCE)
    snapped: list[tuple[int, int]] = []
    for lon, lat in pts:
        q = (round(lon * SCALE), round(lat * SCALE))
        if not snapped or snapped[-1] != q:
            snapped.append(q)
    if closed and len(snapped) > 1 and snapped[0] == snapped[-1]:
        snapped.pop()
    if len(snapped) < (MIN_RING if closed else 2):
        return None
    out = [snapped[0][0], snapped[0][1]]
    for (ax, ay), (bx, by) in zip(snapped, snapped[1:]):
        out += [bx - ax, by - ay]
    return out


def _lines(path: Path, kinds: tuple[str, str]) -> list[list[tuple[float, float]]]:
    single, multi = kinds
    out = []
    for feature in json.loads(path.read_text(encoding="utf-8"))["features"]:
        geom = feature["geometry"]
        if geom["type"] == single:
            parts = [geom["coordinates"]]
        elif geom["type"] == multi:
            parts = geom["coordinates"]
        else:
            raise SystemExit(f"{path.name}: unexpected geometry {geom['type']}")
        for part in parts:
            # a polygon is a list of rings; a line string is already a list of points
            for line in part if single == "Polygon" else [part]:
                pts = [(float(p[0]), float(p[1])) for p in line]
                if max(lat for _, lat in pts) >= SOUTH_LIMIT:
                    out.append(pts)
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    land_path, borders_path = Path(argv[1]), Path(argv[2])
    digests = {}
    for path, name in ((land_path, "ne_110m_land.geojson"), (borders_path, "ne_110m_admin_0_boundary_lines_land.geojson")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != PINS[name]:
            print(f"{path}: sha256 {digest} does not match the pin for {name}", file=sys.stderr)
            return 1
        digests[name] = digest
    land = [e for e in (_encode(r, True) for r in _lines(land_path, ("Polygon", "MultiPolygon"))) if e]
    borders = [e for e in (_encode(r, False) for r in _lines(borders_path, ("LineString", "MultiLineString"))) if e]
    land.sort(key=len, reverse=True)
    borders.sort(key=len, reverse=True)
    dump = lambda rows: "[\n" + ",\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n]"  # noqa: E731
    points = sum(len(r) // 2 for r in land), sum(len(r) // 2 for r in borders)
    sys.stdout.write(
        "/* World land outline and land borders for the traffic map. GENERATED by apps/console/tools/build_land.py: do not edit.\n"
        "   Source: Natural Earth 1:110m, public domain (naturalearthdata.com), from the natural-earth-vector repository:\n"
        + "".join(f"     {BASE}{name}\n       sha256 {digest}\n" for name, digest in digests.items())
        + f"   Antarctica is left out. Each line is [lon0, lat0, dlon1, dlat1, ...] in 1/{SCALE} of a degree; land rings are closed.\n"
        f"   {len(land)} land rings ({points[0]} points), {len(borders)} border lines ({points[1]} points). */\n\n"
        f"export const SCALE = {SCALE};\n\n"
        f"export const LAND = {dump(land)};\n\n"
        f"export const BORDERS = {dump(borders)};\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
