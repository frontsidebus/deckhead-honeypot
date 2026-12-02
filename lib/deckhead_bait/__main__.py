"""Small CLI for shell consumers (sensor bootstrap, ad-hoc lookups).

    BAIT_SEED=... python3 -m deckhead_bait token <sensor_id> <placement>
    BAIT_SEED=... python3 -m deckhead_bait manifest <sensor_id>
    BAIT_SEED=... python3 -m deckhead_bait resolve <sensor_id>[,<sensor_id>...] < text

The seed is read from the environment so it never appears in argv.
"""

from __future__ import annotations

import json
import os
import sys

from . import PLACEMENTS, manifest, resolve, token


def main(argv: list[str]) -> int:
    seed = os.environ.get("BAIT_SEED", "")
    if not seed:
        print("BAIT_SEED is not set", file=sys.stderr)
        return 2
    if len(argv) == 3 and argv[0] == "token":
        if argv[2] not in PLACEMENTS:
            print(f"unknown placement: {argv[2]}", file=sys.stderr)
            return 2
        print(token(seed, argv[1], argv[2]))
        return 0
    if len(argv) == 2 and argv[0] == "manifest":
        json.dump(manifest(seed, argv[1]), sys.stdout, indent=2, sort_keys=True)
        print()
        return 0
    if len(argv) == 2 and argv[0] == "resolve":
        for sensor_id, placement in resolve(seed, argv[1].split(","), sys.stdin.read()):
            print(f"{sensor_id}\t{placement}")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
