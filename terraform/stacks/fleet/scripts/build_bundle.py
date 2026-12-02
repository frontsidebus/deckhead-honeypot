#!/usr/bin/env python3
"""Build a byte-for-byte reproducible zip of selected repo directories.

Kept identical in behaviour to terraform/stacks/core/scripts/build_bundle.py;
change both together.

The same tree always produces the same bytes, on any machine, because:
  * entries are added in sorted path order,
  * every entry gets the same fixed timestamp,
  * modes are normalised to 0755 (if the owner-executable bit is set) or 0644,
    so a differing umask at checkout does not matter,
  * entries are stored, not deflated, so the zlib build in use cannot change
    the output.

Two ways to call it:

  build_bundle.py --external
      Terraform `external` data source protocol: reads a JSON object
      {"root", "output", "dirs"} on stdin ("dirs" is comma-separated) and
      prints {"sha256", "path", "file_count"} as JSON strings.

  build_bundle.py --root R --output O --dirs a,b [--expect-sha256 H]
      Same build from the command line. With --expect-sha256 it fails unless
      the result has that digest.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import zipfile
from pathlib import Path

EXCLUDED_DIR_NAMES = frozenset({"__pycache__", "tests", ".pytest_cache"})
EXCLUDED_SUFFIXES = (".pyc", ".pyo")
FIXED_TIMESTAMP = (1980, 1, 1, 0, 0, 0)  # the earliest a zip can represent


class BundleError(Exception):
    pass


def collect(root: Path, dirs: list[str]) -> list[tuple[str, Path]]:
    """Return (archive name, source path) for every file to include, sorted."""
    entries: list[tuple[str, Path]] = []
    for rel_dir in dirs:
        pure = Path(rel_dir)
        if pure.is_absolute() or ".." in pure.parts or not pure.parts:
            raise BundleError(f"directory must be a relative path inside the root: {rel_dir!r}")
        top = root / pure
        if top.is_symlink():
            raise BundleError(f"refusing to follow symlinked directory: {top}")
        if not top.exists():
            # Tolerated so a partial checkout still plans; a sensor's first
            # boot fails closed on a bundle that lacks sensor/bootstrap.sh.
            continue
        if not top.is_dir():
            raise BundleError(f"not a directory: {top}")
        for current, dirnames, filenames in os.walk(top, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIR_NAMES)
            for name in filenames:
                path = Path(current) / name
                if name.endswith(EXCLUDED_SUFFIXES):
                    continue
                if path.is_symlink():
                    raise BundleError(f"refusing to bundle a symlink: {path}")
                if not path.is_file():
                    raise BundleError(f"refusing to bundle a special file: {path}")
                entries.append((path.relative_to(root).as_posix(), path))
            for name in dirnames:
                if (Path(current) / name).is_symlink():
                    raise BundleError(f"refusing to follow symlinked directory: {Path(current) / name}")
    entries.sort(key=lambda entry: entry[0])
    names = [name for name, _ in entries]
    if len(set(names)) != len(names):
        raise BundleError("overlapping directories produce duplicate archive entries")
    return entries


def build(root: Path, output: Path, dirs: list[str]) -> tuple[str, int]:
    """Write the zip to `output` atomically. Return (sha256 hex, file count)."""
    root = root.resolve(strict=True)
    entries = collect(root, dirs)

    output.parent.mkdir(parents=True, exist_ok=True)
    # Keeps a .zip suffix so the repo's *.zip ignore rule covers it too.
    tmp = output.with_name(f".{output.stem}.{os.getpid()}.tmp.zip")
    try:
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_STORED) as archive:
            for name, path in entries:
                info = zipfile.ZipInfo(filename=name, date_time=FIXED_TIMESTAMP)
                executable = path.stat().st_mode & stat.S_IXUSR
                info.external_attr = (stat.S_IFREG | (0o755 if executable else 0o644)) << 16
                info.create_system = 3  # unix, so the mode bits are honoured
                info.compress_type = zipfile.ZIP_STORED
                archive.writestr(info, path.read_bytes())
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        os.replace(tmp, output)
    finally:
        if tmp.exists():
            tmp.unlink()
    return digest, len(entries)


def split_dirs(value: str) -> list[str]:
    dirs = [part.strip() for part in value.split(",") if part.strip()]
    if not dirs:
        raise BundleError("no directories given")
    return dirs


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--external", action="store_true", help="Terraform external data source protocol")
    parser.add_argument("--root")
    parser.add_argument("--output")
    parser.add_argument("--dirs", help="comma-separated directories, relative to --root")
    parser.add_argument("--expect-sha256")
    args = parser.parse_args(argv)

    try:
        if args.external:
            query = json.load(sys.stdin)
            digest, count = build(Path(query["root"]), Path(query["output"]), split_dirs(query["dirs"]))
            json.dump({"sha256": digest, "path": str(query["output"]), "file_count": str(count)}, sys.stdout)
            return 0

        if not (args.root and args.output and args.dirs):
            parser.error("--root, --output and --dirs are required without --external")
        digest, count = build(Path(args.root), Path(args.output), split_dirs(args.dirs))
        if args.expect_sha256 and digest != args.expect_sha256:
            raise BundleError(
                f"bundle sha256 is {digest}, but the plan recorded {args.expect_sha256}: "
                "the bundled directories changed between plan and apply"
            )
        print(f"{digest}  {args.output}  ({count} files)")
        return 0
    except (BundleError, OSError, KeyError, json.JSONDecodeError) as exc:
        print(f"build_bundle: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
