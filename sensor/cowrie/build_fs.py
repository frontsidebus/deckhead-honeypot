"""Add rendered files to Cowrie's filesystem pickle.

Runs inside the pinned cowrie image (bootstrap.sh starts it with no network
and no capabilities), so the pickle is only ever loaded by the interpreter
that will serve it. Cowrie 3 keeps file contents inside the pickle, and only
paths present there are visible in the emulated shell.

    python3 build_fs.py <base fs.pickle> <honeyfs dir> <output fs.pickle>

Every regular file under <honeyfs dir> is placed at the same path in the
emulated filesystem, replacing an existing file or creating it (and its
parent directories).
"""

import os
import pickle
import sys

A_NAME, A_TYPE, A_UID, A_GID, A_SIZE, A_MODE, A_CTIME, A_CONTENTS, A_TARGET, A_REALFILE = range(10)
T_DIR, T_FILE = 1, 2
# Fixed mtime (2026-10-01 UTC) so listings look lived-in and builds repeat.
MTIME = 1790812800
OWNERS = {"home/deploy": (1001, 1001)}


def owner_for(relpath):
    for prefix, ids in OWNERS.items():
        if relpath == prefix or relpath.startswith(prefix + "/"):
            return ids
    return (0, 0)


def child(node, name):
    for entry in node[A_CONTENTS]:
        if entry[A_NAME] == name:
            return entry
    return None


def ensure_dir(root, parts):
    node = root
    walked = []
    for part in parts:
        walked.append(part)
        nxt = child(node, part)
        if nxt is None:
            uid, gid = owner_for("/".join(walked))
            nxt = [part, T_DIR, uid, gid, 4096, 0o40755, MTIME, [], None, None]
            node[A_CONTENTS].append(nxt)
        elif nxt[A_TYPE] != T_DIR:
            raise SystemExit("not a directory in pickle: /" + "/".join(walked))
        node = nxt
    return node


def main(base, honeyfs, out):
    with open(base, "rb") as handle:
        tree = pickle.load(handle)

    added = 0
    for current, dirs, files in os.walk(honeyfs):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(current, name)
            rel = os.path.relpath(path, honeyfs).replace(os.sep, "/")
            with open(path, "rb") as handle:
                data = handle.read()
            parent = ensure_dir(tree, rel.split("/")[:-1])
            uid, gid = owner_for(rel)
            entry = [name, T_FILE, uid, gid, len(data), 0o100644, MTIME, data, None, None]
            existing = child(parent, name)
            if existing is None:
                parent[A_CONTENTS].append(entry)
            else:
                existing[:] = entry
            added += 1

    with open(out, "wb") as handle:
        pickle.dump(tree, handle, protocol=2)
    print("build_fs: %d files written into %s" % (added, out))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3])
