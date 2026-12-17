#!/usr/bin/env python3
"""Rehash the pinned RC19 producer inputs without staging, signing or activating."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys


def parse_bindings(lines):
    seen_roles, seen_paths = set(), set()
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        role, relative, size, sha, config = line.rstrip("\n").split("\t")
        path = PurePosixPath(relative)
        if (not re.fullmatch(r"[a-z0-9][a-z0-9.-]*", role) or role in seen_roles or relative in seen_paths
                or path.is_absolute() or ".." in path.parts or str(path) != relative
                or not re.fullmatch(r"[a-zA-Z0-9_./-]+", relative)
                or not size.isdecimal() or int(size) < 1 or not re.fullmatch(r"[a-f0-9]{64}", sha)
                or not re.fullmatch(r"-|sha256:[a-f0-9]{64}", config)):
            raise ValueError(f"invalid or ambiguous binding for {role}")
        seen_roles.add(role)
        seen_paths.add(relative)
        yield {"role": role, "source": relative, "size_bytes": int(size), "sha256": sha,
               "oci_config_digest": None if config == "-" else config}


def check(root, row, inspect=None):
    path = root / row["source"]
    try:
        info = path.lstat()
        if path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode):
            return {"status": "refused_path"}
        if info.st_size != row["size_bytes"]:
            return {"status": "size_mismatch", "observed_size_bytes": info.st_size}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if stable_key(before) != stable_key(info):
                return {"status": "changed_while_opening"}
            digest = hashlib.sha256()
            for block in iter(lambda: stream.read(1 << 20), b""):
                digest.update(block)
            actual = digest.hexdigest()
            if actual == row["sha256"] and inspect is not None:
                stream.seek(0)
                inspect(stream, row)
            after = os.fstat(stream.fileno())
        if stable_key(after) != stable_key(before):
            return {"status": "changed_during_hash"}
        return {"status": "matched" if actual == row["sha256"] else "sha256_mismatch", "observed_sha256": actual}
    except FileNotFoundError:
        return {"status": "missing_at_bound_path"}
    except (OSError, RuntimeError) as err:
        return {"status": "unreadable", "reason": type(err).__name__}


def stable_key(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    try:
        rows = list(parse_bindings(sys.stdin))
        if not rows or args.root.resolve(strict=True) != args.root or not args.root.is_dir():
            raise ValueError("expected nonempty bindings and a canonical input directory")
        checked = [row | check(args.root, row) for row in rows]
    except (OSError, ValueError) as err:
        parser.exit(2, f"AMD intake refused: {err}\n")
    print(json.dumps({"schema": "bunker.amd395-rc19-input-readback/v1",
                      "observed_utc": datetime.now(timezone.utc).isoformat(),
                      "release": "v1.2.0-rc19", "target": "linux/amd64",
                      "signed": False, "installed": False, "services_started": False,
                      "rows": checked}, indent=2))
    return 0 if all(row["status"] == "matched" for row in checked) else 1


if __name__ == "__main__":
    sys.exit(main())
