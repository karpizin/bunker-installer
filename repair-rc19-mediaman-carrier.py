#!/usr/bin/env python3
"""Derive a permissions-only layer for the frozen RC19 Linux Media Library archive."""

import argparse
from copy import copy
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile


PARENT_SHA = "74f70d2a9f5243b74d24e2a4fc0410742d1f0865171a61c2d1bd65d8b40a4ae6"
PARENT_CONFIG = "98528566c83dbf1071eb2dbe58254da041ed50c5bb0ac3dc3b8f1365efec1cac"
PARENT_SIZE = 265_887_744
REVISION = "62de9c9a5036017b2759ac922b719d91f6fe506d"
ROOT = "app/mediaman"
GID = 10001
TAG = "localhost/bunker-rc19-mediaman:permission-repair"
BASE = runpy.run_path(str(Path(__file__).with_name("repair-rc19-protocolist-carrier.py")))
require = BASE["require"]


def permissions_layer(entries):
    output = io.BytesIO()
    changes = {}
    with tarfile.open(fileobj=output, mode="w") as layer:
        for path, (original, body) in sorted(entries.items()):
            require(BASE["beneath"](path, ROOT) and not original.mode & 0o7000,
                    f"unexpected Media Library source entry: {path}")
            access = 0o050 if original.isdir() or original.mode & 0o111 else 0o040
            mode = (original.mode & ~0o070) | access
            if original.gid == GID and original.mode == mode:
                continue
            new = copy(original)
            new.name, new.gid, new.gname, new.mode = path, GID, "", mode
            new.pax_headers = {key: value for key, value in original.pax_headers.items()
                               if key not in {"path", "gid", "gname", "mode"}}
            layer.addfile(new, io.BytesIO(body) if body is not None else None)
            changes[path] = {"mode_before": oct(original.mode), "mode_after": oct(mode), "uid": original.uid,
                             "gid_before": original.gid, "gid_after": GID,
                             "sha256": hashlib.sha256(body).hexdigest() if body is not None else None}
    require(changes.get(ROOT + "/__init__.py", {}).get("mode_before") == "0o600"
            and changes[ROOT + "/__init__.py"]["gid_before"] == 0,
            "expected the pinned Media Library import permission failure")
    return output.getvalue(), changes


def repair(parent, output):
    require(parent.resolve(strict=True) == parent and parent.stat().st_size == PARENT_SIZE
            and BASE["sha"](parent) == PARENT_SHA, "wrong frozen Media Library parent archive")
    require(output.parent.resolve(strict=True) == output.parent and output.parent.stat().st_uid == os.geteuid()
            and output.parent.stat().st_mode & 0o777 == 0o700, "expected private output directory")
    with tarfile.open(parent, "r:") as source:
        row, = json.loads(BASE["config_blob"](source, "manifest.json"))
        raw = BASE["config_blob"](source, row["Config"])
        require(hashlib.sha256(raw).hexdigest() == PARENT_CONFIG, "wrong parent OCI config")
        config = json.loads(raw)
        settings = config["config"]
        require(config["os"] == "linux" and config["architecture"] == "amd64" and settings["User"] == "module"
                and settings["WorkingDir"] == "/app" and settings["Labels"]["org.opencontainers.image.revision"] == REVISION,
                "wrong parent platform, runtime user or source")
        layers = row["Layers"]
        require(len(layers) == len(set(layers)) == len(config["rootfs"]["diff_ids"]), "invalid parent layer inventory")
        layer_bytes, changes = permissions_layer(BASE["effective_sources"](source, layers, roots=(ROOT,)))
        layer_digest = hashlib.sha256(layer_bytes).hexdigest()
        config["rootfs"]["diff_ids"].append("sha256:" + layer_digest)
        config.setdefault("history", []).append({"created_by": "RC19: permissions-only Media Library group 10001 overlay"})
        child = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("ascii")
        digest = hashlib.sha256(child).hexdigest()
        prefix = "blobs/sha256/"
        child_row = {"Config": prefix + digest, "RepoTags": [TAG], "Layers": layers + [prefix + layer_digest]}
        with output.open("xb") as file, tarfile.open(fileobj=file, mode="w") as archive:
            for name in layers:
                with source.extractfile(name) as original:
                    archive.addfile(source.getmember(name), original)
            BASE["add_blob"](archive, prefix + layer_digest, layer_bytes)
            BASE["add_blob"](archive, prefix + digest, child)
            BASE["add_blob"](archive, "manifest.json", json.dumps([child_row], separators=(",", ":")).encode("ascii"))
    return {"role": "module-media-library", "archive": str(output), "sha256": BASE["sha"](output),
            "size_bytes": output.stat().st_size, "oci_config_digest": "sha256:" + digest,
            "parent_sha256": PARENT_SHA, "parent_config": "sha256:" + PARENT_CONFIG,
            "overlay_diff_id": "sha256:" + layer_digest, "source_revision": REVISION, "user": settings["User"],
            "changes": changes, "executed_image": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(os.geteuid() != 0 and not any(args.work.iterdir()), "expected new non-root repair work")
        receipt = repair(args.parent, args.work / "mediaman-rc19-linux-amd64-repaired.tar")
        with (args.work / "repair-receipt.json").open("x", encoding="ascii") as output:
            json.dump(receipt, output, sort_keys=True, indent=2)
            output.write("\n")
        print(json.dumps({key: value for key, value in receipt.items() if key != "changes"} |
                         {"changed_entries": len(receipt["changes"])}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"Media Library repair refused: {error}\n")


if __name__ == "__main__":
    main()
