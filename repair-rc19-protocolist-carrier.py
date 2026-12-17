#!/usr/bin/env python3
"""Derive a permissions-only layer for the frozen RC19 Linux Protocolist archive."""

import argparse
from copy import copy
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import tarfile


PARENT_SHA = "5065b1718ec7b2b0e765407d91f122060b0f3e29c7eb4f3bc1b781e4b113cdb0"
PARENT_CONFIG = "30e30166c6dcf86f2ea4b855f0039ec290fd0e7c66771fbf66fe3b2a1a3a884f"
PARENT_SIZE = 720_989_184
REVISION = "f0d2010ca342c09298cc71df99857a29c8a1ac34"
ROOTS = ("app/src/bunker_protocolist", "app/src/gigaam")
TAG = "localhost/bunker-rc19-protocolist:permission-repair"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(source):
    with source.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def config_blob(archive, name):
    member = archive.getmember(name)
    require(member.isfile() and member.size <= 2 << 20, "invalid Docker archive control")
    return archive.extractfile(member).read()


def beneath(path, root):
    return path == root or path.startswith(root + "/")


def effective_sources(archive, layers, *, roots=ROOTS):
    result = {}

    def remove(path, *, children=False):
        for existing in list(result):
            if (not children and path == existing) or existing.startswith(path + "/"):
                result.pop(existing)

    for name in layers:
        member = archive.getmember(name)
        require(member.isfile(), "image contains a non-file layer")
        with archive.extractfile(member) as stream, tarfile.open(fileobj=stream, mode="r|*") as layer:
            for entry in layer:
                path = entry.name.removeprefix("./").rstrip("/")
                parent, sep, leaf = path.rpartition("/")
                if leaf == ".wh..wh..opq":
                    remove(parent, children=True)
                    continue
                if leaf.startswith(".wh."):
                    remove((parent + "/" if sep else "") + leaf[4:])
                    continue
                if not any(beneath(path, root) for root in roots):
                    continue
                normalized = PurePosixPath(path)
                require(path == str(normalized) and ".." not in normalized.parts and not normalized.is_absolute()
                        and (entry.isfile() or entry.isdir()), f"unsupported source layer entry: {path}")
                require(entry.size <= 16 << 20 and len(result) < 4096, "source layer exceeds the repair bounds")
                if not entry.isdir():
                    remove(path, children=True)
                result[path] = (entry, layer.extractfile(entry).read() if entry.isfile() else None)
    require(all(root in result and result[root][0].isdir() for root in roots), "missing frozen application tree")
    require(sum(len(data) for _, data in result.values() if data is not None) <= 64 << 20,
            "source payload exceeds the repair bounds")
    return result


def permissions_layer(entries):
    output = io.BytesIO()
    changed = {}
    with tarfile.open(fileobj=output, mode="w") as layer:
        for path, (original, body) in sorted(entries.items()):
            require(not original.mode & 0o7000, f"unexpected special source mode: {path}")
            access = 0o050 if original.isdir() or original.mode & 0o111 else 0o040
            mode = (original.mode & ~0o070) | access
            if original.gid == 999 and original.mode == mode:
                continue
            new = copy(original)
            new.name, new.gid, new.gname, new.mode = path, 999, "", mode
            new.pax_headers = {key: value for key, value in original.pax_headers.items()
                               if key not in {"path", "gid", "gname", "mode"}}
            layer.addfile(new, io.BytesIO(body) if body is not None else None)
            changed[path] = {"mode_before": oct(original.mode), "mode_after": oct(mode), "uid": original.uid,
                             "gid_before": original.gid, "gid_after": 999,
                             "sha256": hashlib.sha256(body).hexdigest() if body is not None else None}
    for path in (*ROOTS, "app/src/bunker_protocolist/api.py", "app/src/bunker_protocolist/worker.py"):
        require(path in changed and changed[path]["gid_before"] == 0, f"expected frozen permissions failure: {path}")
    return output.getvalue(), changed


def add_blob(archive, name, data):
    info = tarfile.TarInfo(name)
    info.mode, info.size = 0o644, len(data)
    archive.addfile(info, io.BytesIO(data))


def repair(parent, output):
    require(parent.resolve(strict=True) == parent and parent.stat().st_size == PARENT_SIZE
            and sha(parent) == PARENT_SHA, "wrong frozen Protocolist parent archive")
    require(output.parent.resolve(strict=True) == output.parent and output.parent.stat().st_uid == os.geteuid()
            and output.parent.stat().st_mode & 0o777 == 0o700, "expected private output directory")
    with tarfile.open(parent, "r:") as source:
        row, = json.loads(config_blob(source, "manifest.json"))
        raw = config_blob(source, row["Config"])
        require(hashlib.sha256(raw).hexdigest() == PARENT_CONFIG, "wrong parent OCI config")
        config = json.loads(raw)
        settings = config["config"]
        require(config["os"] == "linux" and config["architecture"] == "amd64" and settings["User"] == "protocolist"
                and settings["Labels"]["org.opencontainers.image.revision"] == REVISION,
                "wrong parent platform, runtime user or source")
        layers = row["Layers"]
        require(len(layers) == len(set(layers)) == len(config["rootfs"]["diff_ids"]), "invalid parent layer inventory")
        layer_bytes, changes = permissions_layer(effective_sources(source, layers))
        layer_digest = hashlib.sha256(layer_bytes).hexdigest()
        config["rootfs"]["diff_ids"].append("sha256:" + layer_digest)
        config.setdefault("history", []).append({"created_by": "RC19: permissions-only group 999 source overlay"})
        child = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("ascii")
        digest = hashlib.sha256(child).hexdigest()
        prefix = "blobs/sha256/"
        child_row = {"Config": prefix + digest, "RepoTags": [TAG], "Layers": layers + [prefix + layer_digest]}
        with output.open("xb") as file, tarfile.open(fileobj=file, mode="w") as archive:
            for name in layers:
                with source.extractfile(name) as original:
                    archive.addfile(source.getmember(name), original)
            add_blob(archive, prefix + layer_digest, layer_bytes)
            add_blob(archive, prefix + digest, child)
            add_blob(archive, "manifest.json", json.dumps([child_row], separators=(",", ":")).encode("ascii"))
    return {"role": "module-protocolist", "archive": str(output), "sha256": sha(output),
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
        receipt = repair(args.parent, args.work / "protocolist-rc19-linux-amd64-repaired.tar")
        with (args.work / "repair-receipt.json").open("x", encoding="ascii") as output:
            json.dump(receipt, output, sort_keys=True, indent=2)
            output.write("\n")
        print(json.dumps({key: value for key, value in receipt.items() if key != "changes"} |
                         {"changed_entries": len(receipt["changes"])}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"Protocolist repair refused: {error}\n")


if __name__ == "__main__":
    main()
