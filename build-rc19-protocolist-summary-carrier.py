#!/usr/bin/env python3
"""Layer the reviewed summary fix over the non-root RC19 Protocolist carrier."""

import argparse
from copy import copy
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile


P = runpy.run_path(str(Path(__file__).with_name("repair-rc19-protocolist-carrier.py")))
require, sha = P["require"], P["sha"]
PARENT_SHA = "deb25cc1280802c5c4f5640dcd84feafaeff0de2a1d19e8a40468c86953dfb9a"
PARENT_CONFIG = "92d0a29afd9c9316d05899a7011ce72b9bb36b0285b83ff5bc1b96d6ab8c90e5"
SOURCE = "a8704ce26c09c3bb84135be5efb2be648942ae34"
SOURCE_SHA = "7db6d32e2b3d1553178c683319d04833816f7cd688d757fbe1470670b3c89925"
FILES = {
    "artifacts.py": "11d107bb081f3f2f5059c5f6b382d99203eeae67b200310bad88302af47b8c5c",
    "audio_pipeline.py": "101aad9821c57db6f313a212b7c77c7a0cf67252e6034d26f45978e81ec38b98",
    "worker.py": "0f79150975c3fd4d55877bfdb46a6120e42b8a116cbe0d2991324692dd6375a3",
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def build(parent, sources, work):
    require(os.geteuid() != 0 and work.resolve(strict=True) == work and work.stat().st_uid == os.geteuid()
            and work.stat().st_mode & 0o777 == 0o700 and not any(work.iterdir()), "expected new private non-root work")
    require(parent.resolve(strict=True) == parent and parent.stat().st_uid == os.geteuid()
            and sha(parent) == PARENT_SHA, "wrong permissions-only parent")
    require(sources.resolve(strict=True) == sources and sha(sources) == SOURCE_SHA, "wrong reviewed source export")
    root = "src/bunker_protocolist/"
    target = "app/" + root
    with tarfile.open(sources, "r:") as export:
        require(sorted(item.name for item in export if not item.isdir()) == sorted(root + name for name in FILES),
                "source export contains unexpected files")
        replacements = {name: P["config_blob"](export, root + name) for name in FILES}
    with tarfile.open(parent, "r:") as source:
        row, = json.loads(P["config_blob"](source, "manifest.json"))
        raw = P["config_blob"](source, row["Config"])
        require(digest(raw) == PARENT_CONFIG, "wrong permissions-only config")
        config = json.loads(raw)
        settings = config["config"]
        require(settings["User"] == "protocolist" and settings["Labels"]["org.opencontainers.image.revision"]
                == P["REVISION"] and (config["os"], config["architecture"]) == ("linux", "amd64"),
                "unexpected parent runtime identity")
        layers = row["Layers"]
        entries = P["effective_sources"](source, layers)
        overlay = io.BytesIO()
        changes = {}
        with tarfile.open(fileobj=overlay, mode="w") as layer:
            for name in sorted(FILES):
                path = target + name
                old, data = entries[path]
                new = replacements[name]
                require(old.isfile() and old.uid == 0 and old.gid == 999 and old.mode == 0o640
                        and digest(data) == FILES[name] and data != new, f"source or repaired permissions differ: {name}")
                member = copy(old)
                member.size = len(new)
                member.pax_headers = {k: v for k, v in old.pax_headers.items() if k != "size"}
                layer.addfile(member, io.BytesIO(new))
                changes[path] = {"old_sha256": FILES[name], "new_sha256": digest(new), "uid": 0, "gid": 999, "mode": "0640"}
        layer_bytes = overlay.getvalue()
        layer_digest = digest(layer_bytes)
        config["rootfs"]["diff_ids"].append("sha256:" + layer_digest)
        config["history"].append({"created_by": "RC19: reviewed Protocolist language and deadline fix"})
        settings["Labels"]["org.opencontainers.image.revision"] = SOURCE
        child = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("ascii")
        child_digest = digest(child)
        prefix = "blobs/sha256/"
        child_row = {"Config": prefix + child_digest, "RepoTags": ["localhost/bunker-rc19-protocolist:summary-fix"],
                     "Layers": layers + [prefix + layer_digest]}
        output = work / "protocolist-rc19-linux-amd64-summary.tar"
        with output.open("xb") as file, tarfile.open(fileobj=file, mode="w") as archive:
            for name in layers:
                with source.extractfile(name) as original:
                    archive.addfile(source.getmember(name), original)
            P["add_blob"](archive, prefix + child_digest, child)
            P["add_blob"](archive, prefix + layer_digest, layer_bytes)
            P["add_blob"](archive, "manifest.json", json.dumps([child_row], separators=(",", ":")).encode("ascii"))
    return {"role": "module-protocolist", "archive": str(output), "size_bytes": output.stat().st_size,
            "sha256": sha(output), "oci_config_digest": "sha256:" + child_digest, "parent_sha256": PARENT_SHA,
            "parent_config": "sha256:" + PARENT_CONFIG, "source_revision": SOURCE, "source_export_sha256": SOURCE_SHA,
            "user": settings["User"], "changes": changes, "executed_image": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("parent", "sources", "work"):
        parser.add_argument("--" + arg, required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        receipt = build(args.parent, args.sources, args.work)
        with (args.work / "repair-receipt.json").open("x", encoding="ascii") as output:
            json.dump(receipt, output, sort_keys=True, indent=2)
            output.write("\n")
        print(json.dumps(receipt, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"Protocolist summary carrier refused: {error}\n")


if __name__ == "__main__":
    main()
