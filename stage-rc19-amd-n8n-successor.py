#!/usr/bin/env python3
"""Stage and verify the qualified F10 successor without duplicating assets."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat


HERE = Path(__file__).resolve().parent
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
require = D["require"]
MODEL = "gemma-4-e4b-it-q6-k"
OLD = "621445105c3754b8bf969236c36a8b18c1e1f4a3ea7b5a827300271f3b1bc29d"
PROOF = "2c9a2625278e8b66344e68802d49a324954f0d46fedd7a481cf730a5de890847"
DRIVER = "82cc0aa7a47421086dd50e2c9bd4a184812a5f28a4e358f5f57cbb328a87db6a"
CHANGED = (I["DRIVER_ROLE"], D["REGISTRY_ROLE"])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def owned_file(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and path.resolve(strict=True) == path, f"unexpected file: {path}")
    return info


def main(args):
    os.umask(0o077)
    prior, work = map(I["canonical_dir"], (args.prior, args.work))
    require(not work.is_relative_to(prior) and not prior.is_relative_to(work), "separate staging root required")
    proof = args.receipt.read_bytes()
    require(sha(proof) == PROOF, "unreviewed F10 component receipt")
    receipt = json.loads(proof)
    require(receipt["result"] == "pass" and receipt["component_only"] and not receipt["installed_full"]
            and receipt["manifest_sha256"] == OLD and receipt["candidate_driver_sha256"] == DRIVER
            and receipt["owned_stop_verified"] and receipt["execution_count"] == 1
            and receipt["workflow_status_chat"]["status_tool_used"], "incomplete F10 qualification")
    driver = HERE / "amd395-rc19-activation-driver.py"
    require(sha(driver.read_bytes()) == DRIVER, "unqualified activation driver")
    old, _ = I["read_trust"](prior, OLD)
    new = copy.deepcopy(old)
    registry_path = prior / old["assets"][D["REGISTRY_ROLE"]]["path"]
    raw = registry_path.read_bytes()
    require(sha(raw) == old["assets"][D["REGISTRY_ROLE"]]["sha256"], "prior registry changed")
    registry = json.loads(raw)
    require("n8n_enrolled" not in registry, "expected original registry")
    definition = args.definition.read_bytes()
    registry["n8n_enrolled"] = {"sha256": sha(definition), "text": definition.decode("utf-8")}
    plan = D["read_json"](prior / old["assets"][I["PLAN_ROLE"]]["path"], digest=old["assets"][I["PLAN_ROLE"]]["sha256"])
    rows = D["validate_plan"](plan, old, "full", MODEL)
    D["render_module_registry"](registry, {r["id"]: r["port"] for r in rows})
    registry_bytes = (json.dumps(registry, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")
    for role, data in zip(CHANGED, (driver.read_bytes(), registry_bytes)):
        new["assets"][role].update(sha256=sha(data), size_bytes=len(data))
    I["validate"](new)
    for scope in ("basic", "full"):
        require(D["validate_plan"](plan, new, scope, MODEL) == D["validate_plan"](plan, old, scope, MODEL), "service plan changed")
        require([r["path"] for r in I["selection"](new, scope, MODEL)] == [r["path"] for r in I["selection"](old, scope, MODEL)], "payload selection changed")
    manifest = I["TRUST"]["canonical"](new)
    media, review = work / "media", work / "review"
    registry_file = review / "full-module-registry.json"
    manifest_file = review / I["MANIFEST"]
    if args.action == "stage":
        require(not any(work.iterdir()), "expected empty private output")
        media.mkdir(mode=0o700)
        review.mkdir(mode=0o700)
        with registry_file.open("xb") as stream:
            stream.write(registry_bytes)
        with manifest_file.open("xb") as stream:
            stream.write(manifest)
    else:
        require(registry_file.read_bytes() == registry_bytes and manifest_file.read_bytes() == manifest, "unsigned controls changed")
        require(all(os.statvfs(root).f_flag & os.ST_RDONLY for root in (prior, media)), "independent verification requires read-only binds")
        I["check_host"]()
        D["namespace"]()

    for role, record in new["assets"].items():
        source = driver if role == CHANGED[0] else registry_file if role == CHANGED[1] else prior / record["path"]
        dest = media / record["path"]
        if args.action == "stage":
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.link(source, dest, follow_symlinks=False)
        require(os.path.samestat(owned_file(source), owned_file(dest)), "payload inode differs")
        if args.action == "verify":
            I["verify_asset"](media, record)
            require(os.path.samestat(owned_file(source), owned_file(dest)), "payload inode changed during verification")
    if args.action == "verify":
        paths = {p.relative_to(media).as_posix() for p in media.rglob("*") if p.is_file()}
        require(paths == {r["path"] for r in new["assets"].values()}, "unexpected payload inventory")
        D["check_host_baseline"](media / new["assets"]["host-packages"]["path"])
    print(json.dumps({"result": "verified_unsigned" if args.action == "verify" else "staged", "manifest_sha256": sha(manifest),
                      "changed_assets": CHANGED, "verified_hashes": len(new["assets"]) if args.action == "verify" else 0,
                      "unchanged_predecessor_inodes": len(new["assets"]) - len(CHANGED), "payload_bytes_copied": 0,
                      "signed": False, "installed": False}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "verify"))
    for role in ("prior", "work", "receipt", "definition"):
        parser.add_argument("--" + role, type=Path, required=True)
    main(parser.parse_args())
