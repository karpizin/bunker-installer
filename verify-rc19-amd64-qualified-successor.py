#!/usr/bin/env python3
"""Independently read back the unsigned AMD successor without writing media."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path, PurePosixPath
import runpy


HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE / "build-rc19-amd64-qualified-successor.py"))
PIPE, P, I, D = (S[name] for name in ("PIPE", "P", "I", "D"))
require = D["require"]


def verify_inputs(home, media, assets, pins):
    seen = set()
    for role, pin in sorted(pins.items()):
        asset = assets[role]
        path = f"payload/{role}/{PurePosixPath(pin['source']).name}"
        P["verify_fields"](asset, {"path": path, "sha256": pin["sha256"], "size_bytes": pin["size_bytes"]},
                           f"successor payload {role}")
        with I["regular_file"](home, pin["source"]) as original, I["regular_file"](media, path) as staged:
            owner, target = os.fstat(original.fileno()), os.fstat(staged.fileno())
            require(owner.st_uid == os.geteuid() and os.path.samestat(owner, target)
                    and (target.st_dev, target.st_ino) not in seen, f"payload is not its unique owned hardlink: {role}")
            seen.add((target.st_dev, target.st_ino))
            require(target.st_size == asset["size_bytes"], f"payload size differs: {role}")
            digest = hashlib.sha256()
            for block in iter(lambda: staged.read(4 << 20), b""):
                digest.update(block)
            require(digest.hexdigest() == asset["sha256"], f"payload SHA-256 differs: {role}")
            final = os.fstat(staged.fileno())
            require(final.st_mtime_ns == target.st_mtime_ns and final.st_ctime_ns == target.st_ctime_ns
                    and os.path.samestat(final, (media / path).lstat())
                    and os.path.samestat(final, (home / pin["source"]).lstat()), f"payload changed during readback: {role}")
    return len(seen)


def check_media_tree(media, expected):
    files, folders = set(), set()
    ancestors = {str(parent) for path in expected for parent in PurePosixPath(path).parents if str(parent) != "."}

    def unreadable(error):
        raise error

    for parent, directories, names in os.walk(media, onerror=unreadable, followlinks=False):
        root = Path(parent)
        require(not any((root / name).is_symlink() for name in directories), "unexpected media directory symlink")
        folders.update((root / name).relative_to(media).as_posix() for name in directories)
        files.update((root / name).relative_to(media).as_posix() for name in names)
    require(files == expected and folders == ancestors, "media contains extra or missing files or folders")


def compare_manifests(old, new):
    require(new | {"assets": old["assets"]} == old, "profile, model or activation policy differs from A07n")
    expected = {D["MEDIA_LIBRARY"], I["DRIVER_ROLE"], I["PLAN_ROLE"]}
    require(old["assets"].keys() == new["assets"].keys()
            and {role for role, row in old["assets"].items() if row != new["assets"][role]} == expected,
            "unexpected asset change from A07n")
    basic = I["selection"](new, "basic", D["OPENCLAW_MODEL"])
    full = I["selection"](new, "full", D["OPENCLAW_MODEL"])
    require(len(basic) == 21 and len(full) == 72 and new["assets"][D["MEDIA_LIBRARY"]] not in basic,
            "unexpected Basic/Full Gemma coverage")
    return len(basic), len(full)


def verify(home, intake, prior, prepared, work, manifest_sha, openclaw_sha):
    home = I["canonical_dir"](home)
    intake, prior, prepared, work = map(P["private_dir"], (intake, prior, prepared, work))
    require(len({intake, prior, prepared, work}) == 4
            and all(path.parent == home for path in (intake, prior, prepared, work)),
            "expected separate private AMD work directories")
    with PIPE["shared_lock"](intake):
        PIPE["preflight"]()
        reviewed = P["private_dir"](work / "review")
        media = P["private_dir"](work / "media")
        old = I["validate"](S["checked_receipt"](P["private_dir"](prior / "review"), I["MANIFEST"], S["BASE_MANIFEST"]))
        new = I["validate"](S["checked_receipt"](reviewed, I["MANIFEST"], manifest_sha))
        receipt = PIPE["decode"](P["control"](work, "build-receipt.json"))
        P["verify_fields"](receipt, {
            "result": "unsigned_ready_for_review", "release": I["RELEASE"], "target": I["TARGET"],
            "signed": False, "installed": False, "staging_mode": "hardlink", "verified_inputs": 70,
            "manifest": str(reviewed / I["MANIFEST"]), "manifest_sha256": manifest_sha,
            "handoff_sha256": S["HANDOFF"], "driver_sha256": S["DRIVER"],
            "openclaw_receipt_sha256": openclaw_sha, "registry_receipt_sha256": S["REGISTRY"],
        }, "successor build receipt")
        basic, full = compare_manifests(old, new)
        S["checked_receipt"](prepared, "handoff.json", S["HANDOFF"])
        _, pins, _, plan, raw_plan = PIPE["LAYOUT"]["verified_controls"](prepared)
        require(S["digest"](raw_plan) == S["PLAN"], "unreviewed successor service plan")
        original_plan = D["read_json"](prior / "media" / I["PLAN_PATH"], digest=old["assets"][I["PLAN_ROLE"]]["sha256"])
        expected_plan = deepcopy(original_plan)
        old_role, = (row for row in expected_plan["profiles"]["full"] if row["id"] == D["MEDIA_LIBRARY"])
        old_role["image"] = D["MEDIA_IMAGE"]
        require(plan == expected_plan, "service plan changed beyond Media Library")
        assets = new["assets"]
        require(len(pins) == 70 and assets.keys() == pins.keys() | {I["DRIVER_ROLE"], I["PLAN_ROLE"]},
                "expected 70 payloads and exactly two activation controls")
        check_media_tree(media, {row["path"] for row in assets.values()})
        require(assets[I["PLAN_ROLE"]]["sha256"] == S["PLAN"] and assets[I["DRIVER_ROLE"]]["sha256"] == S["DRIVER"],
                "successor manifest does not describe the exact plan and driver")
        for role in (I["PLAN_ROLE"], I["DRIVER_ROLE"]):
            I["verify_asset"](media, assets[role])
        links = verify_inputs(home, media, assets, pins)
        return {"result": "verified_unsigned_successor", "release": I["RELEASE"], "target": I["TARGET"],
                "signed": False, "installed": False, "verified_assets": links + 2, "verified_hardlinks": links,
                "basic_selected": basic, "full_selected": full, "model": D["OPENCLAW_MODEL"], "manifest_sha256": manifest_sha,
                "prior_manifest_sha256": S["BASE_MANIFEST"], "handoff_sha256": S["HANDOFF"],
                "openclaw_receipt_sha256": openclaw_sha, "observed_utc": datetime.now(timezone.utc).isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("intake", "prior", "prepared", "work"):
        parser.add_argument("--" + role, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--openclaw-sha256", required=True)
    args = parser.parse_args()
    try:
        require(all(I["HASH"].fullmatch(value) for value in (args.manifest_sha256, args.openclaw_sha256)),
                "expected the reviewed SHA-256 pins")
        print(P["json_bytes"](verify(Path.home().resolve(), args.intake, args.prior, args.prepared, args.work,
                                     args.manifest_sha256, args.openclaw_sha256)).decode("ascii"), end="")
    except PIPE["Busy"] as error:
        parser.exit(75, f"{error}\n")
    except PIPE["FAILURES"] as error:
        parser.exit(2, f"Independent successor verification refused: {error}\n")


if __name__ == "__main__":
    main()
