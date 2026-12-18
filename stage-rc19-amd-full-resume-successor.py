#!/usr/bin/env python3
"""Stage and independently verify the one-driver F20 RC19 AMD successor."""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat


OLD = "6ef0917e713b3e380797cebe92df76dc29fe3b492652b72562c98b47e57d283b"
NEW = "ce8598146a26f7f134919ceab5d535dbc63dd9a37cc97291d772b89afe5f53d5"
DRIVER = "7c227c9f1fc4b4b8281d4805ee11b1047ecefa154617242830d9f39a311f4b82"
PLAN = "ec682396bb620e4b844308bab3a2389f10aba31c29c82e90506df61c981f828b"
STOP = "611f23e81e0aec0ad8d06adfe264423ef52ff974d5b972bf925366e3a57043b2"
FIRST = "d4671d184e78668b5218ccf5b019b96aabc3e6de17f1bca2db3d58b7c2c4832d"
DIAGNOSTIC = "e139235dfb9cbf6cb6896648b04c8bf8edc99e49029e337ee5ba220033474a16"
MODEL = "gemma-4-e4b-it-q6-k"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def info(path):
    record = path.lstat()
    require(stat.S_ISREG(record.st_mode) and record.st_uid == os.geteuid()
            and path.resolve(strict=True) == path, f"unexpected or unowned file: {path}")
    return record


def sha(path):
    info(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_json(path, expected):
    require(sha(path) == expected, f"unreviewed record: {path.name}")
    return json.loads(path.read_bytes())


def same_file(source, dest):
    require(os.path.samestat(info(source), info(dest)), f"staged inode differs: {dest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "verify"))
    for role in ("tools", "prior", "retired", "component", "work"):
        parser.add_argument("--" + role, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    I = runpy.run_path(str(args.tools / "install-amd-rc19.py"))
    prior, work, retired, component, tools = (I["canonical_dir"](p) for p in
                                             (args.prior, args.work, args.retired, args.component, args.tools))
    require(all(a != work and not a.is_relative_to(work) and not work.is_relative_to(a)
                for a in (prior, retired, component, tools)), "use independent output and input roots")
    stop = checked_json(retired / "full.stop.json", STOP)
    journal = json.loads((retired / "r/amd-rc19-f902/driver-state.json").read_bytes())
    require(stop["phase"] == "stopped" and stop["first_failure"] is None and stop["identity"] == journal["identity"]
            and journal["identity"]["manifest_sha256"] == OLD and len(journal["entries"]) == 34
            and all(e.get("stopped") is True for e in journal["entries"])
            and json.loads((retired / "r/active-run.json").read_bytes())["run"] is None,
            "previous Full is not cleanly stopped")
    first = checked_json(component / "first.json", FIRST)
    retry = checked_json(component / "retry.json", DIAGNOSTIC)
    require(first["result"] == retry["result"] == "pass" and first["stopped"] and retry["stopped"]
            and retry["changed_driver_diagnostic"] is True and retry["component_only"] is True
            and retry["candidate_manifest_sha256"] == NEW and retry["manifest_sha256"] == first["manifest_sha256"]
            and first["storage_inode"] == retry["storage_inode"] and first["db_paths"] == retry["db_paths"]
            and first["namespace"] != retry["namespace"] and retry["exact_points"] == 1 and not retry["write_calls"],
            "changed-driver component evidence differs from review")
    old, _ = I["read_trust"](prior, OLD)
    new = checked_json(tools / "F20-local-unsigned-manifest.json", NEW)
    driver = tools / "amd395-rc19-activation-driver.py"
    require(sha(driver) == DRIVER, "candidate driver differs from qualification")
    expected = copy.deepcopy(old)
    expected["assets"][I["DRIVER_ROLE"]].update(sha256=DRIVER, size_bytes=info(driver).st_size)
    require(new == expected and hashlib.sha256(I["TRUST"]["canonical"](new)).hexdigest() == NEW,
            "unexpected change outside the activation driver")
    I["validate"](new)
    D = runpy.run_path(str(driver))
    plan = D["read_json"](prior / old["assets"][I["PLAN_ROLE"]]["path"], digest=PLAN)
    for scope in ("basic", "full"):
        require(D["validate_plan"](plan, new, scope, MODEL) == D["validate_plan"](plan, old, scope, MODEL),
                "signed service plan changed")
        require([r["path"] for r in I["selection"](new, scope, MODEL)] ==
                [r["path"] for r in I["selection"](old, scope, MODEL)], "selected payload roles changed")
    media, review = work / "media", work / "review"
    manifest_path = review / I["MANIFEST"]

    def source_for(role, record):
        return driver if role == I["DRIVER_ROLE"] else prior / record["path"]

    if args.action == "stage":
        require(not any(work.iterdir()), "use a new empty staging root")
        media.mkdir(mode=0o700)
        review.mkdir(mode=0o700)
        for role, record in new["assets"].items():
            source = source_for(role, record)
            info(source)
            dest = media / record["path"]
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.link(source, dest, follow_symlinks=False)
            same_file(source, dest)
        with manifest_path.open("xb") as stream:
            stream.write(I["TRUST"]["canonical"](new))
            stream.flush()
            os.fsync(stream.fileno())
        print(json.dumps({"result": "staged", "manifest_sha256": NEW, "payload_bytes_copied": 0, "signed": False}))
        return
    require(checked_json(manifest_path, NEW) == new, "staged unsigned manifest changed")
    require(os.statvfs(media).f_flag & os.ST_RDONLY and os.statvfs(prior).f_flag & os.ST_RDONLY,
            "independent verification requires private read-only source and destination binds")
    files = set()
    for path in media.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()), "unexpected staged payload entry")
        if path.is_file():
            files.add(path.relative_to(media).as_posix())
    require(len(files) == 72 and files == {r["path"] for r in new["assets"].values()}, "unexpected payload coverage")
    I["check_host"]()
    D["namespace"]()
    for role, record in new["assets"].items():
        source, dest = source_for(role, record), media / record["path"]
        same_file(source, dest)
        I["verify_asset"](media, record)
        same_file(source, dest)
    D["check_host_baseline"](media / new["assets"]["host-packages"]["path"])
    print(json.dumps({"result": "verified_unsigned_full_resume", "manifest_sha256": NEW,
                      "prior_manifest_sha256": OLD, "changed_assets": [I["DRIVER_ROLE"]],
                      "driver_sha256": DRIVER, "plan_sha256": PLAN, "verified_hashes": len(files),
                      "verified_hardlinks": len(files), "unchanged_predecessor_inodes": len(files) - 1,
                      "payload_bytes_copied": 0, "basic_assets": len(I["selection"](new, "basic", MODEL)),
                      "full_assets": len(I["selection"](new, "full", MODEL)), "model": MODEL, "signed": False,
                      "installed": False, "component_diagnostic_sha256": DIAGNOSTIC}, sort_keys=True))


if __name__ == "__main__":
    main()
