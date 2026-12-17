#!/usr/bin/env python3
"""Derive the RC19 AMD Basic/Full layout and unsigned manifest from verified staging."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
PREPARE = runpy.run_path(str(HERE / "prepare-rc19-amd64-media-inputs.py"))
STAGE = runpy.run_path(str(HERE / "stage-amd-rc19-payload.py"))
MANIFEST = runpy.run_path(str(HERE / "build-amd-rc19-manifest.py"))
I, D = PREPARE["I"], PREPARE["D"]
require = I["require"]


def decode(raw):
    return json.loads(raw, object_pairs_hook=I["TRUST"]["unique"])


def verified_controls(prepared):
    read = PREPARE["control"]
    handoff = decode(read(prepared, "handoff.json"))
    PREPARE["verify_fields"](handoff, {
        "schema": "bunker.amd395-rc19-media-inputs/v1", "release": I["RELEASE"], "target": I["TARGET"],
        "status": "ready_for_staging", "verified_input_count": 70, "model": D["OPENCLAW_MODEL"],
        "changed_binding": D["N8N_BRIDGE"], "signed": False, "installed": False, "services_started": False,
    }, "media input handoff")
    names = ("input-bindings.tsv", "input-readback.json", "amd395-rc19-services.json")
    files = {name: read(prepared, name) for name in names}
    require(handoff["files_sha256"] == {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
            "prepared control SHA-256 differs from handoff")
    bindings = list(STAGE["INTAKE"]["parse_bindings"](files[names[0]].decode("ascii").splitlines()))
    require(len(bindings) == handoff["verified_input_count"], "expected exactly 70 verified payload inputs")
    readback = decode(files[names[1]])
    pins, paths = STAGE["verified_payload"](bindings, readback)
    plan, inventory = PREPARE["A"]["build"](pins)
    plan_bytes = files[names[2]]
    require(decode(plan_bytes) == plan, "prepared service plan differs from the frozen Basic/Full plan")
    require(handoff["profile_inventory"] == inventory["profile_inventory"], "prepared profile inventory differs")
    return readback, pins, paths, plan, plan_bytes


def build_layout(paths, plan, timeouts):
    controls = {I["DRIVER_ROLE"]: I["DRIVER_PATH"], I["PLAN_ROLE"]: I["PLAN_PATH"]}
    models = {model: ["model-" + model] for model in sorted(I["MODELS"])}
    model_roles = {items[0] for items in models.values()}
    basic = I["BASE_REQUIRED"] | I["BASE_ACTIVATION_DATA"]
    require(controls.keys().isdisjoint(paths) and basic | model_roles <= paths.keys(),
            "invalid role coverage for AMD kit layout")
    require(set(timeouts) == {"basic", "full"} and all(type(value) is int and 1 <= value <= 7200
                                                       for value in timeouts.values()),
            "activation timeouts must satisfy the signed policy range")
    policies = {}
    for scope, rows in plan["profiles"].items():
        ports = {row["id"]: row["port"] for row in rows}
        policies[scope] = {f"{name}_port": ports[name] for name in ("gateway", "console")}
        policies[scope]["timeout_seconds"] = timeouts[scope]
    return {"assets": paths | controls, "models": models,
            "profiles": {"basic": {"assets": sorted(basic | controls.keys())},
                         "full": {"assets": sorted((paths.keys() - model_roles) | controls.keys())}},
            "activation": {"protocol": I["DRIVER_PROTOCOL"], "profiles": policies}}


def write_new(path, raw):
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def assemble(prepared, media, staging_receipt, review, timeouts):
    prepared, media, review = (PREPARE["private_dir"](path) for path in (prepared, media, review))
    require(not any(a == b or a in b.parents for a, b in ((media, review), (review, media),
                                                        (media, prepared), (prepared, media),
                                                        (review, prepared), (prepared, review)))
            and not any(review.iterdir()), "expected separate prepared, unsigned media and empty review directories")
    receipt_root = I["canonical_dir"](staging_receipt.parent)
    require(receipt_root != media and media not in receipt_root.parents, "staging receipt must be outside media")
    receipt = decode(PREPARE["control"](receipt_root, staging_receipt.name))
    readback, pins, paths, plan, plan_bytes = verified_controls(prepared)
    retained = STAGE["existing_payload"](media, receipt, pins, paths)
    require(retained == paths.keys(), "staging receipt must cover all 70 verified payload inputs")
    layout = build_layout(paths, plan, timeouts)
    write_new(media / I["DRIVER_PATH"], (HERE / "amd395-rc19-activation-driver.py").read_bytes())
    write_new(media / I["PLAN_PATH"], plan_bytes)
    manifest = MANIFEST["build"](media, layout, readback=readback)
    write_new(review / "layout.json", PREPARE["json_bytes"](layout))
    final = review / I["MANIFEST"]
    partial = final.with_name(final.name + ".partial")
    write_new(partial, PREPARE["json_bytes"](manifest))
    require(not final.exists() and not final.is_symlink(), "manifest review destination already exists")
    partial.rename(final)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared", "media", "staging-receipt", "review-dir"):
        parser.add_argument("--" + name, type=Path, required=True)
    for scope in ("basic", "full"):
        parser.add_argument(f"--{scope}-timeout-seconds", type=int, required=True)
    args = parser.parse_args()
    try:
        assemble(args.prepared, args.media, args.staging_receipt, args.review_dir,
                 {"basic": args.basic_timeout_seconds, "full": args.full_timeout_seconds})
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(2, f"Unsigned RC19 layout assembly refused: {error}\n")
    print("Unsigned layout and manifest ready for review")


if __name__ == "__main__":
    main()
