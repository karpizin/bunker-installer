#!/usr/bin/env python3
"""Prepare unsigned RC19 AMD staging inputs from a qualified n8n repair."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import tarfile


HERE = Path(__file__).resolve().parent
A = runpy.run_path(str(HERE / "build-rc19-amd64-activation-draft.py"))
R = runpy.run_path(str(HERE / "repair-rc19-n8n-bridge.py"))
V = runpy.run_path(str(HERE / "verify-rc19-amd64-intake.py"))
I, D = A["I"], A["D"]
require = D["require"]
BRIDGE = D["N8N_BRIDGE"]
ENGINE = D["N8N_ENGINE"]


def private_dir(path):
    root = I["canonical_dir"](path)
    info = root.stat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "expected an owned private directory")
    return root


def control(root, name):
    with I["regular_file"](root, name) as stream:
        raw = stream.read((64 << 10) + 1)
    require(0 < len(raw) <= 64 << 10, f"invalid control file size: {name}")
    return raw


def verify_fields(doc, expected, label):
    require(isinstance(doc, dict), f"expected an object: {label}")
    for key, value in expected.items():
        actual = doc.get(key)
        require(type(actual) is type(value) and actual == value, f"{label} differs: {key}")


def qualified_binding(source, work, baseline):
    repair_raw = control(work, "repair-receipt.json")
    pair_raw = control(work, "pair-receipt.json")
    binding_raw = control(work, "module-n8n-binding.tsv")
    row, = V["parse_bindings"](binding_raw.decode("ascii").splitlines())
    old, engine = baseline[BRIDGE], baseline[ENGINE]
    verify_fields(old, {"sha256": I["N8N_UNUSABLE_ARCHIVE"], "oci_config_digest": I["N8N_UNUSABLE_CONFIG"],
                        "size_bytes": R["PARENT_BYTES"]}, "original n8n binding")
    verify_fields(engine, R["ENGINE_PIN"], "n8n engine binding")
    require(row["role"] == BRIDGE and row["oci_config_digest"] is not None, "expected one n8n bridge binding")
    archive = source / row["source"]
    require(archive.parent == work, "n8n archive is not inside the repair directory")
    I["reject_unusable_n8n"](row)
    pin = {key: row[key] for key in ("sha256", "oci_config_digest")}
    receipt = json.loads(repair_raw, object_pairs_hook=I["TRUST"]["unique"])
    verify_fields(receipt, pin | {"archive": str(archive), "size_bytes": row["size_bytes"],
                                  "parent_sha256": old["sha256"], "parent_config": old["oci_config_digest"],
                                  "source_revision": R["BRIDGE_SOURCE"], "binary_sha256": R["BRIDGE_BINARY_SHA"],
                                  "installed": False}, "n8n repair receipt")
    pair = json.loads(pair_raw, object_pairs_hook=I["TRUST"]["unique"])
    verify_fields(pair, {"proof": "component_only", "installed": False, "workflow_executed": False,
                         "engine": R["ENGINE_PIN"], "bridge": pin, "ports": R["P"]["PORTS"],
                         "engine_ready": True, "bridge_ready": True, "mode": "unenrolled", "result": "pass",
                         "owned_stop_verified": True}, "n8n pair receipt")
    receipts = {name: hashlib.sha256(raw).hexdigest() for name, raw in
                (("repair-receipt.json", repair_raw), ("pair-receipt.json", pair_raw),
                 ("module-n8n-binding.tsv", binding_raw))}
    return row, receipts


def inspect_image(stream, row):
    expected = row["oci_config_digest"]
    if expected is None:
        return
    with tarfile.open(fileobj=stream, mode="r:*") as archive:
        config_member, _ = R["ARCHIVE"]["image_layout"](archive)
        raw = R["ARCHIVE"]["small"](archive, config_member)
    require("sha256:" + hashlib.sha256(raw).hexdigest() == expected, "config SHA-256 differs")
    config = json.loads(raw)
    require((config["os"], config["architecture"]) == ("linux", "amd64"), "not a Linux AMD64 image")
    if row["role"] == BRIDGE:
        R["verify_config"](config)


def check_pin(source, row):
    try:
        checked = V["check"](source, row, inspect_image)
    except (ValueError, KeyError, TypeError, tarfile.TarError) as error:
        raise ValueError(f"{row['role']}: {error}") from error
    require(checked["status"] == "matched", f"{row['role']}: {checked['status']}")
    return row | checked


def json_bytes(doc):
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")


def prepare(source, bindings_dir, n8n_work, output_dir):
    source, bindings_dir = (I["canonical_dir"](path) for path in (source, bindings_dir))
    work, output = (private_dir(path) for path in (n8n_work, output_dir))
    require(work != source and source in work.parents, "expected a repair directory below the input root")
    require(output != work and work not in output.parents and not any(output.iterdir()),
            "expected an empty output directory outside the repair directory")
    baseline = A["inputs"](bindings_dir=bindings_dir)
    bridge, receipts = qualified_binding(source, work, baseline)
    verified_bridge = check_pin(source, bridge)
    pins = baseline | {BRIDGE: bridge}
    require(len({row["source"] for row in pins.values()}) == len(pins), "duplicate activation source path")
    old_plan, old_inventory = A["build"](baseline)
    plan, inventory = A["build"](pins)
    expected_plan = deepcopy(old_plan)
    service, = (row for row in expected_plan["profiles"]["full"] if row["id"] == BRIDGE)
    service["image"] = bridge["oci_config_digest"]
    require(plan == expected_plan and inventory["profile_selections"] == old_inventory["profile_selections"],
            "activation changed beyond the Full n8n image")

    checked = [verified_bridge if role == BRIDGE else check_pin(source, pin) for role, pin in sorted(pins.items())]
    identity = {"observed_utc": datetime.now(timezone.utc).isoformat(), "release": I["RELEASE"], "target": I["TARGET"],
                "signed": False, "installed": False, "services_started": False}
    bindings = "".join(f"{r['role']}\t{r['source']}\t{r['size_bytes']}\t{r['sha256']}\t{r['oci_config_digest'] or '-'}\n"
                       for r in checked)
    files = {"input-bindings.tsv": bindings.encode("ascii"),
             "input-readback.json": json_bytes(identity | {"schema": "bunker.amd395-rc19-input-readback/v1", "rows": checked}),
             "amd395-rc19-services.json": json_bytes(plan)}
    handoff = identity | {"schema": "bunker.amd395-rc19-media-inputs/v1", "status": "ready_for_staging",
                          "model": inventory["model"], "verified_input_count": len(checked), "changed_binding": BRIDGE,
                          "profile_inventory": inventory["profile_inventory"], "component_evidence_sha256": receipts,
                          "files_sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()}}
    for name, raw in (*files.items(), ("handoff.json", json_bytes(handoff))):
        with (output / name).open("xb") as stream:
            stream.write(raw)
    return handoff


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source", "bindings-dir", "n8n-work", "output-dir"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = prepare(args.source, args.bindings_dir, args.n8n_work, args.output_dir)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"RC19 media-input preparation refused: {error}\n")
    print(f"{result['status']}: {result['verified_input_count']} verified assets")


if __name__ == "__main__":
    main()
