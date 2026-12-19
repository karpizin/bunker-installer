#!/usr/bin/env python3
"""Prepare the reviewed Media Library binding without writing media or signing."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import tarfile


HERE = Path(__file__).resolve().parent
PIPE = runpy.run_path(str(HERE / "build-rc19-amd64-after-wiki.py"))
PACK = runpy.run_path(str(HERE / "repair-rc19-mediaman-carrier.py"))
P, D, I = (PIPE[key] for key in ("PREP", "D", "I"))
require = D["require"]
ROLE = D["MEDIA_LIBRARY"]
BASE_MANIFEST = "db03dbcf895a83876723fce62a469e708238d81057683f26bce351f3a25aace5"
BASE_HANDOFF = "59c8ac28a75e8d551df56cf2d799fd49f22d8cba03ba876c76206d99ff77de67"
COMPONENT_SHA = "3073157ebe2951aa35b44e7f229ac8346623e296cfd959836f3669bd699d583a"
REPAIR_SHA = "f86e73f2821e999f477d389e570786ab7358a3b53ced2e804d469e5d02faddde"
FIXTURE = "ac7dcc99d18cc57a4f7d36b272d4993f6d560f2cf2f8652970078fb677d50e07"
CARRIER_SIZE = 265_973_760
CONTROLS = ("input-bindings.tsv", "input-readback.json", "amd395-rc19-services.json")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pinned(root, name, sha):
    raw = P["control"](root, name)
    require(digest(raw) == sha, f"{name} differs from reviewed SHA-256")
    return PIPE["decode"](raw)


def check_component(receipt):
    P["verify_fields"](receipt, {
        "result": "pass", "owned_stop_verified": True, "component_only": True, "installed": False,
        "manifest_sha256": BASE_MANIFEST, "tested_media_carrier_sha256": D["MEDIA_CARRIER_SHA"],
        "tested_media_oci_config": D["MEDIA_IMAGE"], "fixture_sha256": FIXTURE,
        "ready_roles": ["qdrant", "embeddings", ROLE], "anonymous_qdrant_http": 401, "anonymous_scan_http": 401,
        "scan": {"status": "completed", "added": 1, "errors": 0},
        "synthetic_enrichment": {"examined": 1, "matched": 1, "errors": 0, "no_match": 0},
        "point_count": 1, "dimensions": 384,
    }, "qualified Media Library component")
    require(I["HASH"].fullmatch(receipt.get("vector_sha256", "")), "missing vector readback SHA-256")
    P["verify_fields"](receipt["inputs"], {ROLE: PACK["PARENT_SHA"],
                                         D["MEDIA_TRANSPORT"]: D["MEDIA_TRANSPORT_SHA"]}, "verified Media Library inputs")
    P["verify_fields"](receipt["catalog"], {"match": True, "id": 1, "stable_id": "media:1", "vector_id": "media_1",
                                         "synthetic_provider_record_id": "rc19-synthetic-juniper"}, "matching catalog item")


def check_carrier(home, archive, repair_receipt, *, source):
    P["verify_fields"](repair_receipt, {
        "archive": str(archive), "sha256": D["MEDIA_CARRIER_SHA"], "size_bytes": CARRIER_SIZE,
        "oci_config_digest": D["MEDIA_IMAGE"], "parent_sha256": PACK["PARENT_SHA"],
        "parent_config": "sha256:" + PACK["PARENT_CONFIG"], "source_revision": PACK["REVISION"],
        "role": ROLE, "user": "module", "executed_image": False,
    }, "reviewed Media Library repair")
    row = P["check_pin"](home, {"role": ROLE, "source": source, "sha256": D["MEDIA_CARRIER_SHA"],
                              "size_bytes": CARRIER_SIZE, "oci_config_digest": D["MEDIA_IMAGE"]})
    with I["regular_file"](home, source) as stream, tarfile.open(fileobj=stream, mode="r:") as carrier:
        image, = json.loads(PACK["BASE"]["config_blob"](carrier, "manifest.json"))
        raw = PACK["BASE"]["config_blob"](carrier, image["Config"])
        require("sha256:" + digest(raw) == D["MEDIA_IMAGE"], "Media Library config changed")
        cfg = json.loads(raw)
        require(cfg["config"]["User"] == "module" and cfg["config"]["WorkingDir"] == "/app"
                and cfg["config"]["Labels"]["org.opencontainers.image.revision"] == PACK["REVISION"],
                "Media Library runtime user or source label changed")
    return row


def successor_plan(baseline, replacement, old_plan, old_inventory):
    P["verify_fields"](baseline[ROLE], {"sha256": PACK["PARENT_SHA"],
                                      "oci_config_digest": "sha256:" + PACK["PARENT_CONFIG"]}, "baseline Media Library")
    require(baseline[D["MEDIA_TRANSPORT"]]["sha256"] == D["MEDIA_TRANSPORT_SHA"], "baseline transport changed")
    pins = baseline | {ROLE: replacement}
    require(len(pins) == len({row["source"] for row in pins.values()}) == 70, "expected 70 distinct payload paths")
    plan, inventory = P["A"]["build"](pins)
    expected = deepcopy(old_plan)
    media, = (row for row in expected["profiles"]["full"] if row["id"] == ROLE)
    require(media["image"] == "sha256:" + PACK["PARENT_CONFIG"], "baseline Full Media Library image differs")
    media["image"] = D["MEDIA_IMAGE"]
    require(plan == expected and inventory["profile_inventory"]["basic"] == old_inventory["basic"]
            and ROLE not in inventory["profile_selections"]["basic"]
            and D["MEDIA_TRANSPORT"] not in inventory["profile_selections"]["basic"], "Basic or unrelated Full plan changed")
    return pins, plan, inventory


def prepare(home, intake, prior, repair, component, out):
    home = I["canonical_dir"](home)
    intake, prior, repair, component, out = map(P["private_dir"], (intake, prior, repair, component, out))
    require(len({intake, prior, repair, component, out}) == 5
            and all(path.parent == home for path in (intake, prior, repair, component, out)) and not any(out.iterdir()),
            "expected separate private AMD work directories")
    with PIPE["shared_lock"](intake):
        PIPE["preflight"]()
        report = {"release": I["RELEASE"], "target": I["TARGET"], "signed": False, "installed": False}
        phase = "mediaman_qualification"
        try:
            check_component(pinned(component, "component-receipt.json", COMPONENT_SHA))
            receipt = pinned(repair, "repair-receipt.json", REPAIR_SHA)
            archive = repair / "mediaman-rc19-linux-amd64-repaired.tar"
            replacement = check_carrier(home, archive, receipt, source=archive.relative_to(home).as_posix())
            phase = "baseline"
            pinned(prior / "review", I["MANIFEST"], BASE_MANIFEST)
            directory = P["private_dir"](prior / "prepared")
            handoff = pinned(directory, "handoff.json", BASE_HANDOFF)
            P["verify_fields"](handoff, {"status": "ready_for_staging", "verified_input_count": 70,
                                       "signed": False, "installed": False, "services_started": False}, "prior handoff")
            raw = {name: P["control"](directory, name) for name in CONTROLS}
            require(handoff["files_sha256"] == {name: digest(value) for name, value in raw.items()},
                    "prior handoff controls differ")
            baseline, _ = PIPE["STAGE"]["verified_payload"](
                list(P["V"]["parse_bindings"](raw[CONTROLS[0]].decode("ascii").splitlines())),
                PIPE["decode"](raw[CONTROLS[1]]))
            pins, plan, inventory = successor_plan(baseline, replacement, PIPE["decode"](raw[CONTROLS[2]]),
                                                   handoff["profile_inventory"])
            phase = "readback"
            checked = [replacement if role == ROLE else P["check_pin"](home, row) for role, row in sorted(pins.items())]
            identity = {key: handoff[key] for key in ("release", "target", "signed", "installed", "services_started")}
            identity["observed_utc"] = datetime.now(timezone.utc).isoformat()
            bindings = "".join(f"{r['role']}\t{r['source']}\t{r['size_bytes']}\t{r['sha256']}\t{r['oci_config_digest'] or '-'}\n"
                               for r in checked)
            evidence = {"repair_receipt_sha256": REPAIR_SHA, "component_receipt_sha256": COMPONENT_SHA}
            documents = {
                CONTROLS[0]: bindings.encode("ascii"),
                CONTROLS[1]: P["json_bytes"](identity | {"schema": "bunker.amd395-rc19-input-readback/v1", "rows": checked}),
                CONTROLS[2]: P["json_bytes"](plan),
            }
            phase = "write_controls"
            for name, value in documents.items():
                PIPE["LAYOUT"]["write_new"](out / name, value)
            PIPE["write"](out / "handoff.json", handoff | identity | {"superseded_binding": ROLE,
                          "mediaman_qualification": evidence, "profile_inventory": inventory["profile_inventory"],
                          "files_sha256": {name: digest(value) for name, value in documents.items()}})
            PIPE["LAYOUT"]["verified_controls"](out)
            return report | {"result": "ready_for_staging", "verified_input_count": len(checked), "changed_binding": ROLE,
                             "basic_selection_unchanged": True, "payloads_written": 0, "handoff": str(out / "handoff.json"),
                             "handoff_sha256": digest(P["control"](out, "handoff.json"))}
        except PIPE["FAILURES"] as error:
            PIPE["first_refusal"](out, report, phase, error)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("intake", "prior", "repair", "component", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        print(P["json_bytes"](prepare(Path.home().resolve(), args.intake, args.prior, args.repair,
                                      args.component, args.out)).decode("ascii"), end="")
    except PIPE["Busy"] as error:
        parser.exit(75, f"{error}\n")
    except PIPE["FAILURES"] as error:
        parser.exit(2, f"Media Library handoff refused: {error}\n")


if __name__ == "__main__":
    main()
