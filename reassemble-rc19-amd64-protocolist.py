#!/usr/bin/env python3
"""Rebuild private unsigned RC19 media from the independently qualified Protocolist repair."""

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
PIPE = runpy.run_path(str(HERE / "build-rc19-amd64-after-wiki.py"))
PACK = runpy.run_path(str(HERE / "repair-rc19-protocolist-carrier.py"))
SUMMARY = runpy.run_path(str(HERE / "build-rc19-protocolist-summary-carrier.py"))
P, D, I = (PIPE[key] for key in ("PREP", "D", "I"))
require = D["require"]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def qualified_repair(receipt):
    P["verify_fields"](receipt, {
        "result": "pass", "owned_stop_verified": True, "component_only": True, "installed": False,
        "module-protocolist_ready": True, "protocolist-worker_ready": True, "gateway_started": True,
        "gemma_inference": True, "selected_model_config_only": D["OPENCLAW_MODEL"],
        "carrier_sha256": D["PROTOCOLIST_CARRIER_SHA"], "carrier_config": D["PROTOCOLIST_IMAGE"],
        "carrier_source": SUMMARY["SOURCE"], "requested_output_language": "en",
        "worker_observed_input_budget": 16_384, "output_tokens": 4_096, "deadline_attached_to_report": True,
        "grant_mount_worker_only": True, "models_read_only": True,
    }, "qualified Protocolist component")
    require(type(receipt.get("gateway_worker_calls")) is int and receipt["gateway_worker_calls"] > 0
            and I["HASH"].fullmatch(receipt.get("summary_sha256", "")),
            "component receipt is missing attributable generation or summary evidence")


def reassemble(home, intake, prior, repair, component, work, handoff_sha):
    home = I["canonical_dir"](home)
    intake, prior, repair, component, work = map(P["private_dir"], (intake, prior, repair, component, work))
    require(all(path.parent == home for path in (intake, prior, repair, component, work))
            and len({intake, prior, repair, component, work}) == 5 and not any(work.iterdir()),
            "expected separate private AMD work directories")
    with PIPE["shared_lock"](intake):
        PIPE["preflight"]()
        report = {"release": I["RELEASE"], "target": I["TARGET"], "signed": False, "installed": False,
                  "staging_mode": "hardlink"}
        phase = "protocolist_qualification"
        try:
            component_raw = P["control"](component, "component-receipt.json")
            qualified_repair(PIPE["decode"](component_raw))
            repair_raw = P["control"](repair, "repair-receipt.json")
            repaired = PIPE["decode"](repair_raw)
            archive = repair / "protocolist-rc19-linux-amd64-summary.tar"
            P["verify_fields"](repaired, {
                "archive": str(archive), "sha256": D["PROTOCOLIST_CARRIER_SHA"], "oci_config_digest": D["PROTOCOLIST_IMAGE"],
                "source_revision": SUMMARY["SOURCE"], "source_export_sha256": SUMMARY["SOURCE_SHA"],
                "parent_sha256": SUMMARY["PARENT_SHA"], "parent_config": "sha256:" + SUMMARY["PARENT_CONFIG"],
                "user": "protocolist", "executed_image": False,
            }, "reviewed summary archive")
            phase = "readback"
            prior_prepared = P["private_dir"](prior / "prepared")
            handoff_raw = P["control"](prior_prepared, "handoff.json")
            require(digest(handoff_raw) == handoff_sha, "prior handoff differs from the reviewed digest")
            handoff = PIPE["decode"](handoff_raw)
            names = ("input-bindings.tsv", "input-readback.json", "amd395-rc19-services.json")
            old = {name: P["control"](prior_prepared, name) for name in names}
            require(handoff["status"] == "ready_for_staging" and handoff["verified_input_count"] == 70
                    and handoff["files_sha256"] == {name: digest(raw) for name, raw in old.items()},
                    "the prior handoff controls do not match")
            baseline, _ = PIPE["STAGE"]["verified_payload"](
                list(P["V"]["parse_bindings"](old[names[0]].decode("ascii").splitlines())), PIPE["decode"](old[names[1]]))
            role = D["PROTOCOLIST_API"]
            require(baseline[role]["sha256"] == PACK["PARENT_SHA"]
                    and baseline[role]["oci_config_digest"] == "sha256:" + PACK["PARENT_CONFIG"], "wrong prior Protocolist pin")
            pins = baseline | {role: {"role": role, "source": archive.relative_to(home).as_posix(),
                    "size_bytes": repaired["size_bytes"], "sha256": repaired["sha256"],
                    "oci_config_digest": repaired["oci_config_digest"]}}
            require(len({pin["source"] for pin in pins.values()}) == 70, "duplicate source pin")
            plan, inventory = P["A"]["build"](pins)
            expected_plan = deepcopy(PIPE["decode"](old[names[2]]))
            for entry in expected_plan["profiles"]["full"]:
                if entry["id"] in {role, D["PROTOCOLIST_WORKER"]}:
                    entry["image"] = D["PROTOCOLIST_IMAGE"]
            require(plan == expected_plan, "service plan changed outside the Protocolist image pair")
            checked = [P["check_pin"](home, pin) for pin in pins.values()]
            identity = {key: handoff[key] for key in ("release", "target", "signed", "installed", "services_started")}
            identity["observed_utc"] = datetime.now(timezone.utc).isoformat()
            bindings = "".join(f"{r['role']}\t{r['source']}\t{r['size_bytes']}\t{r['sha256']}\t{r['oci_config_digest'] or '-'}\n"
                               for r in checked)
            readback = identity | {"schema": "bunker.amd395-rc19-input-readback/v1", "rows": checked}
            files = {names[0]: bindings.encode("ascii"), names[1]: P["json_bytes"](readback), names[2]: P["json_bytes"](plan)}
            prepared = work / "prepared"
            prepared.mkdir(mode=0o700)
            for name, raw in files.items():
                PIPE["LAYOUT"]["write_new"](prepared / name, raw)
            qualification = {"repair_receipt_sha256": digest(repair_raw), "component_receipt_sha256": digest(component_raw)}
            PIPE["write"](prepared / "handoff.json", handoff | identity | {"files_sha256": {n: digest(raw) for n, raw in files.items()},
                         "profile_inventory": inventory["profile_inventory"], "superseded_binding": role,
                         "protocolist_qualification": qualification})
            phase = "stage"
            media, review = PIPE["stage_unsigned"](home, prepared, work, hardlink=True)
            phase = "unsigned_manifest"
            return PIPE["finish_unsigned"](prepared, work, media, review, {"basic": 300, "full": 600},
                                           report | {"changed_role": role, "protocolist_qualification": qualification})
        except PIPE["FAILURES"] as error:
            PIPE["first_refusal"](work, report, phase, error)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("intake", "prior", "repair", "component", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--handoff-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        result = reassemble(Path.home().resolve(), args.intake, args.prior, args.repair,
                            args.component, args.work, args.handoff_sha256)
    except PIPE["Busy"] as error:
        parser.exit(75, f"{error}\n")
    except PIPE["FAILURES"] as error:
        parser.exit(2, f"Unsigned rebuild refused: {error}\n")
    print(P["json_bytes"](result).decode("ascii"), end="")


if __name__ == "__main__":
    main()
