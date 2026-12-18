#!/usr/bin/env python3
"""Stage the qualified RC19 AMD successor without copying payloads or signing."""

import argparse
import hashlib
import os
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
PIPE = runpy.run_path(str(HERE / "build-rc19-amd64-after-wiki.py"))
P, D, I = (PIPE[key] for key in ("PREP", "D", "I"))
require = D["require"]
BASE_MANIFEST = "db03dbcf895a83876723fce62a469e708238d81057683f26bce351f3a25aace5"
HANDOFF = "d3b88ff13379d50e1f1584f6c8bbd4da413ed80a497aab5ace119945e9e40001"
PLAN = "bd2abbe2a560c1bc3bad1a6c0813045d1962518186807c8c32a98a5f80a27f57"
DRIVER = "8c4d1001258bf9d7ade0dc56d0030a70f75d6942be43a74e4ff14f5fd1fbe7dd"
# The retained registry readback predates the OpenClaw-only OCI storage change.
REGISTRY_DRIVER = "b2fa2851dddd97eeeb5466ff6c5cb76637c3b0754fe8130feae15b4cbdee0304"
REGISTRY = "89e817f12d90570d450236d8c6ea035857b10181d7dbe508a809e6cd37df4e13"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_receipt(root, name, sha256):
    raw = P["control"](root, name)
    require(digest(raw) == sha256, f"unreviewed {name} SHA-256")
    return PIPE["decode"](raw)


def verify_openclaw(receipt, journal, component):
    P["verify_fields"](receipt, {
        "result": "pass", "phase": None, "component_only": True, "installed": False,
        "gateway_launched": False, "startup_http": 200, "network_none": True,
        "readonly_root": True, "published_ports": 0, "owned_stop_verified": True,
        "dedicated_overlay": True, "experimental_overlay": False, "storage_driver": "overlay",
        "driver_sha256": DRIVER, "handoff_sha256": HANDOFF, "plan_sha256": PLAN,
        "base_manifest_sha256": BASE_MANIFEST, "openclaw_carrier_sha256": D["OPENCLAW_CARRIER_SHA"],
        "openclaw_config": D["OPENCLAW_IMAGE"], "transport_sha256": D["OPENCLAW_TRANSPORT_SHA"],
    }, "qualified OpenClaw")
    P["verify_fields"](receipt["observed"], {"uid": 1000, "gid": 1000, "model": D["OPENCLAW_MODEL"],
                           "interfaces": ["lo"], "cache_owned": True, "state_owned": True, "disable_flags": True,
                           "anonymous": 403, "wrong_credential": 403, "wrong_model": 403, "foreign_route": 404},
                       "OpenClaw isolation and denied requests")
    P["verify_fields"](journal["identity"], {"run_id": component.name, "scope": "full", "model": D["OPENCLAW_MODEL"],
                                           "prepared": str(component / "prepared")}, "owned OpenClaw journal")
    entries = journal["entries"]
    require([entry["id"] for entry in entries] == [D["OPENCLAW"], D["OPENCLAW_RELAY"]]
            and entries[0].get("store") == D["OPENCLAW_STORE"]
            and all(entry.get("stopped") is True for entry in entries), "the OpenClaw carrier and relay must both be stopped")


def verify_registry(receipt, pins):
    P["verify_fields"](receipt, {"result": "pass", "installed": False, "component_only": True,
                                "gateway_launched": False, "full_only": True, "original_asset_hardlink_verified": True,
                                "manifest_sha256": BASE_MANIFEST, "handoff_sha256": HANDOFF, "driver_sha256": REGISTRY_DRIVER,
                                "registry_sha256": pins[D["REGISTRY_ROLE"]]["sha256"], "registry_size": pins[D["REGISTRY_ROLE"]]["size_bytes"],
                                "negative_cases": {"altered_definition": "refused", "duplicate_port": "refused"}},
                       "AMD registry readback")
    require(set(receipt["routes"]) == set(D["STOCK_GATEWAY_ROUTES"])
            and set(receipt["dedicated_bindings"]) == {"coder", "memory", "openclaw"}, "incomplete Gateway binding readback")


def build(home, intake, prepared, component, registry, work, openclaw_sha):
    home = I["canonical_dir"](home)
    intake, prepared, component, registry, work = map(P["private_dir"], (intake, prepared, component, registry, work))
    require(len({intake, prepared, component, registry, work}) == 5
            and all(path.parent == home for path in (intake, prepared, component, registry, work)) and not any(work.iterdir()),
            "expected separate private AMD work directories")
    with PIPE["shared_lock"](intake):
        PIPE["preflight"]()
        report = {"release": I["RELEASE"], "target": I["TARGET"], "signed": False, "installed": False,
                  "staging_mode": "hardlink"}
        phase = "qualification"
        try:
            require(digest((HERE / "amd395-rc19-activation-driver.py").read_bytes()) == DRIVER,
                    "driver bytes differ from the qualified installer")
            openclaw = checked_receipt(component, "component-receipt.json", openclaw_sha)
            verify_openclaw(openclaw, PIPE["decode"](P["control"](component, D["JOURNAL"])), component)
            phase = "handoff"
            checked_receipt(prepared, "handoff.json", HANDOFF)
            _, pins, _, plan, plan_bytes = PIPE["LAYOUT"]["verified_controls"](prepared)
            require(digest(plan_bytes) == PLAN, "prepared service plan differs from the OpenClaw run")
            require(pins[D["OPENCLAW"]]["sha256"] == D["OPENCLAW_CARRIER_SHA"]
                    and pins[D["OPENCLAW"]]["oci_config_digest"] == D["OPENCLAW_IMAGE"]
                    and pins[D["OPENCLAW_TRANSPORT"]]["sha256"] == D["OPENCLAW_TRANSPORT_SHA"],
                    "OpenClaw carrier or relay binding differs")
            verify_registry(checked_receipt(registry, "registry-readback.json", REGISTRY), pins)
            for port in {p for rows in plan["profiles"].values() for row in rows for p in D["service_ports"](row)}:
                D["free_port"](port)
            phase = "stage"
            media, review = PIPE["stage_unsigned"](home, prepared, work, hardlink=True)
            phase = "unsigned_manifest"
            return PIPE["finish_unsigned"](prepared, work, media, review, {"basic": 300, "full": 900},
                                           report | {"handoff_sha256": HANDOFF, "driver_sha256": DRIVER,
                                                     "openclaw_receipt_sha256": openclaw_sha, "registry_receipt_sha256": REGISTRY})
        except PIPE["FAILURES"] as error:
            PIPE["first_refusal"](work, report, phase, error)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for role in ("intake", "prepared", "component", "registry", "work"):
        parser.add_argument("--" + role, type=Path, required=True)
    parser.add_argument("--openclaw-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        require(I["HASH"].fullmatch(args.openclaw_sha256), "expected the reviewed OpenClaw receipt SHA-256")
        print(P["json_bytes"](build(Path.home().resolve(), args.intake, args.prepared, args.component, args.registry,
                                    args.work, args.openclaw_sha256)).decode("ascii"), end="")
    except PIPE["Busy"] as error:
        parser.exit(75, f"{error}\n")
    except PIPE["FAILURES"] as error:
        parser.exit(2, f"Qualified successor refused: {error}\n")


if __name__ == "__main__":
    main()
