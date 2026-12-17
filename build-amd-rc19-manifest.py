#!/usr/bin/env python3
"""Hash the staged payload into an unsigned RC19 AMD kit manifest for review."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy


INSTALL = runpy.run_path(str(Path(__file__).with_name("install-amd-rc19.py")))
require = INSTALL["require"]


def bind_intake(manifest, plan, readback):
    require(type(readback) is dict and readback.get("schema") == "bunker.amd395-rc19-input-readback/v1"
            and readback.get("release") == manifest["release"] and readback.get("target") == manifest["target"]
            and type(readback.get("rows")) is list, "expected the exact AMD RC19 input readback")
    pinned = {}
    for row in readback["rows"]:
        require(type(row) is dict and type(row.get("role")) is str and row["role"] not in pinned, "ambiguous input binding")
        role = row["role"]
        require(row.get("status") == "matched", f"input binding not verified: {role}")
        payload = manifest["assets"].get(role)
        require(payload is not None and payload["sha256"] == row.get("sha256") == row.get("observed_sha256")
                and payload["size_bytes"] == row.get("size_bytes"), f"staged payload differs from the RC19 readback: {role}")
        pinned[role] = row
    require(set(pinned) == set(manifest["assets"]) - {INSTALL["DRIVER_ROLE"], INSTALL["PLAN_ROLE"]},
            "payload has unreviewed roles")
    for scope, rows in plan["profiles"].items():
        for service in rows:
            if "image" in service:
                carrier = {"wiki-multilingual": "embeddings", "protocolist-worker": "module-protocolist",
                           "memory-runtime-worker": "memory-runtime"}.get(service["id"], service["id"])
                require(service["image"] == pinned[carrier].get("oci_config_digest"),
                        f"service image is not the reviewed Linux readback: {service['id']}")
            if service["id"] == "module-coder":
                require(service["coder_job_config"] == pinned["coder-job"].get("oci_config_digest"),
                        "Coder job image is not the reviewed Linux readback")
            if service["id"] == "aura-home-console":
                port = manifest["activation"]["profiles"][scope]["gateway_port"]
                require(service["probe"] == "/api/healthz" and "gateway" in service["after"]
                        and service["env"].get("AURA_CONSOLE_VERSION") == "0.4.2"
                        and service["env"].get("AURA_UPSTREAM_URL") == f"http://127.0.0.1:{port}/v1/modules/aura-home",
                        "Aura Console 0.4.2 must bind to the prepared Gateway after it is ready")


def build(media, layout, *, readback=None):
    media = INSTALL["canonical_dir"](media)
    require(type(layout) is dict and set(layout) in ({"assets", "models", "profiles"},
                                                      {"assets", "models", "profiles", "activation"})
            and type(layout["assets"]) is dict, "invalid staging layout")
    if "activation" in layout:
        INSTALL["require_protocolist_model_roles"](layout["assets"].keys() & set(layout["profiles"]["full"]["assets"]))
        if type(readback) is dict and type(readback.get("rows")) is list:
            for row in readback["rows"]:
                if type(row) is dict and row.get("role") == "module-n8n":
                    INSTALL["reject_unusable_n8n"](row)
    assets = {}
    for role, relative in layout["assets"].items():
        require(INSTALL["path_name"](relative).startswith("payload/"), "asset must be inside payload/")
        digest = hashlib.sha256()
        count = 0
        with INSTALL["regular_file"](media, relative) as stream:
            before = os.fstat(stream.fileno())
            for block in iter(lambda: stream.read(INSTALL["BLOCK"]), b""):
                count += len(block)
                require(count <= before.st_size, "payload grew during manifest generation")
                digest.update(block)
            after = os.fstat(stream.fileno())
        require(count == before.st_size == after.st_size and before.st_mtime_ns == after.st_mtime_ns,
                "payload changed during manifest generation")
        assets[role] = {"path": relative, "sha256": digest.hexdigest(), "size_bytes": count}
    result = {"schema": INSTALL["SCHEMA"], "release": INSTALL["RELEASE"], "target": INSTALL["TARGET"],
              "host_class": INSTALL["HOST_CLASS"], "source_lock_sha256": INSTALL["SOURCE_LOCK"],
              "core_revision": INSTALL["CORE"], "assets": assets, "models": layout["models"], "profiles": layout["profiles"]}
    if "activation" in layout:
        result.update(schema=INSTALL["ACTIVATION_SCHEMA"], activation=layout["activation"])
    INSTALL["validate"](result)
    if "activation" in layout:
        driver_source = Path(__file__).with_name("amd395-rc19-activation-driver.py")
        require(hashlib.sha256(driver_source.read_bytes()).hexdigest() == assets[INSTALL["DRIVER_ROLE"]]["sha256"],
                "staged activation driver differs from the reviewed checkout")
        driver = runpy.run_path(str(driver_source))
        plan = driver["read_json"](media / INSTALL["PLAN_PATH"], digest=assets[INSTALL["PLAN_ROLE"]]["sha256"])
        for model in result["models"]:
            driver["validate_plan"](plan, result, "full", model)
        registry = assets[driver["REGISTRY_ROLE"]]
        document = driver["read_json"](media / registry["path"], limit=1 << 20, digest=registry["sha256"])
        driver["render_module_registry"](document, {row["id"]: row["port"] for row in plan["profiles"]["full"]})
        bind_intake(result, plan, readback)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media-root", required=True, type=Path)
    parser.add_argument("--layout", required=True, type=Path)
    parser.add_argument("--input-readback", type=Path)
    args = parser.parse_args()
    try:
        layout = json.loads(args.layout.read_bytes(), object_pairs_hook=INSTALL["TRUST"]["unique"])
        readback = None if args.input_readback is None else json.loads(
            args.input_readback.read_bytes(), object_pairs_hook=INSTALL["TRUST"]["unique"])
        print(json.dumps(build(args.media_root, layout, readback=readback), indent=2, sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError) as err:
        parser.exit(2, f"AMD RC19 manifest refused: {err}\n")


if __name__ == "__main__":
    main()
