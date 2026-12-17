#!/usr/bin/env python3
"""Qualify the pinned RC19 AMD n8n pair without starting an installed profile."""

import argparse
import json
import os
from pathlib import Path
import runpy
import secrets
import sys
import time


HERE = Path(__file__).parent
V = runpy.run_path(str(HERE / "check-rc19-valhalla-full-wiring.py"))
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))
D = V["D"]
require = D["require"]
PORTS = {D["N8N_ENGINE"]: 18096, D["N8N_BRIDGE"]: 18097}


def bridge_candidate(path, media, runtime, digest, config):
    require(path.is_absolute() and path.resolve(strict=True) == path and path.is_file()
            and path.stat().st_uid == os.geteuid() and not path.is_relative_to(media)
            and not path.is_relative_to(runtime), "expected a separate, owned repaired bridge archive")
    require(I["HASH"].fullmatch(digest) and D["DIGEST"].fullmatch(config), "invalid bridge archive or OCI digest")
    I["reject_unusable_n8n"]({"sha256": digest, "oci_config_digest": config})
    I["verify_asset"](path.parent, {"path": path.name, "sha256": digest, "size_bytes": path.stat().st_size})
    return {"sha256": digest, "oci_config_digest": config}


def qualify(driver, engine_path, engine_pin, bridge_path, bridge_pin):
    engine, bridge = D["N8N_ENGINE"], D["N8N_BRIDGE"]
    rows = (D["n8n_engine_service"](PORTS[engine], engine_pin["oci_config_digest"]),
            D["unenrolled_service"](bridge, PORTS[bridge], bridge_pin["oci_config_digest"]))
    for row in rows:
        D["free_port"](row["port"])
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for path in ("logs", f"state/{engine}", f"state/{bridge}"):
        (driver.root / path).mkdir(mode=0o700, parents=True)
    driver.prepare_unenrolled_n8n()
    driver.module_secret = secrets.token_hex(32)
    require(driver.engine("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip() == "true",
            "expected a private rootless Podman store")
    for row, archive in zip(rows, (engine_path, bridge_path)):
        name, image = row["id"], row["image"]
        driver.load_service_image(name, archive, image)
        found = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", image).stdout.split()
        require(len(found) == 3 and found[0].removeprefix("sha256:") == image.removeprefix("sha256:")
                and found[1:] == ["linux", "amd64"], f"wrong Linux AMD64 OCI config for {name}")

    component_result = {"proof": "component_only", "installed": False, "workflow_executed": False,
                        "engine": engine_pin, "bridge": bridge_pin, "ports": PORTS}
    started = []
    first = None
    try:
        for row in rows:
            name = row["id"]
            entry = {"id": name, "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + name}
            driver.state["entries"].append(entry)
            D["write_journal"](driver.root, driver.state)
            argv = [driver.expand(value, row, PORTS) for value in row["argv"]]
            env = {key: driver.expand(value, row, PORTS) for key, value in row["env"].items()}
            private = {"N8N_ENCRYPTION_KEY": secrets.token_hex(32)} if name == engine else None
            with (driver.root / "logs" / f"{name}.log").open("xb") as log:
                alive = driver.container(row, entry, argv, env, log, secrets_env=private)
            started.append(alive)
            deadline = min(driver.deadline, time.monotonic() + 90)
            if name == engine:
                D["probe"](row, deadline, alive, None)
            else:
                D["probe"](row, deadline, alive, None, status=204,
                           headers={D["UNENROLLED_HEADERS"][bridge]: "unenrolled"})
        require(all(check() for check in started), "an owned member of the n8n pair stopped before receipt")
        component_result.update(engine_ready=True, bridge_ready=True, mode="unenrolled")
    except Exception as error:
        first = error
        raise
    finally:
        try:
            driver.stop(rows)
        except Exception as stop_error:
            if first is None:
                raise
            print(f"n8n component teardown also refused: {stop_error}", file=sys.stderr)
    return component_result | {"result": "pass", "owned_stop_verified": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("media", "runtime", "input-readback", "bridge"):
        parser.add_argument("--" + flag, required=True, type=Path)
    for flag in ("bridge-sha256", "bridge-config"):
        parser.add_argument("--" + flag, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    network = D["namespace"]()
    media, runtime = (p.resolve(strict=True) for p in (args.media, args.runtime))
    require(runtime == args.runtime and not runtime.is_relative_to(media)
            and runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
            and not any(runtime.iterdir()), "expected a new private runtime outside the media")
    binding = D["read_json"](args.input_readback)
    require(binding.get("schema") == "bunker.amd395-rc19-input-readback/v1" and binding.get("release") == D["RELEASE"]
            and binding.get("target") == "linux/amd64", "expected the exact AMD RC19 intake readback")
    engine_path, engine = V["artifact"](media, binding["rows"], D["N8N_ENGINE"])
    require(D["DIGEST"].fullmatch(engine.get("oci_config_digest") or ""), "missing n8n engine image pin")
    bridge = bridge_candidate(args.bridge, media, runtime, args.bridge_sha256, args.bridge_config)
    scope = "full"
    manifest = {"activation": {"profiles": {scope: {"timeout_seconds": 360}}}}
    driver = D["Driver"](runtime, media, manifest, {"scope": scope, "component": "n8n-pair"}, network)
    result = qualify(driver, engine_path, {key: engine[key] for key in bridge}, args.bridge, bridge)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
