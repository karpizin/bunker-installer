#!/usr/bin/env python3
"""Verify the RC19 AMD managed Geo generation and its offline Valhalla component."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import threading
import time


V = runpy.run_path(str(Path(__file__).with_name("check-rc19-valhalla-full-wiring.py")))
D = V["D"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("media", "runtime", "input-readback"):
        parser.add_argument("--" + field, required=True, type=Path)
    parser.add_argument("--candidate-geo", type=Path, help="test a replacement without altering the staged medium")
    parser.add_argument("--candidate-geo-sha256")
    parser.add_argument("--candidate-geo-config")
    args = parser.parse_args()
    os.umask(0o077)
    network = D["namespace"]()
    media, runtime = (p.resolve(strict=True) for p in (args.media, args.runtime))
    require = D["require"]
    require(runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
            and not runtime.is_relative_to(media) and not any(runtime.iterdir()),
            "expected a private, empty component runtime outside the media")
    readback = D["read_json"](args.input_readback)
    require(readback.get("release") == D["RELEASE"] and readback.get("target") == "linux/amd64",
            "expected exact AMD RC19 input pins")
    assets = {}
    for role in (*D["GEO_PACKS"], "geo-public-trust", "geo-ru-addresses", "valhalla"):
        path, pin = V["artifact"](media, readback["rows"], role)
        assets[role] = pin | {"path": path.relative_to(media).as_posix()}
    if args.candidate_geo is not None:
        image_path = args.candidate_geo.resolve(strict=True)
        require(image_path == args.candidate_geo and image_path.is_file()
                and not image_path.is_relative_to(media)
                and D["DIGEST"].fullmatch(args.candidate_geo_config or ""), "invalid replacement image input")
        with image_path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == args.candidate_geo_sha256,
                    "replacement archive SHA-256 differs")
        assets["module-geo"] = {"size_bytes": image_path.stat().st_size,
                                "oci_config_digest": args.candidate_geo_config}
    else:
        require(not (args.candidate_geo_config or args.candidate_geo_sha256), "replacement image path is missing")
        image_path, assets["module-geo"] = V["artifact"](media, readback["rows"], "module-geo")
    graph_bytes = sum(D["ROUTE_MEMBERS"].values())
    before = shutil.disk_usage(runtime).free
    manifest = {"assets": assets, "activation": {"profiles": {"full": {"timeout_seconds": 720}}}}
    identity = {"scope": "full", "component": "geo-managed",
                "manifest_sha256": hashlib.sha256(args.input_readback.read_bytes()).hexdigest()}
    driver = D["Driver"](runtime, media, manifest, identity, network)
    driver.module_secret = secrets.token_hex(32)
    rows = [
        {"id": "valhalla", "port": D["VALHALLA_PORT"], "probe": "/status",
         "entrypoint": "/usr/local/bin/valhalla_service", "image": assets["valhalla"]["oci_config_digest"],
         "uid": 10001, "gid": 10001, "mounts": [], "argv": D["VALHALLA_COMMAND"], "env": {}},
        D["geo_service"](8098, assets["module-geo"]["oci_config_digest"], D["GEO_EXPANDED_BYTES"]),
    ]
    for row in rows:
        D["free_port"](row["port"])
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for name in ("logs", "state/valhalla", "state/module-geo"):
        (runtime / name).mkdir(mode=0o700, parents=True)
    minimum = before
    done = threading.Event()

    def observe():
        nonlocal minimum
        while not done.wait(0.2):
            minimum = min(minimum, shutil.disk_usage(runtime).free)

    sampler = threading.Thread(target=observe, daemon=True)
    sampler.start()
    try:
        rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
        require(rootless.stdout.strip() == "true", "expected a private rootless runtime")
        for row in rows:
            name, digest = row["id"], row["image"]
            driver.load_service_image(name, image_path if name == "module-geo" else driver.asset(name), digest)
            info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", digest)
            require(info.stdout.split() in ([digest, "linux", "amd64"], [digest[7:], "linux", "amd64"]),
                    "wrong image loaded: " + name)
        D["unpack_valhalla"](driver.asset(D["ROADS"]), runtime / "state/valhalla/graph", graph_bytes, driver.deadline)
        driver.prepare_geo(rows[1])
        ports = {row["id"]: row["port"] for row in rows}
        alive = {}
        for row in rows:
            name = row["id"]
            entry = {"id": name, "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + name}
            driver.state["entries"].append(entry)
            D["write_journal"](runtime, driver.state)
            env = {key: driver.expand(value, row, ports) for key, value in row["env"].items()}
            with (runtime / "logs" / (name + "-launch.log")).open("xb") as log:
                alive[name] = driver.container(row, entry, row["argv"], env, log)
            if name == "valhalla":
                D["probe"](row, min(driver.deadline, time.monotonic() + 60), alive[name], None)
            else:
                generation = driver.geo_ready(row, alive[name])
        routes = V["routes"](ports["valhalla"])
        require(all(check() for check in alive.values()), "Geo or Valhalla stopped during checks")
    finally:
        # Stop only entries proved to belong to this component run.
        try:
            driver.stop(rows)
        finally:
            done.set()
            sampler.join()
            after = shutil.disk_usage(runtime).free
            print(json.dumps({"free_before_bytes": before, "free_min_observed_bytes": min(minimum, after),
                              "free_after_bytes": after, "runtime": str(runtime)}, sort_keys=True), flush=True)
    print(json.dumps({"result": "pass", "kind": "geo-managed-content-component", "full_acceptance": False,
                      "replacement_geo_sha256": args.candidate_geo_sha256,
                      "generation_sha256": generation, "verified_packs": len(D["GEO_PACKS"]),
                      "valhalla_routes_km": routes, "ports_freed": True}, sort_keys=True))


if __name__ == "__main__":
    main()
