#!/usr/bin/env python3
"""Verify the frozen English Wiki snapshot in an isolated AMD Qdrant store."""

import argparse
import json
import os
from pathlib import Path
import runpy
import secrets


HERE = Path(__file__).parent
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("media", "runtime", "input-readback", "staging-receipt"):
        parser.add_argument("--" + field, required=True, type=Path)
    args = parser.parse_args()
    media, runtime = (path.resolve(strict=True) for path in (args.media, args.runtime))
    require = D["require"]
    namespace = D["namespace"]()
    require(runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
            and not runtime.is_relative_to(media) and not any(runtime.iterdir()), "expected an empty private runtime")
    pins = D["read_json"](args.input_readback)
    receipt = D["read_json"](args.staging_receipt)
    require(all((item.get("release"), item.get("target")) == (D["RELEASE"], "linux/amd64")
                for item in (pins, receipt)), "incorrect AMD RC19 identity")
    rows = {r["role"]: r for r in pins["rows"]}
    require(len(rows) == len(pins["rows"]) and rows["wiki-en"]["sha256"] == D["WIKI_EN_ZIM_SHA"]
            and rows[D["WIKI_EN_SNAPSHOT"]]["sha256"] == D["WIKI_EN_SNAPSHOT_SHA"],
            "snapshot and archive do not match the RC19 Wiki pins")
    assets = {}
    for role in ("qdrant", D["WIKI_EN_SNAPSHOT"]):
        row = rows[role]
        require(row["status"] == "matched" and row["sha256"] == row["observed_sha256"], f"unverified {role}")
        assets[role] = dict(row, path=receipt["assets"][role])
        I["verify_asset"](media, assets[role])
    manifest = {"assets": assets, "activation": {"profiles": {"basic": {"timeout_seconds": 600}}}}
    driver = D["Driver"](runtime, media, manifest, {"scope": "basic", "component": "qdrant-snapshot"}, namespace)
    driver.qdrant_key = secrets.token_hex(32)
    row = D["qdrant_service"](16333, rows["qdrant"]["oci_config_digest"])
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    (runtime / "logs").mkdir(mode=0o700)
    (runtime / "state").mkdir(mode=0o700)
    (runtime / "state/qdrant").mkdir(mode=0o700)
    D["free_port"](row["port"])
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
    require(rootless.stdout.strip() == "true", "expected a private rootless runtime")
    driver.load_service_image("qdrant", driver.asset("qdrant"), row["image"])
    image_info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", row["image"]).stdout.split()
    require(image_info in ([row["image"], "linux", "amd64"], [row["image"][7:], "linux", "amd64"]), "wrong image loaded")
    entry = {"id": "qdrant", "kind": "oci", "container": "rc19-" + driver.state["token"] + "-qdrant"}
    driver.state["entries"].append(entry)
    D["write_journal"](runtime, driver.state)
    try:
        with (runtime / "logs/start.log").open("xb") as log:
            env = {key: driver.expand(value, row, {}) for key, value in row["env"].items()}
            alive = driver.container(row, entry, [], env, log)
        proof = driver.restore_english_wiki(row, alive)
    finally:
        driver.stop([row])
    print(json.dumps({"result": "pass", "kind": "qdrant-english-snapshot-component", "installed_acceptance": False,
                      "port_freed": True, **proof}, sort_keys=True))


if __name__ == "__main__":
    main()
