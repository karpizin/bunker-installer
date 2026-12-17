#!/usr/bin/env python3
"""Verify the frozen Full RU/ZH embedding service over loopback, without GPU or indexing."""

import argparse
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import runpy
import time


HERE = Path(__file__).parent
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("media", "runtime", "model", "input-readback", "staging-receipt"):
        parser.add_argument("--" + field, required=True, type=Path)
    args = parser.parse_args()
    media, runtime, model = (path.resolve(strict=True) for path in (args.media, args.runtime, args.model))
    require = D["require"]
    namespace = D["namespace"]()
    require(runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
            and not runtime.is_relative_to(media) and not any(runtime.iterdir()), "expected an empty private runtime")
    pins = D["read_json"](args.input_readback)
    receipt = D["read_json"](args.staging_receipt)
    require(all((item.get("release"), item.get("target")) == (D["RELEASE"], "linux/amd64")
                for item in (pins, receipt)), "incorrect AMD RC19 identity")
    image, = (row for row in pins["rows"] if row["role"] == "embeddings")
    weights, = (row for row in pins["rows"] if row["role"] == D["WIKI_E5_WEIGHTS"])
    require(model.stat().st_size == weights["size_bytes"] and weights["sha256"] == D["WIKI_E5_SHA"]
            and image["status"] == weights["status"] == "matched", "wrong embedding model or image provenance")
    with model.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == D["WIKI_E5_SHA"], "E5 weights differ from RC19")
    image = dict(image, path=receipt["assets"]["embeddings"])
    I["verify_asset"](media, image)
    manifest = {"assets": {"embeddings": image}, "activation": {"profiles": {"full": {"timeout_seconds": 150}}}}
    driver = D["Driver"](runtime, media, manifest, {"scope": "full", "component": "wiki-e5"}, namespace)
    service_asset = driver.asset
    driver.asset = lambda role: model if role == D["WIKI_E5_WEIGHTS"] else service_asset(role)
    row = D["wiki_e5_service"](15943, image["oci_config_digest"])
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    (runtime / "logs").mkdir(mode=0o700)
    D["free_port"](row["port"])
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
    require(rootless.stdout.strip() == "true", "expected a private rootless runtime")
    driver.load_service_image("embeddings", driver.asset("embeddings"), row["image"])
    image_info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", row["image"]).stdout.split()
    require(image_info in ([row["image"], "linux", "amd64"], [row["image"][7:], "linux", "amd64"]),
            "wrong embedding image loaded")
    entry = {"id": row["id"], "kind": "oci", "container": "rc19-" + driver.state["token"] + "-wiki-e5"}
    driver.state["entries"].append(entry)
    D["write_journal"](runtime, driver.state)
    try:
        with (runtime / "logs/start.log").open("xb") as log:
            argv = [driver.expand(arg, row, {}) for arg in row["argv"]]
            alive = driver.container(row, entry, argv, {}, log)
        D["probe"](row, min(driver.deadline, time.monotonic() + 40), alive, None)
        content = {"model": D["WIKI_E5_MODEL"], "input": [
            "query: \u0413\u0434\u0435 \u043d\u0430\u0445\u043e\u0434\u0438\u0442\u0441\u044f \u041c\u043e\u0441\u043a\u0432\u0430?",
            "query: \u5317\u4eac\u5728\u54ea\u91cc\uff1f",
        ]}
        client = http.client.HTTPConnection("127.0.0.1", row["port"], timeout=30)
        try:
            client.request("POST", "/v1/embeddings", json.dumps(content), {"Content-Type": "application/json"})
            response = client.getresponse()
            require(response.status == 200, f"E5 returned HTTP {response.status}")
            payload = json.loads(response.read(1 << 20))
            ru, zh = (item["embedding"] for item in payload["data"])
            require(payload["model"] == D["WIKI_E5_MODEL"] and ru != zh
                    and all(len(vector) == 384 and all(math.isfinite(v) for v in vector) and any(vector)
                            for vector in (ru, zh)), "E5 did not return two finite multilingual vectors")
        finally:
            client.close()
    finally:
        driver.stop([row])
    print(json.dumps({"result": "pass", "kind": "wiki-e5-embedding-component", "installed_acceptance": False,
                      "languages": ["ru", "zh"], "dimensions": 384, "model": D["WIKI_E5_MODEL"],
                      "generation": D["WIKI_E5_GENERATION"], "port_freed": True}, sort_keys=True))


if __name__ == "__main__":
    main()
