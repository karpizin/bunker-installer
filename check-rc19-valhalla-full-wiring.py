#!/usr/bin/env python3
"""Verify the AMD Full road daemon against the staged graph, without installing Full."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import time


HERE = Path(__file__).parent
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
ROUTES = {
    "RU": ((55.766, 37.605), (55.758, 37.614)),
    "BY": ((53.9045, 27.560), (53.915, 27.589)),
    "LT": ((54.686, 25.279), (54.699, 25.280)),
    "LV": ((56.950, 24.117), (56.964, 24.133)),
    "EE": ((59.438, 24.754), (59.424, 24.752)),
}


def artifact(media, bindings, role):
    row, = (row for row in bindings if row["role"] == role)
    path = media / "payload" / role / Path(row["source"]).name
    D["require"](path.resolve(strict=True) == path and path.is_file() and path.stat().st_size == row["size_bytes"],
                 f"staged {role} has changed size or location")
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    D["require"](row["status"] == "matched" and digest == row["sha256"] == row["observed_sha256"],
                 f"staged {role} differs from AMD RC19 intake")
    return path, row


def routes(port):
    results = {}
    for country, points in ROUTES.items():
        query = {"locations": [{"lat": lat, "lon": lon, "type": "break"} for lat, lon in points],
                 "costing": "auto", "units": "kilometers", "language": "en-US",
                 "directions_type": "instructions", "costing_options": {"auto": {}}}
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            client.request("POST", "/route", json.dumps(query), {"Content-Type": "application/json"})
            response = client.getresponse()
            payload = json.loads(response.read(1 << 20))
            D["require"](response.status == 200,
                         f"Valhalla refused the local {country} route: HTTP {response.status}, "
                         f"code={payload.get('error_code')}, detail={payload.get('error')}")
            trip = payload["trip"]
            distance = trip["summary"]["length"]
            D["require"](trip["status"] == 0 and trip["units"] == "kilometers" and trip["legs"]
                         and 0 < distance < 25, f"unexpected Valhalla route for {country}")
            results[country] = distance
        finally:
            client.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("media", "runtime", "input-readback"):
        parser.add_argument("--" + field, required=True, type=Path)
    args = parser.parse_args()
    media = args.media.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    namespace = D["namespace"]()
    D["require"](runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
                 and not runtime.is_relative_to(media) and not any(runtime.iterdir()),
                 "expected a private, empty component runtime outside the media")
    readback = D["read_json"](args.input_readback)
    D["require"](readback.get("release") == D["RELEASE"] and readback.get("target") == "linux/amd64",
                 "expected exact AMD RC19 input pins")
    road, _ = artifact(media, readback["rows"], D["ROADS"])
    image, pin = artifact(media, readback["rows"], "valhalla")
    digest = pin["oci_config_digest"]
    budget = sum(D["ROUTE_MEMBERS"].values())
    manifest = {"activation": {"profiles": {"full": {"timeout_seconds": 180}}}}
    driver = D["Driver"](runtime, media, manifest, {"scope": "full", "component": "valhalla"}, namespace)
    row = {"id": "valhalla", "port": D["VALHALLA_PORT"], "probe": "/status",
           "entrypoint": "/usr/local/bin/valhalla_service", "image": digest,
           "uid": 10001, "gid": 10001, "mounts": []}
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for path in ("logs", "state/valhalla"):
        (runtime / path).mkdir(mode=0o700, parents=True)
    D["free_port"](row["port"])
    D["unpack_valhalla"](road, runtime / "state/valhalla/graph", budget, driver.deadline)
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
    D["require"](rootless.stdout.strip() == "true", "expected a private rootless runtime")
    driver.load_service_image("valhalla", image, digest)
    info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", digest).stdout.split()
    D["require"](info in ([digest, "linux", "amd64"], [digest[7:], "linux", "amd64"]), "wrong image loaded")
    entry = {"id": "valhalla", "kind": "oci", "container": "rc19-" + driver.state["token"] + "-valhalla"}
    driver.state["entries"].append(entry)
    D["write_journal"](runtime, driver.state)
    try:
        with (runtime / "logs/start.log").open("xb") as log:
            alive = driver.container(row, entry, D["VALHALLA_COMMAND"], {}, log)
        D["probe"](row, min(driver.deadline, time.monotonic() + 60), alive, None)
        results = routes(row["port"])
        D["require"](alive(), "Valhalla stopped during route checks")
    finally:
        driver.stop([row])
    print(json.dumps({"result": "pass", "kind": "valhalla-http-component", "full_acceptance": False,
                      "routes_km": results, "port_freed": True, "runtime": str(runtime)}, sort_keys=True))


if __name__ == "__main__":
    main()
