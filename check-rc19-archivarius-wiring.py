#!/usr/bin/env python3
"""Verify the RC19 AMD Archivarius bridge and its real local store."""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import time


D = runpy.run_path(str(Path(__file__).with_name("amd395-rc19-activation-driver.py")))


def fixture_token(key, user, scopes, *, audience="archivarius"):
    def encoded(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=")

    now = int(time.time())
    header = encoded(b'{"alg":"HS256","typ":"JWT"}')
    payload = encoded(json.dumps({
        "iss": "bunker-core", "aud": audience, "sub": user, "sid": "rc19-fixture",
        "scp": scopes, "iat": now, "exp": now + 60, "jti": secrets.token_hex(16),
    }).encode("ascii"))
    unsigned = header + b"." + payload
    decoded_key = base64.urlsafe_b64decode(key + "=")
    return (unsigned + b"." + encoded(hmac.digest(decoded_key, unsigned, "sha256"))).decode("ascii")


def request(port, method, path, status, token=None, data=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        conn.request(method, path, json.dumps(data) if data is not None else None, headers)
        response = conn.getresponse()
        D["require"](response.status == status, f"{method} {path} returned HTTP {response.status}, expected {status}")
        return json.loads(response.read(1 << 20))
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("carrier", "runtime"):
        parser.add_argument("--" + field, required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    require = D["require"]
    netns = D["namespace"]()
    carrier, runtime = (path.resolve(strict=True) for path in (args.carrier, args.runtime))
    require(carrier == args.carrier and carrier.is_file() and D["DIGEST"].fullmatch(args.config),
            "expected the pinned offline image and its config digest")
    require(runtime == args.runtime and runtime.stat().st_uid == os.geteuid()
            and runtime.stat().st_mode & 0o777 == 0o700 and not any(runtime.iterdir()),
            "expected new, private component state")
    with carrier.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == args.sha256,
                "Archivarius archive SHA-256 differs")
    scope = "full"
    identity = {"scope": scope, "component": "archivarius", "carrier_sha256": args.sha256}
    driver = D["Driver"](runtime, carrier.parent, {
        "activation": {"profiles": {scope: {"timeout_seconds": 200}}},
    }, identity, netns)
    before = shutil.disk_usage(runtime).free
    row = D["archivarius_service"](18092, 18192, args.config)
    for port in D["service_ports"](row):
        D["free_port"](port)
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for name in ("logs", "state"):
        (runtime / name).mkdir(mode=0o700)
    require(driver.engine("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip() == "true",
            "expected private rootless Podman")
    driver.load_service_image(row["id"], carrier, args.config)
    info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", args.config).stdout.split()
    require(info in ([args.config, "linux", "amd64"], [args.config[7:], "linux", "amd64"]), "wrong image loaded")
    driver.module_secret = secrets.token_hex(32)
    entry = {"id": row["id"], "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + row["id"]}
    driver.state["entries"].append(entry)
    D["write_journal"](runtime, driver.state)
    try:
        with (runtime / "logs/bridge-launch.log").open("xb") as log:
            alive = driver.start_store_bridge(row, entry, log, {})
        driver.archivarius_ready(row, alive, 60)
        key = driver.module_key("archivarius")
        owner = fixture_token(key, "rc19-fixture-owner", ["archivarius.read", "archivarius.write"])
        other = fixture_token(key, "rc19-fixture-other", ["archivarius.read"])
        content = "RC19 Archivarius synthetic checkpoint " + secrets.token_hex(12)
        document = {"filename": "rc19-fixture.txt", "path": "/rc19", "content": content}
        port = row["port"]
        request(port, "POST", "/documents", 401, data=document)
        job = request(port, "POST", "/documents", 201, owner, document)
        record = job["record_id"]
        require(job["status"] == "succeeded", "Archivarius did not persist the fixture")
        path = "/documents/" + record
        request(port, "GET", path, 404, other)
        stored = request(port, "GET", path, 200, owner)["result"]
        require(stored["owned"] and stored["content"] == content and stored["id"] == record,
                "Archivarius returned a different record")
        store, = (item for item in driver.state["entries"] if item["id"] == D["ARCHIVARIUS_STORE"])
        require(driver.container_status(store)[0] == "running", "owned store is not running")
        driver.engine("stop", "--time", "10", store["container"])
        require(driver.container_status(store)[0] == "exited", "owned store did not stop")
        D["free_port"](row["store_port"])
        driver.engine("start", store["container"])
        store_alive = lambda: (driver.container_status(store) or ("", None))[0] == "running"
        D["probe"]({"id": store["id"], "port": row["store_port"], "probe": "/api/health"},
                   min(driver.deadline, time.monotonic() + 30), store_alive, None)
        driver.archivarius_ready(row, alive, 30)
        owner = fixture_token(key, "rc19-fixture-owner", ["archivarius.read"])
        require(request(port, "GET", path, 200, owner)["result"] == stored,
                "Archivarius lost the record after restarting storage")
    finally:
        driver.stop([row])
    print(json.dumps({"result": "pass", "kind": "archivarius-component", "full_acceptance": False,
                      "archive_sha256": args.sha256, "config_digest": args.config,
                      "owned_write_read": True, "other_user_hidden": True, "store_restart_preserved": True,
                      "ports_freed": True, "free_before_bytes": before,
                      "free_after_bytes": shutil.disk_usage(runtime).free}, sort_keys=True))


if __name__ == "__main__":
    main()
