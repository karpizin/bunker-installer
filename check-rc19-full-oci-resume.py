#!/usr/bin/env python3
"""Qualify the Full driver's retained OCI store with a tiny real Qdrant fixture."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import sqlite3
import time
from contextlib import closing


PRIOR = "6ef0917e713b3e380797cebe92df76dc29fe3b492652b72562c98b47e57d283b"
MODEL = "gemma-4-e4b-it-q6-k"
COLLECTION = "/collections/f20_resume_fixture"
POINT = {"id": 1, "vector": [1.0, 0.0, 0.0, 0.0], "payload": {"marker": "RC19-F20-synthetic"}}


def db_paths(root):
    db = root / "oci/db.sql"
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection:
        rows = connection.execute("SELECT TmpDir,GraphRoot,RunRoot,GraphDriver FROM DBConfig").fetchall()
    expected = (str(root / "xdg-run/libpod/tmp"), str(root / "oci"), str(root / "oci-run"), "vfs")
    if rows != [expected]:
        raise ValueError("unexpected retained Qdrant store DBConfig")
    return list(rows[0])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("first", "resume", "retry"))
    for key in ("root", "media", "candidate"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    tools = Path(__file__).resolve().parent
    I = runpy.run_path(str(tools / "install-amd-rc19.py"))
    D = runpy.run_path(str(tools / "amd395-rc19-activation-driver.py"))
    require = D["require"]
    root = D["owned_state_dir"](args.root)
    media = I["canonical_dir"](args.media)
    require(os.statvfs(media).f_flag & os.ST_RDONLY, "use the privately read-only signed media")
    I["check_host"]()
    netns = D["namespace"]()
    old, _ = I["read_trust"](media, PRIOR)
    raw = args.candidate.read_bytes()
    candidate = I["validate"](json.loads(raw))
    expected = json.loads(json.dumps(old))
    driver = (tools / "amd395-rc19-activation-driver.py").read_bytes()
    expected["assets"][I["DRIVER_ROLE"]].update(sha256=hashlib.sha256(driver).hexdigest(), size_bytes=len(driver))
    require(candidate == expected and raw == I["TRUST"]["canonical"](candidate), "candidate differs beyond the reviewed driver")
    plan = D["read_json"](media / old["assets"][I["PLAN_ROLE"]]["path"], digest=old["assets"][I["PLAN_ROLE"]]["sha256"])
    rows = D["validate_plan"](plan, candidate, "full", MODEL)
    row, = (value for value in rows if value["id"] == "qdrant")
    I["verify_asset"](media, old["assets"]["qdrant"])
    I["verify_asset"](media, old["assets"]["wiki-en-snapshot"])
    first = root / "amd-rc19-q1"
    runtime = first if args.phase == "first" else root / ("amd-rc19-q3" if args.phase == "retry" else "amd-rc19-q2")
    prior = root / "first.json"
    require(not (root / (args.phase + ".json")).exists(), "preserve previous component results")
    fixture_sha = hashlib.sha256(raw).hexdigest()
    if args.phase == "retry":
        # Reuse the stopped synthetic fixture from the first refusal without
        # recopying its image. This is a changed-driver diagnostic, not a
        # cross-manifest product resume or acceptance receipt.
        original, _ = I["read_trust"](media, PRIOR)
        fixture_raw = (root / "F20-local-unsigned-manifest.json").read_bytes()
        fixture = json.loads(fixture_raw)
        original_driver = (root / "amd395-rc19-activation-driver.py").read_bytes()
        original["assets"][I["DRIVER_ROLE"]].update(sha256=hashlib.sha256(original_driver).hexdigest(), size_bytes=len(original_driver))
        require(fixture == original and fixture_raw == I["TRUST"]["canonical"](fixture)
                and fixture != candidate and (root / "resume.stderr").stat().st_size > 0,
                "changed-driver diagnostic requires the preserved first refusal")
        fixture_sha = hashlib.sha256(fixture_raw).hexdigest()
    if args.phase != "first":
        saved = json.loads(prior.read_bytes())
        require(saved["result"] == "pass" and saved["stopped"] and saved["manifest_sha256"] == fixture_sha,
                "the first component generation was not cleanly stopped")
        require(saved["namespace"] != list(netns), "resume must use a fresh isolated namespace")
    runtime.mkdir(mode=0o700)
    identity = {"release": I["RELEASE"], "prepared": str(media), "scope": "full", "model": MODEL,
                "manifest_sha256": fixture_sha, "run_id": runtime.name}
    service = D["Driver"](runtime, media, candidate, identity, netns,
                          resume_state=first / "state" if args.phase != "first" else None)
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(service.env[key]).mkdir(mode=0o700)
    (runtime / "logs").mkdir(mode=0o700)
    if args.phase == "first":
        service.state_root.mkdir(mode=0o700)
        (service.state_root / "qdrant").mkdir(mode=0o700)
    else:
        service.prepare_resume_podman_runtime()
    service.installation_credentials()
    service.deadline = time.monotonic() + 180
    D["free_port"](row["port"])
    if args.phase == "first":
        service.load_service_image("qdrant", service.asset("qdrant"), row["image"])
    else:
        require(db_paths(first) == saved["db_paths"], "retained Podman configuration changed")
        require(not service.engine("ps", "--format", "{{.ID}}").stdout.strip(), "a predecessor container remains active")
    require(service.engine("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip() == "true", "expected rootless Podman")
    details = service.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", row["image"]).stdout.split()
    require(details in ([row["image"], "linux", "amd64"], [row["image"][7:], "linux", "amd64"]), "wrong Qdrant image")
    entry = {"id": "qdrant", "kind": "oci", "container": "rc19-" + service.state["token"] + "-qdrant"}
    env = {key: service.expand(value, row, {"qdrant": row["port"]}) for key, value in row["env"].items()}
    stopped = False
    write_calls = []
    try:
        with (runtime / "logs/qdrant.log").open("xb") as log:
            alive = service.container(row, entry, row["argv"], env, log)
        end = time.monotonic() + 30
        while True:
            require(alive() and time.monotonic() < end, "component Qdrant did not start")
            try:
                service.qdrant_query(row, "GET", "/collections")
                break
            except (OSError, http.client.HTTPException):
                time.sleep(.2)
        if args.phase == "first":
            service.qdrant_query(row, "PUT", COLLECTION, data={"vectors": {"size": 4, "distance": "Cosine"}})
            write_calls.append("create")
            service.qdrant_query(row, "PUT", COLLECTION + "/points?wait=true", data={"points": [POINT]})
            write_calls.append("upsert")
        actual = service.qdrant_query(row, "GET", COLLECTION + "/points/1")
        count = service.qdrant_query(row, "POST", COLLECTION + "/points/count", data={"exact": True})["count"]
        require(count == 1 and actual["id"] == POINT["id"] and actual["payload"] == POINT["payload"], "retained fixture point differs")
        storage = service.state_root / "qdrant/storage"
        inode = [storage.stat().st_dev, storage.stat().st_ino]
        if args.phase != "first":
            require(inode == saved["storage_inode"] and not write_calls, "component rebuilt its state")
        service.qdrant_query(row, "GET", COLLECTION, status=401, authenticated=False)
    finally:
        status = service.container_status(entry)
        if status and status[0] in {"running", "initialized"}:
            service.engine("stop", "--time", "10", entry["container"])
        stopped = not service.engine("ps", "--format", "{{.ID}}").stdout.strip()
        require(stopped, "owned component still has active containers")
    D["wait_for_stopped_ports"]([row["port"]], time.monotonic() + 30)
    receipt = {"result": "pass", "component_only": True, "phase": args.phase, "manifest_sha256": identity["manifest_sha256"],
               "candidate_manifest_sha256": hashlib.sha256(raw).hexdigest(), "changed_driver_diagnostic": args.phase == "retry",
               "namespace": list(netns), "storage_inode": inode, "exact_points": count, "write_calls": write_calls,
               "db_paths": db_paths(first), "stopped": stopped, "used_same_image": True}
    with (root / (args.phase + ".json")).open("x") as output:
        json.dump(receipt, output, sort_keys=True)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
