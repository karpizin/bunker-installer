#!/usr/bin/env python3
"""Verify offline DataClerk hybrid search and real Gemma summaries on RC19 AMD without Radeon."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import threading
import time


HERE = Path(__file__).parent
A = runpy.run_path(str(HERE / "check-rc19-archivarius-wiring.py"))
V = runpy.run_path(str(HERE / "check-rc19-valhalla-full-wiring.py"))
D = A["D"]
REQUIRE = D["require"]
MODEL = "gemma-4-e4b-it-q6-k"


def fixture_summary_facts(rendered):
    # RC19's stock DataClerk summary instruction asks for Russian even for English input.
    budget, meeting = "\u0431\u044e\u0434\u0436\u0435\u0442", "\u0432\u0441\u0442\u0440\u0435\u0447"
    monday, thursday = "\u043f\u043e\u043d\u0435\u0434\u0435\u043b\u044c\u043d\u0438\u043a", "\u0447\u0435\u0442\u0432\u0435\u0440\u0433"
    parts = re.split(r"[.!?;\n]+", rendered.casefold())
    return (any(budget in part and monday in part and thursday not in part for part in parts)
            and any(meeting in part and thursday in part and monday not in part for part in parts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("carrier", "runtime", "media", "input-readback"):
        parser.add_argument("--" + field, required=True, type=Path)
    for field in ("sha256", "config"):
        parser.add_argument("--" + field, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    netns = D["namespace"]()
    runtime, media, carrier = (path.resolve(strict=True) for path in (args.runtime, args.media, args.carrier))
    REQUIRE(runtime == args.runtime and not runtime.is_relative_to(media)
            and runtime.stat().st_uid == os.geteuid()
            and runtime.stat().st_mode & 0o777 == 0o700 and not any(runtime.iterdir()),
            "expected new, private component state outside the media")
    REQUIRE(carrier == args.carrier and carrier.is_file() and D["DIGEST"].fullmatch(args.config),
            "expected a pinned DataClerk OCI archive")
    with carrier.open("rb") as stream:
        REQUIRE(hashlib.file_digest(stream, "sha256").hexdigest() == args.sha256, "DataClerk carrier differs")
    readback = D["read_json"](args.input_readback)
    REQUIRE(readback.get("release") == D["RELEASE"] and readback.get("target") == "linux/amd64",
            "expected exact AMD RC19 input pins")
    weights, weights_pin = V["artifact"](media, readback["rows"], "embedding-model")
    REQUIRE(weights_pin["sha256"] == D["MINILM_SHA"], "unexpected RC19 All-MiniLM weights")
    image, pin = V["artifact"](media, readback["rows"], "embeddings")
    vulkan, vulkan_pin = V["artifact"](media, readback["rows"], "vulkan-runtime")
    REQUIRE(vulkan.suffix == ".tar", "expected the pinned uncompressed Vulkan archive")
    model, model_pin = V["artifact"](media, readback["rows"], "model-" + MODEL)
    avail_kib = next(int(line.split()[1]) for line in Path("/proc/meminfo").read_text().splitlines()
                     if line.startswith("MemAvailable:"))
    REQUIRE(avail_kib * 1024 > model_pin["size_bytes"] + 2048 * 1024 * 1024,
            "insufficient available memory for the isolated CPU model check")
    scope = "full"
    driver = D["Driver"](runtime, media, {
        "assets": {"embedding-model": {"path": weights.relative_to(media).as_posix()}},
        "activation": {"profiles": {scope: {"timeout_seconds": 450}}},
    }, {"scope": scope, "model": MODEL, "component": "dataclerk", "carrier_sha256": args.sha256}, netns)
    before = shutil.disk_usage(runtime).free
    embed_port, store_port, bridge_port, model_port = 18201, 18202, 18203, 18204
    for port in (embed_port, store_port, bridge_port, model_port):
        D["free_port"](port)
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for directory in ("logs", "state"):
        (runtime / directory).mkdir(mode=0o700, parents=True)
    REQUIRE(driver.engine("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip() == "true",
            "expected private rootless Podman")
    minimum = before
    stop_sample = threading.Event()

    def observe():
        nonlocal minimum
        while not stop_sample.wait(0.2):
            minimum = min(minimum, shutil.disk_usage(runtime).free)

    def checked_image(name, source, digest):
        driver.load_service_image(name, source, digest)
        info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", digest).stdout.split()
        REQUIRE(info in ([digest, "linux", "amd64"], [digest[7:], "linux", "amd64"]), "wrong image loaded: " + name)

    rows = []

    def owned_entry(row):
        entry = {"id": row["id"], "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + row["id"]}
        rows.append(row)
        driver.state["entries"].append(entry)
        D["write_journal"](runtime, driver.state)
        return entry

    sampler = threading.Thread(target=observe, daemon=True)
    sampler.start()
    try:
        checked_image("dataclerk", carrier, args.config)
        embedding = pin["oci_config_digest"]
        checked_image("embeddings", image, embedding)
        embed_row = D["minilm_service"](embed_port, embedding)
        embed_args = [driver.expand(arg, embed_row, {}) for arg in embed_row["argv"]]
        with (runtime / "logs/embeddings-launch.log").open("xb") as log:
            emb_alive = driver.container(embed_row, owned_entry(embed_row), embed_args, embed_row["env"], log)
        D["probe"](embed_row, min(driver.deadline, time.monotonic() + 50), emb_alive, None)
        # Use the same shipped executable and weights, with an explicit CPU-only test adapter.
        unpacked = runtime / "inference"
        D["unpack"](vulkan, unpacked, "vulkan", vulkan_pin["size_bytes"], driver.deadline)
        executable = unpacked / "vulkan" / "llama-server"
        REQUIRE(executable.is_file(), "llama-server missing from the checked AMD64 archive")
        model_row = {"id": "vulkan", "port": model_port, "probe": "/health"}
        model_entry = {"id": "vulkan", "kind": "native"}
        driver.state["entries"].append(model_entry)
        rows.append(model_row)
        D["write_journal"](runtime, driver.state)
        with (runtime / "logs/gemma-cpu.log").open("xb") as log:
            model_alive = driver.spawn(model_entry, [
                str(executable), "--model", str(model), "--alias", MODEL, "--host", "127.0.0.1",
                "--port", str(model_port), "--device", "none", "--n-gpu-layers", "0", "--threads", "2",
                "--threads-batch", "2", "--ctx-size", "2048", "--parallel", "1", "--no-warmup",
                "--offline", "--jinja", "--reasoning-budget", "0", "--n-predict", "256",
            ], executable.parent, driver.env | {"LD_LIBRARY_PATH": str(executable.parent),
                                                "VK_DRIVER_FILES": "/dev/null", "VK_ICD_FILENAMES": "/dev/null"}, log)
        D["probe"](model_row, min(driver.deadline, time.monotonic() + 90), model_alive, None)
        for path in Path(f"/proc/{model_entry['pid']}/fd").iterdir():
            try:
                target = os.readlink(path)
            except FileNotFoundError:
                continue
            REQUIRE(not target.startswith("/dev/dri/"), "CPU-only verification unexpectedly opened a DRM device")
        served = A["request"](model_port, "GET", "/v1/models", 200)
        REQUIRE([item.get("id") for item in served.get("data", [])] == [MODEL],
                "the private model server did not advertise the selected Gemma")
        driver.module_secret = secrets.token_hex(32)
        bridge = D["dataclerk_service"](bridge_port, store_port, args.config)
        with (runtime / "logs/dataclerk-bridge-launch.log").open("xb") as log:
            pair_alive = driver.start_store_bridge(bridge, owned_entry(bridge), log,
                                                    {"embeddings": embed_port, "vulkan": model_port})
        D["probe"](bridge, min(driver.deadline, time.monotonic() + 50), pair_alive, None, status=204)
        key = driver.module_key("dataclerk")
        owner = A["fixture_token"](key, "rc19-fixture-owner", ["dataclerk.write", "dataclerk.read"], audience="dataclerk")
        other = A["fixture_token"](key, "rc19-fixture-other", ["dataclerk.read"], audience="dataclerk")
        request = A["request"]
        job = request(bridge_port, "POST", "/documents", 201, owner, {
            "title": "Synthetic budget report", "source_name": "rc19-budget-fixture.txt",
            "content": "The budget report is due on Monday. The meeting is scheduled for Thursday.",
        })
        REQUIRE(job["status"] == "succeeded", "DataClerk did not index the fixture")
        index_started = time.monotonic()
        index_deadline = min(driver.deadline, index_started + 30)
        while True:
            status = request(bridge_port, "GET", "/search/status", 200, owner)
            REQUIRE(status.get("schema_version") == "dataclerk.search-status/v1"
                    and status.get("lexical_ready") is True, "DataClerk did not report a valid search status")
            if status.get("hybrid_ready") is True and status.get("hybrid_state") == "ready":
                break
            REQUIRE(status.get("hybrid_ready") is False and status.get("hybrid_state") == "not_ready",
                    "DataClerk hybrid index is not configured as expected")
            REQUIRE(time.monotonic() < index_deadline, "DataClerk did not complete its background hybrid update")
            time.sleep(0.25)
        index_wait_ms = round(1000 * (time.monotonic() - index_started))
        query = {"query": "When is the budget report due?", "search_profile": "hybrid_v1", "limit": 4}
        result = request(bridge_port, "POST", "/search", 200, owner, query)
        REQUIRE(result.get("ok") is True and result.get("search_profile") == "hybrid_v1"
                and not result.get("search_fallback"), "DataClerk fell back from hybrid search")
        REQUIRE(any(src.get("document_id") == job["document_id"] for src in result.get("sources", []))
                and result.get("citations"), "hybrid reply did not cite the synthetic document")
        denied = request(bridge_port, "POST", "/search", 200, other, query)
        REQUIRE(not denied.get("sources") and not denied.get("citations"),
                "DataClerk disclosed another user's document in search")
        REQUIRE(request(bridge_port, "GET", "/summaries/status", 200, owner).get("configured") is True,
                "DataClerk did not configure the private Gemma endpoint")
        started = time.monotonic()
        summary = request(bridge_port, "POST", "/summaries", 202, owner, {
            "document_ids": [job["document_id"]], "idempotency_key": "rc19-amd-gemma-summary-fixture",
        })
        summary_path = "/summaries/" + summary["id"]
        while True:
            owner = A["fixture_token"](key, "rc19-fixture-owner", ["dataclerk.read"], audience="dataclerk")
            summary = request(bridge_port, "GET", summary_path, 200, owner)
            if summary["status"] == "succeeded":
                break
            REQUIRE(summary["status"] in {"queued", "running"},
                    f"Gemma summary failed: {summary.get('error', summary['status'])}")
            REQUIRE(model_alive() and time.monotonic() < min(started + 150, driver.deadline),
                    "Gemma summary did not complete in the component window")
            time.sleep(0.5)
        REQUIRE(fixture_summary_facts(summary.get("result", "")),
                "Gemma summary did not preserve the fixture's two distinct deadlines in Russian")
        request(bridge_port, "GET", summary_path, 404, other)
        REQUIRE(emb_alive() and pair_alive() and model_alive(), "owned service exited during the checks")
    finally:
        try:
            driver.stop(rows)
        finally:
            stop_sample.set()
            sampler.join()
            after = shutil.disk_usage(runtime).free
            print(json.dumps({"free_before_bytes": before, "free_min_observed_bytes": min(minimum, after),
                              "free_after_bytes": after}, sort_keys=True), flush=True)
    print(json.dumps({"result": "pass", "kind": "dataclerk-hybrid-and-gemma-summary-component", "full_acceptance": False,
                      "archive_sha256": args.sha256, "config_digest": args.config, "hybrid_without_fallback": True,
                      "summary_model": MODEL, "model_sha256": model_pin["sha256"],
                      "vulkan_runtime_sha256": vulkan_pin["sha256"], "summary_device": "cpu",
                      "summary_sha256": hashlib.sha256(summary["result"].encode()).hexdigest(),
                      "summary_ms": round((time.monotonic() - started) * 1000),
                      "observed_index_wait_ms": index_wait_ms,
                      "fixture_cited": True, "other_user_hidden": True, "ports_freed": True}, sort_keys=True))


if __name__ == "__main__":
    main()
