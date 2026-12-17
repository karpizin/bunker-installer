#!/usr/bin/env python3
"""Measure stock RC19 RU/ZH indexing on a private AMD filesystem."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import subprocess
import threading
import time
from threading import Lock
from types import SimpleNamespace


V = runpy.run_path(str(Path(__file__).with_name("check-rc19-valhalla-full-wiring.py")))
D = V["D"]
REQUIRE = D["require"]


def allocated(path):
    seen = set()
    total = 0
    for folder, dirs, names in os.walk(path, followlinks=False):
        for file in [Path(folder), *(Path(folder) / name for name in (*dirs, *names))]:
            try:
                st = file.lstat()
            except FileNotFoundError:
                continue
            key = st.st_dev, st.st_ino
            if key not in seen:
                total += st.st_blocks * 512
                seen.add(key)
    return total


def run(args):
    os.umask(0o077)
    media, runtime = (path.resolve(strict=True) for path in (args.media, args.runtime))
    ns = D["namespace"]()
    transport = args.apple_transport.resolve(strict=True)
    REQUIRE(transport == args.apple_transport and transport.is_file()
            and hashlib.sha256(transport.read_bytes()).hexdigest() == args.apple_transport_sha256,
            "expected the reviewed verbatim Apple transport export")
    stock = runpy.run_path(str(transport))
    REQUIRE(runtime == args.runtime and not runtime.is_relative_to(media)
            and runtime.stat().st_uid == os.geteuid()
            and runtime.stat().st_mode & 0o777 == 0o700 and not any(runtime.iterdir()),
            "expected empty private runtime outside the media")
    REQUIRE(media.stat().st_dev == runtime.stat().st_dev, "sample must use the target media filesystem")
    REQUIRE(0 < args.phase_seconds <= 600 and (not args.full or 600 < args.full_seconds <= 24 * 3600),
            "expected a bounded observation window")
    readback = D["read_json"](args.input_readback)
    REQUIRE(readback.get("release") == D["RELEASE"] and readback.get("target") == "linux/amd64",
            "expected exact AMD64 RC19 input pins")
    roles = ("qdrant", "wiki-indexer", "embeddings", D["WIKI_E5_WEIGHTS"], "wiki-ru", "wiki-zh")
    assets = {}
    for role in roles:
        path, item = V["artifact"](media, readback["rows"], role)
        assets[role] = item | {"path": path.relative_to(media).as_posix()}
    candidate = args.worker_candidate
    if candidate is not None:
        REQUIRE(candidate == candidate.resolve(strict=True) and candidate.is_file()
                and not candidate.is_relative_to(media) and D["DIGEST"].fullmatch(args.worker_config or ""),
                "expected a pinned replacement outside the unchanged release medium")
        with candidate.open("rb") as stream:
            REQUIRE(hashlib.file_digest(stream, "sha256").hexdigest() == args.worker_sha256,
                    "replacement worker archive differs")
    else:
        REQUIRE(not (args.worker_config or args.worker_sha256), "replacement image path is missing")
    REQUIRE(assets[D["WIKI_E5_WEIGHTS"]]["sha256"] == D["WIKI_E5_SHA"], "unexpected E5 weights")
    initial_free = shutil.disk_usage(runtime).free
    phase_limit = args.full_seconds if args.full else args.phase_seconds
    manifest = {"assets": assets, "activation": {"profiles": {"full": {"timeout_seconds": 2 * phase_limit + 300}}}}
    driver = D["Driver"](runtime, media, manifest, {"scope": "full", "component": "wiki-index-capacity"}, ns)
    driver.qdrant_key = secrets.token_hex(32)
    worker_store = "wiki-oci"
    worker_env = driver.systemd_podman_env()
    qdrant = D["qdrant_service"](18431, assets["qdrant"]["oci_config_digest"])
    qdrant["mounts"] = [m for m in qdrant["mounts"] if m["source"] == "state:storage"]
    embed = D["wiki_e5_service"](18432, assets["embeddings"]["oci_config_digest"])
    for row in (qdrant, embed):
        D["free_port"](row["port"])
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for name in ("logs", "state/qdrant", "state/wiki-indexer"):
        (runtime / name).mkdir(mode=0o700, parents=True)
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
    REQUIRE(rootless.stdout.strip() == "true", "expected private rootless Podman")
    worker_image = args.worker_config if candidate else assets["wiki-indexer"]["oci_config_digest"]
    generation = D["WIKI_E5_GENERATION"]
    collection = "wikipedia_gen_" + generation
    collection_path = "/collections/" + collection
    store = runtime / "state/qdrant/storage"
    minimum = initial_free
    phase_minimum = initial_free
    finished = threading.Event()

    def observe():
        nonlocal minimum, phase_minimum
        while not finished.wait(0.25):
            free = shutil.disk_usage(runtime).free
            minimum = min(minimum, free)
            phase_minimum = min(phase_minimum, free)

    def launch(row, log_name):
        REQUIRE(not any(item["id"] == row["id"] and item["container"].endswith("-" + log_name)
                        for item in driver.state["entries"]), "duplicate sample entry")
        entry = {"id": row["id"], "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + log_name}
        driver.state["entries"].append(entry)
        D["write_journal"](runtime, driver.state)
        argv = [driver.expand(arg, row, {}) for arg in row["argv"]]
        env = {key: driver.expand(value, row, {}) for key, value in row["env"].items()}
        with (runtime / "logs" / (log_name + "-start.log")).open("xb") as log:
            alive = driver.container(row, entry, argv, env, log)
        return entry, alive

    def query(method, path, body=None, **kw):
        return driver.qdrant_query(qdrant, method, path, data=body, **kw)

    def verify_count(match):
        filters = {"must": [{"key": key, "match": {"value": value}} for key, value in match.items()]}
        return query("POST", collection_path + "/points/count", {"exact": True, "filter": filters})["count"]

    def upsert(points, tags):
        REQUIRE(1 <= len(points) <= stock["BATCH"]
                and all(all(row["payload"].get(key) == value for key, value in tags.items()) for row in points),
                "foreign stock Wiki point")
        wire = json.dumps({"points": points}, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
        REQUIRE(len(wire) <= stock["WIKI_BODY_LIMIT"], "Wiki index batch exceeds the stock packet bound")
        connection = http.client.HTTPConnection("127.0.0.1", qdrant["port"], timeout=8)
        try:
            connection.request("PUT", collection_path + "/points?wait=true", wire,
                               {"Content-Type": "application/json", "api-key": driver.qdrant_key})
            reply = connection.getresponse()
            body = json.loads(reply.read(1 << 20))
            REQUIRE(reply.status == 200 and body["result"]["status"] == "completed", "owned Qdrant refused stock upload")
        finally:
            connection.close()

    sampler = threading.Thread(target=observe, daemon=True)
    sampler.start()
    results = []
    try:
        for role in ("qdrant", "embeddings", "wiki-indexer"):
            digest = assets[role]["oci_config_digest"]
            path = driver.asset(role)
            if candidate and role == "wiki-indexer":
                digest, path = worker_image, candidate
            local_store = worker_store if role == "wiki-indexer" else "oci"
            driver.load_service_image(role, path, digest, store=local_store)
            details = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", digest,
                                    store=local_store).stdout.split()
            REQUIRE(details in ([digest, "linux", "amd64"], [digest[7:], "linux", "amd64"]), f"incorrect {role} image")
        _, qdrant_alive = launch(qdrant, "qdrant")
        started = time.monotonic()
        while True:
            REQUIRE(qdrant_alive() and time.monotonic() - started < 60, "owned Qdrant did not start")
            try:
                REQUIRE(query("GET", "/collections") == {"collections": []}, "sample Qdrant is not empty")
                query("GET", "/collections", status=401, authenticated=False)
                break
            except (OSError, http.client.HTTPException):
                time.sleep(0.25)
        _, embedding_alive = launch(embed, "wiki-e5")
        D["probe"](embed, min(driver.deadline, time.monotonic() + 60), embedding_alive, None)
        query("PUT", collection_path, {"vectors": {"size": 384, "distance": "Cosine", "datatype": "float16", "on_disk": True},
                                       "hnsw_config": {"on_disk": True}, "on_disk_payload": True})
        binding = stock["WikiEmbedding"](generation, D["WIKI_E5_MODEL"], D["WIKI_E5_SHA"], "e5")
        baseline_free = shutil.disk_usage(runtime).free
        for lang in ("ru", "zh"):
            role = "wiki-" + lang
            item = assets[role]
            source = stock["Source"](driver.asset(role), lang, item["sha256"])
            folder = runtime / "state/wiki-indexer" / lang
            folder.mkdir(mode=0o700)
            cp = folder / "checkpoint.json"
            phase_before = shutil.disk_usage(runtime).free
            phase_minimum = phase_before
            store_before = allocated(store)
            name = "rc19-" + driver.state["token"] + "-wiki-" + lang
            entry = {"id": "wiki-indexer", "kind": "oci", "container": name, "store": worker_store}
            driver.state["entries"].append(entry)
            D["write_journal"](runtime, driver.state)
            driver.engine("create", "--interactive", "--name", name, "--label", f"{D['OWNER']}={driver.state['token']}",
                          "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                          "--userns=keep-id:uid=10001,gid=10001", "--user=10001:10001", "--pids-limit=32",
                          "--cpus", ".5", "--cpu-shares", "128", "--memory", "512m",
                          "--http-proxy=false", "--log-driver=k8s-file",
                          "--mount", f"type=bind,source={source.archive},target=/archive.zim,ro",
                          "--mount", f"type=bind,source={folder},target=/state,rw",
                          worker_image, "--desktop-stdio", "--zim", "/archive.zim", "--zim-sha256", source.digest,
                          "--archive-slug", source.slug, "--language", lang, "--collection", collection,
                          "--generation-id", generation, "--checkpoint", "/state/checkpoint.json",
                          "--embedding-api", "openai", "--vector-datatype", "float16", "--batch-size", str(stock["BATCH"]),
                          "--batch-delay", "0.15", "--checkpoint-every", "250", store=worker_store)
            started = time.monotonic()
            tags = {"lang": lang, "archive_sha256": source.digest, **binding.provenance()}

            class Window:
                reached = False

                def is_set(self):
                    elapsed = time.monotonic() - started
                    if args.full:
                        REQUIRE(elapsed < phase_limit, f"Wiki {lang} exceeded the full-scan observation window")
                        return False
                    if elapsed >= args.phase_seconds and cp.is_file() and D["read_json"](cp).get("next_entry_id", 0) > 0:
                        self.reached = True
                    REQUIRE(self.reached or elapsed < args.phase_seconds + 90,
                            f"Wiki {lang} produced no advancing checkpoint in the bounded window")
                    return self.reached

            def confirm():
                REQUIRE(D["namespace"]() == ns and embedding_alive() and qdrant_alive(),
                        "owned embedding or Qdrant stopped during sample")

            def wiki_index(_target, selected, points=None):
                REQUIRE(selected == (lang, source.digest), "unselected stock archive")
                confirm()
                return verify_count(tags) if points is None else upsert(points, tags)

            window = Window()
            pump = stock["StockPump"]()
            pump.stop, pump.batch = window, Lock()
            pump.engine = SimpleNamespace(wiki_index=wiki_index)
            pump._scope = lambda _source: (collection, binding, 384, "float16", embed["port"], confirm)
            timings = {"qdrant_counts": 0, "qdrant_upserts": 0, "acked_rows": 0}
            with (runtime / "logs" / ("wiki-" + lang + "-stock-stderr.log")).open("xb") as log:
                child = subprocess.Popen([*driver.engine_prefix(worker_store), "start", "--attach", "--interactive", name],
                                         cwd=runtime, env=worker_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=log)
                try:
                    pump._pump(child, None, source, collection, timings)
                except ValueError as error:
                    if not (window.reached and str(error) == "Wiki indexing is stopping"):
                        raise
                finally:
                    if (driver.container_status(entry) or ("", None))[0] == "running":
                        driver.engine("stop", "--time", "10", name, store=worker_store)
                    child.stdin.close()
                    child.stdout.close()
                    child.wait(timeout=12)
            interrupted = window.reached
            state = driver.container_status(entry)
            if not interrupted and state != ("exited", 0):
                with (runtime / "logs" / ("wiki-" + lang + "-first-refusal.log")).open("xb") as failure:
                    driver.engine("logs", "--tail", "40", entry["container"], log=failure, store=worker_store)
                raise ValueError(f"Wiki {lang} indexer exited unexpectedly: {state}")
            checkpoint = D["read_json"](cp)
            REQUIRE(state is not None and state[0] == "exited" and
                    (interrupted or state[1] == 0 and checkpoint.get("complete") is True),
                    f"Wiki {lang} indexer exited unexpectedly: {state}")
            entry["stopped"] = True
            D["write_journal"](runtime, driver.state)
            count = verify_count(tags)
            REQUIRE(0 < checkpoint["indexed"] <= count and checkpoint["zim_sha256"] == item["sha256"]
                    and checkpoint["index_generation"] == generation and checkpoint["initial_start_id"] == 0,
                    f"Wiki {lang} checkpoint/collection provenance differs")
            if not interrupted:
                REQUIRE(checkpoint["complete"] is True and checkpoint["next_entry_id"] == checkpoint["total_entries"]
                        and count == checkpoint["indexed"], f"Wiki {lang} did not finish and reconcile its full archive")
            vector = query("GET", collection_path)["config"]["params"]["vectors"]
            REQUIRE(vector["size"] == 384 and vector["datatype"] == "float16", "wrong managed vector schema")
            result = {"language": lang, "archive_sha256": item["sha256"], "complete": checkpoint.get("complete", False),
                      "elapsed_seconds": round(time.monotonic() - started, 2), "checkpoint_scanned": checkpoint["next_entry_id"],
                      "archive_entries": checkpoint["total_entries"], "exact_points": count,
                      "free_before_bytes": phase_before, "free_min_observed_bytes": min(phase_minimum, shutil.disk_usage(runtime).free),
                      "qdrant_allocated_delta_bytes": allocated(store) - store_before}
            results.append(result)
            print(json.dumps({"phase_result": result}, sort_keys=True), flush=True)
    finally:
        try:
            driver.stop([qdrant, embed])
        finally:
            finished.set()
            sampler.join()
            after = shutil.disk_usage(runtime).free
            print(json.dumps({"free_before_imports_bytes": initial_free, "free_min_observed_bytes": min(minimum, after),
                              "free_after_bytes": after, "runtime": str(runtime)}, sort_keys=True), flush=True)
    print(json.dumps({"result": "full-selected-archives-measured" if args.full else "sampled",
                      "full_activation_peak_confirmed": False, "installed_acceptance": False,
                      "embedding_model": D["WIKI_E5_MODEL"], "collection": collection,
                      "worker_image": worker_image, "worker_replacement_sha256": args.worker_sha256,
                      "apple_transport_sha256": args.apple_transport_sha256,
                      "free_before_indexing_bytes": baseline_free,
                      "languages_completed": [row["language"] for row in results if row["complete"]]}, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("media", "runtime", "input-readback"):
        parser.add_argument("--" + field, required=True, type=Path)
    parser.add_argument("--apple-transport", required=True, type=Path)
    parser.add_argument("--apple-transport-sha256", required=True)
    parser.add_argument("--phase-seconds", required=True, type=int)
    parser.add_argument("--worker-candidate", type=Path)
    parser.add_argument("--worker-config")
    parser.add_argument("--worker-sha256")
    parser.add_argument("--full", action="store_true", help="finish both selected top-mini archives from entry zero")
    parser.add_argument("--full-seconds", type=int, default=16 * 3600, help="maximum observation window per archive")
    run(parser.parse_args())
