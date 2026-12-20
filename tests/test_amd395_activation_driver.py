import copy
import errno
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import socket
import sqlite3
import subprocess
import tarfile
import tempfile
from threading import Thread
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch


ROOT = Path(__file__).resolve().parents[1]
D = runpy.run_path(str(ROOT / "amd395-rc19-activation-driver.py"))
G = D["validate_plan"].__globals__
IMAGE = "sha256:" + "a" * 64
GEMMA = "gemma-4-e4b-it-q6-k"
SIGNED_MODELS = runpy.run_path(str(ROOT / "install-amd-rc19.py"))["MODELS"]


class StoppedPortTests(unittest.TestCase):
    def test_waits_until_all_stopped_ports_can_be_bound(self):
        busy = OSError(errno.EADDRINUSE, "temporarily busy")
        wait = D["wait_for_stopped_ports"]
        clock = SimpleNamespace(monotonic=lambda: 10, sleep=Mock())
        probe = Mock(side_effect=[None, busy, None, None])
        with patch.dict(G, {"time": clock, "free_port": probe}):
            wait([18080, 18082], 11)
        self.assertEqual([call.args for call in probe.call_args_list], [(18080,), (18082,), (18080,), (18082,)])
        clock.sleep.assert_called_once_with(0.25)

    def test_refuses_a_port_that_remains_occupied(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            with self.assertRaisesRegex(ValueError, f"owned ports did not clear after stop: {port}"):
                D["wait_for_stopped_ports"]([port], time.monotonic())

    def test_does_not_retry_other_socket_errors(self):
        error = OSError(errno.EACCES, "denied")
        with patch.dict(G, {"free_port": Mock(side_effect=error)}):
            with self.assertRaises(OSError) as caught:
                D["wait_for_stopped_ports"]([18080], time.monotonic() + 1)
            self.assertIs(caught.exception, error)
            G["free_port"].assert_called_once_with(18080)


class BasicResumeTests(unittest.TestCase):
    def test_driver_binds_only_the_claimed_clean_basic_state(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            old, new = root / "amd-rc19-first", root / "amd-rc19-second"
            for path in (old, new, old / "state", old / "state/gateway", old / "state/qdrant",
                         old / "state/qdrant/storage"):
                path.mkdir(mode=0o700)
            identity = {"scope": "basic", "run_id": new.name, "model": GEMMA}
            predecessor = identity | {"run_id": old.name}
            (old / "activation.json").write_text(json.dumps({
                "identity": predecessor, "phase": "stopped", "first_failure": None,
            }))
            claim = old / "resume-child.json"
            claim.write_text(json.dumps({"identity": identity}))
            journal = {"resumed_from": old.name, "state_run_id": old.name}
            entries = [{"id": role, "stopped": True} for role in sorted(D["BASIC"])]
            self.write_driver_state(old, predecessor, entries)
            for name in ("auth-db", "channels-db"):
                with self.assertRaisesRegex(ValueError, f"original Gateway {name}"):
                    D["basic_resume_state"](new, identity, journal)
                db = old / "state/gateway" / name
                db.write_bytes(b"fixture database")
                db.chmod(0o600)
            state = D["basic_resume_state"](new, identity, journal)
            self.assertEqual(state, old / "state")
            driver = D["Driver"](new, root, {"activation": {"profiles": {"basic": {"timeout_seconds": 30}}}},
                                 identity, (1, 2), resume_state=state)
            self.assertEqual(driver.expand("@state:channels-db", {"id": "gateway"}, {}),
                             str(state / "gateway" / "channels-db"))
            entries[0]["stopped"] = False
            self.write_driver_state(old, predecessor, entries)
            with self.assertRaisesRegex(ValueError, "unverified stopped services"):
                D["basic_resume_state"](new, identity, journal)
            entries[0]["stopped"] = True
            self.write_driver_state(old, predecessor, entries)
            claim.write_text(json.dumps({"identity": identity | {"run_id": "amd-rc19-other"}}))
            with self.assertRaisesRegex(ValueError, "not reserved"):
                D["basic_resume_state"](new, identity, journal)

    @staticmethod
    def write_driver_state(root, identity, entries):
        (root / D["JOURNAL"]).write_text(json.dumps({"identity": identity, "entries": entries}))

    def test_resumed_wiki_is_verified_without_restoring_over_it(self):
        identity = {"scope": "basic", "model": GEMMA}
        root = Path("/fixture")
        driver = D["Driver"](root, root, {"activation": {"profiles": {"basic": {"timeout_seconds": 30}}}},
                             identity, (1, 2), resume_state=root / "origin")
        driver.qdrant_query = Mock(side_effect=[
            {"collections": [{"name": D["WIKI_EN_COLLECTION"]}]},
            None,
            {"status": "green", "optimizer_status": "ok",
             "config": {"params": {"vectors": {"size": 384, "datatype": "float16", "distance": "Cosine"}}}},
            {"count": D["WIKI_EN_POINTS"]},
            {"count": D["WIKI_EN_POINTS"]},
            None,
        ])
        proof = driver.restore_english_wiki({"id": "qdrant"}, lambda: True, restore=False)
        self.assertEqual(proof["exact_points"], D["WIKI_EN_POINTS"])
        self.assertFalse(any(call.args[1] == "PUT" for call in driver.qdrant_query.call_args_list))
        driver.qdrant_query = Mock(side_effect=[{"collections": []}, None])
        with self.assertRaisesRegex(ValueError, "original English Wiki collection"):
            driver.restore_english_wiki({"id": "qdrant"}, lambda: True, restore=False)


class FullResumeTests(unittest.TestCase):
    @staticmethod
    def make_oci_stores(root):
        temporary = root / "xdg-run/libpod/tmp"
        temporary.mkdir(mode=0o700, parents=True)
        for store in {"oci", D["OPENCLAW_STORE"], *D["SYSTEMD_OCI_STORES"]}:
            graph = root / store
            run = root / (store + "-run")
            graph.mkdir(mode=0o700)
            run.mkdir(mode=0o700)
            with sqlite3.connect(graph / "db.sql") as db:
                db.execute("CREATE TABLE DBConfig (StaticDir, TmpDir, GraphRoot, RunRoot, GraphDriver, VolumeDir)")
                db.execute("INSERT INTO DBConfig VALUES (?, ?, ?, ?, ?, ?)",
                           (str(graph / "libpod"), str(temporary), str(graph), str(run),
                            "overlay" if store in {"oci", D["OPENCLAW_STORE"]} else "vfs", str(graph / "volumes")))

    def test_requires_all_stopped_services_and_original_storage(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            old, new = root / "amd-rc19-full-first", root / "amd-rc19-full-next"
            for path in (old, new, old / "state"):
                path.mkdir(mode=0o700)
            state = old / "state"
            extra = {D["CODER"] + "-worker", D["ARCHIVARIUS_STORE"], D["DATACLERK_STORE"],
                     D["MEDIA_RELAY"], D["OPENCLAW_RELAY"], D["PROTOCOLIST_FENCE"]}
            for name in D["FULL"] | {D["ARCHIVARIUS_STORE"], D["DATACLERK_STORE"]}:
                (state / name).mkdir(mode=0o700)
            for name in ("gateway/modules", "qdrant/storage", "module-coder/workspace", "module-geo/content", "valhalla/graph"):
                (state / name).mkdir(mode=0o700)
            for name in ("gateway/auth-db", "gateway/channels-db", "full-installation.json"):
                path = state / name
                path.write_bytes(b"fixture")
                path.chmod(0o600)
            identity = {"scope": "full", "run_id": new.name, "model": GEMMA}
            predecessor = identity | {"run_id": old.name}
            journal = {"resumed_from": old.name, "state_run_id": old.name}
            (old / "activation.json").write_text(json.dumps({"identity": predecessor, "phase": "stopped", "first_failure": None}))
            (old / "resume-child.json").write_text(json.dumps({"identity": identity}))
            entries = [{"id": name, "stopped": True} for name in sorted(D["FULL"] | extra)]
            BasicResumeTests.write_driver_state(old, predecessor, entries)
            (old / "full-storage.json").write_text(json.dumps(D["full_storage_identity"](state)))
            self.make_oci_stores(old)
            (old / "full-oci.json").write_text(json.dumps(D["full_oci_identity"](old)))
            self.assertEqual(len(entries), 34)
            self.assertEqual(D["resume_state_root"](new, identity, journal), state)
            entries[0]["stopped"] = False
            BasicResumeTests.write_driver_state(old, predecessor, entries)
            with self.assertRaisesRegex(ValueError, "unverified stopped services"):
                D["resume_state_root"](new, identity, journal)
            entries[0]["stopped"] = True
            BasicResumeTests.write_driver_state(old, predecessor, entries)
            (state / "gateway/channels-db").rename(state / "gateway/retained-channels-db")
            path = state / "gateway/channels-db"
            path.write_bytes(b"different fixture")
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "storage differs from its clean stop"):
                D["resume_state_root"](new, identity, journal)

    def test_refuses_a_podman_database_with_a_changed_tmpdir(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.make_oci_stores(root)
            proof = D["full_oci_identity"](root)
            self.assertEqual(len(proof["stores"]), 4)
            with sqlite3.connect(root / "oci/db.sql") as db:
                db.execute("UPDATE DBConfig SET TmpDir = ?", (str(root / "foreign"),))
            with self.assertRaisesRegex(ValueError, "database paths differ"):
                D["full_oci_identity"](root)

    def test_refuses_old_vfs_main_store_for_overlay_full_resume(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            self.make_oci_stores(root)
            self.assertEqual(len(D["full_oci_identity"](root)["stores"]), 4)
            with sqlite3.connect(root / "oci/db.sql") as db:
                db.execute("UPDATE DBConfig SET GraphDriver = 'vfs'")
            with self.assertRaisesRegex(ValueError, "database paths differ"):
                D["full_oci_identity"](root)

    def test_only_full_main_store_changes_backend(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            _, manifest = fixture()
            identity = {"scope": "full", "run_id": "amd-rc19-test", "model": GEMMA}
            full = D["Driver"](root, root, manifest, identity, (1, 2))
            basic = D["Driver"](root, root, manifest, identity | {"scope": "basic"}, (1, 2))
            self.assertIn("--storage-driver=overlay", full.engine_prefix("oci"))
            self.assertIn("--storage-driver=vfs", basic.engine_prefix("oci"))
            for store in D["SYSTEMD_OCI_STORES"]:
                self.assertIn("--storage-driver=vfs", full.engine_prefix(store))
            self.assertIn("--storage-driver=overlay", full.engine_prefix(D["OPENCLAW_STORE"]))

    def test_persistent_credentials_and_finished_wiki_checkpoint(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            old, new = root / "amd-rc19-full-first", root / "amd-rc19-full-next"
            old.mkdir(mode=0o700)
            new.mkdir(mode=0o700)
            state = old / "state"
            state.mkdir(mode=0o700)
            _, manifest = fixture()
            identity = {"scope": "full", "run_id": old.name, "model": GEMMA, "manifest_sha256": "a" * 64}
            first = D["Driver"](old, root, manifest, identity, (1, 2))
            first.installation_credentials()
            resumed = D["Driver"](new, root, manifest, identity | {"run_id": new.name}, (1, 2), resume_state=state)
            resumed.installation_credentials()
            for name in ("installed_owner", "module_secret", "qdrant_key", "memory_db_password", "n8n_key", "openclaw_gateway_token"):
                self.assertEqual(getattr(first, name), getattr(resumed, name))
            self.assertEqual(resumed.storage_root, old)
            self.assertEqual(resumed.chat_socket.parent, new / "tmp")
            self.assertIn(str(old / "oci"), resumed.engine_prefix("oci"))
            self.assertIn(str(old / "xdg-run/libpod/tmp"), resumed.engine_prefix("oci"))
            (new / "xdg-run").mkdir(mode=0o700)
            resumed.prepare_resume_podman_runtime()
            self.assertEqual((new / "xdg-run/libpod/tmp").stat().st_mode & 0o777, 0o700)
            with self.assertRaises(FileExistsError):
                resumed.prepare_resume_podman_runtime()
            folder = state / "ru"
            folder.mkdir(mode=0o700)
            source = SimpleNamespace(language="ru", slug="ru-fixture", digest="b" * 64)
            generation = D["WIKI_E5_GENERATION"]
            checkpoint = {"archive_slug": source.slug, "zim_sha256": source.digest,
                          "collection": "wikipedia_gen_" + generation, "index_generation": generation,
                          "initial_start_id": 0, "vector_datatype": "float16", "complete": True,
                          "indexed": 42, "next_entry_id": 100, "total_entries": 100}
            path = folder / "checkpoint.json"
            path.write_text(json.dumps(checkpoint))
            before = path.read_bytes()
            stock = {"WikiEmbedding": lambda *args: SimpleNamespace(provenance=lambda: {"index_generation": generation})}
            resumed.qdrant_query = Mock(return_value={"count": 42})
            result = resumed.retained_wiki_checkpoint({}, source, folder, stock)
            self.assertEqual(result["points"], 42)
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(resumed.qdrant_query.call_args.args[1], "POST")
            self.assertTrue(resumed.qdrant_query.call_args.args[2].endswith("/points/count"))
            resumed.qdrant_query.return_value = {"count": 43}
            with self.assertRaisesRegex(ValueError, "completed Wiki checkpoint"):
                resumed.retained_wiki_checkpoint({}, source, folder, stock)
            checkpoint["complete"] = False
            checkpoint["next_entry_id"] = 80
            path.write_text(json.dumps(checkpoint))
            self.assertIsNone(resumed.retained_wiki_checkpoint({}, source, folder, stock))
            resumed.state["identity"]["model"] = "foreign"
            with self.assertRaisesRegex(ValueError, "credentials or selection changed"):
                resumed.installation_credentials()


def fixture():
    plan = {"schema": D["PLAN_SCHEMA"], "profiles": {}}
    manifest = {"profiles": {}, "activation": {"profiles": {}}, "models": {"gemma": ["gemma-file"]}}
    manifest["assets"] = {role: {"path": "payload/" + role + ".zim"} for role in D["WIKI_ROLES"]}
    manifest["assets"][D["WIKI_E5_WEIGHTS"]] = {
        "path": "payload/multilingual-e5-small-q8.gguf", "sha256": D["WIKI_E5_SHA"],
    }
    manifest["assets"][D["WIKI_EN_SNAPSHOT"]] = {"path": "payload/index.snapshot", "sha256": D["WIKI_EN_SNAPSHOT_SHA"]}
    manifest["assets"][D["WIKI_TRANSPORT"]] = {"path": "payload/wiki-transport.py", "sha256": D["WIKI_TRANSPORT_SHA"]}
    manifest["assets"]["geo-public-trust"] = {"path": "payload/geo-trust.json", "sha256": D["GEO_TRUST_SHA"]}
    manifest["assets"]["embedding-model"] = {"path": "payload/all-minilm.gguf", "sha256": D["MINILM_SHA"]}
    manifest["assets"][D["MEDIA_LIBRARY"]] = {"path": "payload/mediaman.tar", "sha256": D["MEDIA_CARRIER_SHA"]}
    manifest["assets"][D["MEDIA_TRANSPORT"]] = {"path": "payload/mediaman-apple-transport.py",
                                                "sha256": D["MEDIA_TRANSPORT_SHA"]}
    manifest["assets"][D["OPENCLAW"]] = {"path": "payload/openclaw.tar", "sha256": D["OPENCLAW_CARRIER_SHA"]}
    manifest["assets"][D["OPENCLAW_TRANSPORT"]] = {"path": "payload/openclaw-apple-transport.py",
                                                    "sha256": D["OPENCLAW_TRANSPORT_SHA"]}
    manifest["assets"][D["PROTOCOLIST_API"]] = {
        "path": "payload/protocolist.tar", "sha256": D["PROTOCOLIST_CARRIER_SHA"],
    }
    for scope, ids in (("basic", D["BASIC"]), ("full", D["FULL"])):
        geo = ["module-geo"] if scope == "full" else []
        n8n = [D["N8N_ENGINE"], D["N8N_BRIDGE"]] if scope == "full" else []
        memory = [D["MEMORY_DB"], D["MEMORY_RUNTIME"], D["MEMORY_WORKER"], D["MEMORY"]] if scope == "full" else []
        media = [D["MEDIA_LIBRARY"]] if scope == "full" else []
        background_wiki = [D["WIKI_WORKER"]] if scope == "full" else []
        workers = [D["PROTOCOLIST_WORKER"]] if scope == "full" else []
        names = (["vulkan", "embeddings"]
                 + sorted(ids - {"gateway", "console", "vulkan", "embeddings", *geo, *n8n, *memory,
                                 *media, *background_wiki, *workers})
                 + geo + n8n + memory + media + background_wiki + ["gateway", *workers, "console"])
        rows = []
        for port, name in enumerate(names, 18080):
            row = {"id": name, "after": [], "argv": [], "env": {}, "port": port, "probe": "/health"}
            if name in {"console", "vulkan"}:
                row["expand_bytes"] = 1024
            if name == "console":
                row["after"] = ["gateway"]
            if name == "vulkan":
                row["argv"] = ["--model", "@model:0"]
                if scope == "full":
                    row["argv"] += ["--alias", "@selected-model", "--ctx-size", "20992", "--host", "@vulkan-host", "--parallel", "1"]
            if name == D["CODER"]:
                row.update(after=["vulkan"], probe="/health/ready", expand_bytes=1024, workspace_user="@installed-owner",
                           coder_job_manifest=D["CODER_JOB_MANIFEST"], coder_job_config=IMAGE)
            elif name not in D["NATIVE"]:
                row.update(image=IMAGE, mounts=[], entrypoint=None, uid=1000, gid=1000)
            if name == "gateway" and scope == "full":
                row.update(after=[D["CODER"], D["WIKI_E5_ROLE"], D["MEMORY"], D["MEMORY_WORKER"], D["OPENCLAW"],
                                  "vulkan", *(service for service, _, _ in D["STOCK_GATEWAY_ROUTES"].values())],
                           env=D["WIKI_E5_ENV"] | {"BUNKER_CODER_URL": "@url:module-coder",
                                                  "LLM_URL": "http://127.0.0.1:1",
                                                  "BUNKER_LOCAL_LLM_SOCKET": "@vulkan-socket",
                                                  "BUNKER_BOOTSTRAP_USER_ID": "@installed-owner",
                                                  "BUNKER_INSTALLED_CODER_TOOL_ENABLED": "true",
                                                  "DEFAULT_AGENT_MODEL": "@selected-model",
                                                  "BUNKER_MODULE_RUNTIME_ENABLED": "true",
                                                  "BUNKER_MODULES_DIR": "@state:modules"})
            if name == "gateway":
                row["after"].append("qdrant")
                row["env"].update(QDRANT_URL="@url:qdrant", QDRANT_COLLECTION=D["WIKI_EN_COLLECTION"])
            if name == "qdrant":
                row = D["qdrant_service"](port, IMAGE)
            if name == D["WIKI_E5_ROLE"]:
                row = D["wiki_e5_service"](port, IMAGE)
            if name == "embeddings":
                row = D["minilm_service"](port, IMAGE)
            if name in D["COMPONENT_MOUNTS"]:
                row["mounts"] = [{"source": f"asset:{role}", "target": target}
                                 for role, target in D["COMPONENT_MOUNTS"][name].items()]
            if name == "kiwix":
                roles = {"wiki-en"} if scope == "basic" else D["WIKI_ROLES"]
                mounts = D["wiki_bindings"](manifest["assets"], roles, scope)
                row.update(entrypoint=D["WIKI_ENTRY"], uid=65532, gid=65532, probe=D["WIKI_PROBE"], mounts=mounts,
                           argv=["--port", "@port", *(mount["target"] for mount in mounts)])
            if name in D["MEMORY_SERVICES"]:
                row = D["memory_service"](name, port)
            if name == D["MEDIA_LIBRARY"]:
                row = D["media_library_service"](port)
            if name == D["OPENCLAW"]:
                row = D["openclaw_service"](port)
            if name == "valhalla":
                row.update(port=D["VALHALLA_PORT"], probe="/status", entrypoint="/usr/local/bin/valhalla_service",
                           argv=D["VALHALLA_COMMAND"], expand_bytes=sum(D["ROUTE_MEMBERS"].values()))
            if name == "module-geo":
                row = D["geo_service"](port, IMAGE, D["GEO_EXPANDED_BYTES"])
            if name == D["ARCHIVARIUS"]:
                row = D["archivarius_service"](port, 18192, IMAGE)
            if name == D["DATACLERK"]:
                row = D["dataclerk_service"](port, 18193, IMAGE)
            if name == D["N8N_ENGINE"]:
                row = D["n8n_engine_service"](port, IMAGE)
            if name in {D["PROTOCOLIST_API"], D["PROTOCOLIST_WORKER"]}:
                row = D["protocolist_service"](name, port)
            if name in D["UNENROLLED_HEADERS"]:
                row = D["unenrolled_service"](name, port, IMAGE)
            if name == "wiki-indexer":
                if scope == "full":
                    row = D["wiki_full_worker"](IMAGE)
                else:
                    row.update(port=None, probe="exit-zero")
            rows.append(row)
        plan["profiles"][scope] = rows
        manifest["profiles"][scope] = {"assets": [*(name for name in names if name not in {*workers, D["MEMORY_WORKER"]}),
            "wiki-en", D["WIKI_EN_SNAPSHOT"],
            *(role for mounts in D["COMPONENT_MOUNTS"].values() for role in mounts)]}
        if scope == "full":
            manifest["profiles"][scope]["assets"].extend(
                ("coder-job", D["ROADS"], D["WIKI_E5_WEIGHTS"], *(D["WIKI_ROLES"] - {"wiki-en"}),
                 *D["GEO_PACKS"], "geo-public-trust", "geo-ru-addresses", D["REGISTRY_ROLE"], D["WIKI_TRANSPORT"],
                 *D["PROTOCOLIST_MODELS"], D["MEDIA_TRANSPORT"], D["OPENCLAW_TRANSPORT"]))
        manifest["activation"]["profiles"][scope] = {
            "gateway_port": next(row["port"] for row in rows if row["id"] == "gateway"), "console_port": rows[-1]["port"],
            "timeout_seconds": 30,
        }
    return plan, manifest


class TestServicePlan(unittest.TestCase):
    def test_openclaw_plan_requires_offline_service_and_exact_artifacts(self):
        plan, manifest = fixture()
        rows = {row["id"]: row for row in plan["profiles"]["full"]}
        row = rows[D["OPENCLAW"]]
        self.assertIn(row, D["validate_plan"](plan, manifest, "full", "gemma"))
        mutations = (
            (row["env"], "OPENCLAW_SKIP_CHANNELS", "0"),
            (row["env"], "BUNKER_OPENCLAW_INTERNET_ENABLED", "true"),
            (row["env"], "BUNKER_LLM_URL", "http://127.0.0.1:8080"),
            (row["env"], "BUNKER_OPENCLAW_MODEL", "qwen"),
            (row["mounts"][0], "source", "state:foreign-openclaw"),
            (manifest["assets"][D["OPENCLAW_TRANSPORT"]], "sha256", "0" * 64),
            (manifest["assets"][D["OPENCLAW"]], "sha256", "0" * 64),
        )
        for target, key, value in mutations:
            with self.subTest(key=key), patch.dict(target, {key: value}):
                with self.assertRaisesRegex(ValueError, "OpenClaw requires its locked image"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(rows["gateway"]["env"], BUNKER_OPENCLAW_URL="http://127.0.0.1:18789"):
            with self.assertRaisesRegex(ValueError, "private Gateway bindings"):
                D["validate_plan"](plan, manifest, "full", "gemma")

    def test_openclaw_mount_is_private_and_container_has_no_route_to_vulkan(self):
        for selected in sorted(SIGNED_MODELS):
            with self.subTest(model=selected):
                self._assert_openclaw_mount_for_model(selected)

    def _assert_openclaw_mount_for_model(self, selected):
        _, manifest = fixture()
        manifest["models"][selected] = manifest["models"]["gemma"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            identity = {"scope": "full", "model": selected, "run_id": "amd-rc19-openclaw", "manifest_sha256": "1" * 64}
            driver = D["Driver"](root, root, manifest, identity, "owned-test")
            owned = root / "state" / D["OPENCLAW"]
            owned.mkdir(mode=0o700, parents=True)
            (root / "logs").mkdir()
            row = D["openclaw_service"](18789)
            entry = {"id": D["OPENCLAW"], "kind": "oci", "container": "owned-openclaw", "store": D["OPENCLAW_STORE"]}
            driver.state["entries"].append(entry)

            def model_environment(model, grant, context):
                self.assertEqual((model, context), (selected, D["PROTOCOLIST_CONTEXT"]))
                return {"BUNKER_LLM_URL": "http://127.0.0.1:18004", "BUNKER_CORE_LLM_TOKEN": grant,
                        "BUNKER_OPENCLAW_MODEL": model}

            with (patch.object(driver, "load_apple_openclaw_transport", return_value={"model_environment": model_environment}),
                  patch.object(driver, "engine") as engine,
                  patch.object(driver, "spawn", return_value=lambda: True) as spawn,
                  patch.object(driver, "container_status", return_value=("running", 0))):
                self.assertTrue(driver.start_openclaw(row, entry, row["argv"], row["env"], None)())
                call = engine.call_args
            self.assertIn("--network=none", call.args)
            self.assertEqual(call.kwargs["store"], D["OPENCLAW_STORE"])
            self.assertIn("--storage-driver=overlay", driver.engine_prefix(D["OPENCLAW_STORE"]))
            self.assertIn("--storage-driver=overlay", driver.engine_prefix("oci"))
            self.assertIn("--storage-driver=vfs", driver.engine_prefix("wiki-oci"))
            driver.prepare_openclaw_store()
            with patch.object(driver, "systemd_podman_env", return_value=driver.env):
                self.assertEqual(driver.engine_env(D["OPENCLAW_STORE"])["TMPDIR"], str(root / D["OPENCLAW_SCRATCH"]))
                self.assertEqual(driver.engine_env("oci")["TMPDIR"], str(root / "tmp"))
            self.assertNotIn("--publish", call.args)
            self.assertIn("--read-only", call.args)
            self.assertIn(f"type=bind,source={owned}/openclaw-state,target=/home/node/.openclaw,rw", call.args)
            cache = owned / "openclaw-cache"
            self.assertIn(f"type=bind,source={cache},target={D['OPENCLAW_CACHE']},rw", call.args)
            self.assertEqual(cache.stat().st_mode & 0o777, 0o700)
            self.assertFalse(any("uid=1000,gid=1000,mode=" in arg for arg in call.args))
            self.assertIn("BUNKER_LLM_URL=http://127.0.0.1:18004", call.args)
            self.assertIn(f"BUNKER_OPENCLAW_MODEL={selected}", call.args)
            token = driver.read_openclaw_grant()
            self.assertEqual(call.kwargs["process_env"]["BUNKER_CORE_LLM_TOKEN"], token)
            self.assertTrue(all(token not in arg for arg in call.args))
            self.assertNotIn(token.encode(), (root / D["JOURNAL"]).read_bytes())
            self.assertNotIn("BUNKER_CORE_LLM_TOKEN", spawn.call_args.args[3])
            self.assertEqual(spawn.call_args.args[0]["id"], D["OPENCLAW_RELAY"])
            self.assertIn("openclaw-supervise", spawn.call_args.args[1])
            with self.assertRaisesRegex(ValueError, "new private OpenClaw cache"):
                driver.container(row, entry, row["argv"], row["env"], None)
            driver.state["identity"]["model"] = "qwen"
            with self.assertRaisesRegex(ValueError, "requires the signed selected Full model"):
                driver.start_openclaw(row, entry, row["argv"], row["env"], None)

    def test_full_start_admits_each_signed_model_before_preparation(self):
        _, manifest = fixture()
        manifest["models"] = {model: ["gemma-file"] for model in SIGNED_MODELS}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for selected in sorted(SIGNED_MODELS):
                with self.subTest(model=selected):
                    driver = D["Driver"](root, root, manifest, {"scope": "full", "model": selected}, "owned-test")
                    with patch.object(driver, "prepare", side_effect=ValueError("reached preparation")) as prepare:
                        with self.assertRaisesRegex(ValueError, "reached preparation"):
                            driver.start([])
                        prepare.assert_called_once_with([])
            driver = D["Driver"](root, root, manifest, {"scope": "full", "model": "foreign"}, "owned-test")
            with patch.object(driver, "prepare") as prepare:
                with self.assertRaisesRegex(ValueError, "requires the signed selected Full model"):
                    driver.start([])
                prepare.assert_not_called()

    def test_openclaw_relay_uses_selected_model_and_rejects_foreign_generation(self):
        _, manifest = fixture()
        manifest["models"] = {model: ["gemma-file"] for model in SIGNED_MODELS}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for selected in sorted(SIGNED_MODELS):
                with self.subTest(model=selected):
                    identity = {"scope": "full", "model": selected, "run_id": "amd-rc19-openclaw"}
                    driver = D["Driver"](root, root, manifest, identity, "owned-test")
                    row = D["openclaw_service"](18789)
                    driver.state["entries"] = [{"id": D["OPENCLAW"], "container": "owned-openclaw",
                                                "store": D["OPENCLAW_STORE"]}]
                    saved = copy.deepcopy(driver.state)
                    relay = Mock()
                    relay.return_value.ready.wait.return_value = True
                    stopped = Mock()
                    stopped.return_value.is_set.return_value = True
                    with (patch.dict(G, {"read_json": Mock(return_value=saved), "namespace": Mock(return_value="owned-test"),
                                          "owned_proc": Mock(return_value=True), "Event": stopped,
                                          "OpenClawStatusServer": MagicMock()}),
                          patch.dict(os.environ, {D["OWNER_ENV"]: "synthetic-owner"}),
                          patch.object(G["signal"], "signal"),
                          patch.object(G["subprocess"], "Popen"),
                          patch.object(driver, "read_openclaw_grant", return_value="a" * 64),
                          patch.object(driver, "load_apple_openclaw_transport", return_value={"Relay": relay, "GUEST": "guest"}),
                          patch.object(driver, "engine_env", return_value={}),
                          patch.object(driver, "container_status", return_value=("running", 0))):
                        rows = [row, {"id": "gateway", "port": 18080}]
                        driver.supervise_openclaw(rows)
                        self.assertEqual(relay.call_args.args[1:4], (18080, selected, "a" * 64))
                        self.assertEqual(relay.return_value.close.call_args.kwargs, {"timeout": 3})
                        foreign = saved | {"identity": saved["identity"] | {"model": "foreign"}}
                        G["read_json"].return_value = foreign
                        with self.assertRaisesRegex(ValueError, "foreign OpenClaw supervisor"):
                            driver.supervise_openclaw(rows)

    def test_openclaw_status_endpoint_does_not_forward_openclaw_actions(self):
        with D["OpenClawStatusServer"](("127.0.0.1", 0), D["OpenClawStatusHandler"]) as server:
            calls = []

            def health():
                calls.append(True)
                return len(calls) == 1

            server.ready = health
            worker = Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                for method, path, status in (("GET", "/startupz", 200), ("GET", "/startupz", 503),
                                             ("GET", "/startupz?x=1", 404), ("GET", "/v1/models", 404),
                                             ("POST", "/startupz", 501)):
                    with self.subTest(method=method, path=path):
                        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
                        try:
                            conn.request(method, path)
                            response = conn.getresponse()
                            self.assertEqual(response.status, status)
                            if method == "GET":
                                self.assertEqual(response.read(), b"")
                        finally:
                            conn.close()
                self.assertEqual(calls, [True, True])
            finally:
                server.shutdown()
                worker.join(timeout=2)

    def test_openclaw_gateway_peer_requires_exact_owned_loopback_connection(self):
        local, remote = ("127.0.0.1", 18080), ("127.0.0.1", 52000)
        for table, address in (("tcp", "0100007F"), ("tcp6", "0000000000000000FFFF00000100007F")):
            with self.subTest(table=table), tempfile.TemporaryDirectory() as scratch:
                proc = Path(scratch)
                owned = proc / "25"
                (owned / "net").mkdir(parents=True)
                (owned / "fd").mkdir()
                (owned / "net/tcp").write_text("header\n")
                lines = ["header", f"0: {address}:46A0 {address}:CB20 01 0 0 0 1000 0 12345"]
                (owned / "net" / table).write_text("\n".join(lines) + "\n")
                descriptor = owned / "fd/10"
                descriptor.symlink_to("socket:[12345]")
                peer = D["openclaw_gateway_peer"]
                with patch.dict(G, proc_fields=lambda _: ("S", 25, 7), owned_proc=lambda _, key: key == "owner"):
                    peer(25, 7, "owner", remote, local, proc=proc)
                    with self.assertRaisesRegex(ValueError, "lost process ownership"):
                        peer(25, 7, "foreign", remote, local, proc=proc)
                    with self.assertRaisesRegex(ValueError, "must use loopback"):
                        peer(25, 7, "owner", ("192.0.2.1", remote[1]), local, proc=proc)
                    for client in ((remote[0], remote[1] + 1), remote):
                        if client == remote:
                            descriptor.unlink()
                            descriptor.symlink_to("socket:[54321]")
                        with (patch.object(G["time"], "monotonic", side_effect=[0, 0, 2]),
                              patch.object(G["time"], "sleep"),
                              self.assertRaisesRegex(ValueError, "was not accepted by its owned Gateway")):
                            peer(25, 7, "owner", client, local, proc=proc)

    def test_media_library_plan_requires_pinned_inputs_and_unique_loopback_ports(self):
        plan, manifest = fixture()
        rows = plan["profiles"]["full"]
        row = next(item for item in rows if item["id"] == D["MEDIA_LIBRARY"])
        self.assertIn(row, D["validate_plan"](plan, manifest, "full", "gemma"))
        with patch.dict(row["env"], OLLAMA_URL="https://external.invalid"):
            with self.assertRaisesRegex(ValueError, "locked image, Apple relay"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        for port in (D["MEDIA_RELAY_PORT"], D["VALHALLA_PORT"]):
            with self.subTest(port=port), patch.dict(row, port=port):
                with self.assertRaisesRegex(ValueError, "overlapping.*port"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(manifest["assets"][D["MEDIA_TRANSPORT"]], sha256="0" * 64):
            with self.assertRaisesRegex(ValueError, "locked image, Apple relay"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(row["mounts"][0], source="state:operator-media"):
            with self.assertRaisesRegex(ValueError, "owned read-only media"):
                D["validate_plan"](plan, manifest, "full", "gemma")

    def test_media_library_container_uses_only_owned_mounts_and_qdrant_auth(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, "owned-test")
            driver.module_secret = "fake-full-key"
            driver.qdrant_key = "private-qdrant-key"
            owned = root / "state" / D["MEDIA_LIBRARY"]
            owned.mkdir(parents=True)
            row = D["media_library_service"](18290)
            env = {key: driver.expand(value, row, {"qdrant": 18291}) for key, value in row["env"].items()}
            args = [driver.expand(arg, row, {}) for arg in row["argv"]]
            with patch.object(driver, "engine") as podman:
                driver.container(row, {"container": "owned-mediaman"}, args, env, None)
            call = podman.call_args
            self.assertIn(f"type=bind,source={owned}/media,target=/media,ro", call.args)
            self.assertIn(f"type=bind,source={owned}/mediaman-data,target=/data,rw", call.args)
            self.assertIn(f"type=bind,source={owned}/mediaman-backups,target=/backups,rw", call.args)
            self.assertIn("127.0.0.1:18290", call.args)
            self.assertIn("QDRANT_URL=http://127.0.0.1:18291", call.args)
            self.assertIn("OLLAMA_URL=http://127.0.0.1:18001", call.args)
            self.assertNotIn(driver.qdrant_key, " ".join(call.args))
            self.assertEqual(call.kwargs["process_env"], {"QDRANT_API_KEY": driver.qdrant_key,
                                                          "BUNKER_MODULE_SIGNING_KEY": driver.module_key("media-library")})

    def test_media_library_starts_only_after_owned_apple_relay_readiness(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            identity = {"scope": "full", "run_id": "amd-rc19-mediaman", "model": GEMMA, "manifest_sha256": "1" * 64}
            driver = D["Driver"](root, root, manifest, identity, "owned-test")
            (root / "logs").mkdir()
            entry = {"id": D["MEDIA_LIBRARY"], "kind": "oci", "container": "owned-mediaman"}
            driver.state["entries"].append(entry)

            def spawn(_entry, argv, _cwd, _env, _log):
                self.assertIn("mediaman-supervise", argv)
                self.assertIn(GEMMA, argv)
                D["write_journal"](root, {"identity": identity, "port": D["MEDIA_RELAY_PORT"]}, D["MEDIA_RELAY_STATE"])
                return lambda: True

            row = D["media_library_service"](18290)
            with patch.object(driver, "spawn", side_effect=spawn), patch.object(driver, "container") as container:
                container.return_value = lambda: True
                alive = driver.start_media_library(row, entry, [], {}, None)
            self.assertTrue(alive())
            self.assertEqual([x["id"] for x in driver.state["entries"]], [D["MEDIA_RELAY"], D["MEDIA_LIBRARY"]])
            with patch.object(driver, "spawn", return_value=lambda: False), patch.object(driver, "container") as container:
                # The prior relay is deliberately not reused by a new start.
                D["write_journal"](root, {}, D["MEDIA_RELAY_STATE"])
                other = {"id": D["MEDIA_LIBRARY"], "kind": "oci", "container": "new-mediaman"}
                driver.state["entries"].append(other)
                with self.assertRaises(FileExistsError):
                    driver.start_media_library(row, other, [], {}, None)
                container.assert_not_called()

    def test_memory_plan_rejects_file_fallback_and_exposed_internal_ports(self):
        plan, manifest = fixture()
        rows = {row["id"]: row for row in plan["profiles"]["full"]}
        self.assertIn(rows[D["MEMORY_WORKER"]], D["validate_plan"](plan, manifest, "full", "gemma"))
        with patch.dict(rows[D["MEMORY"]]["env"], BUNKER_MEMORY_BACKEND="file"):
            with self.assertRaisesRegex(ValueError, "reviewed production provider"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        for role in (D["MEMORY_DB"], D["MEMORY_RUNTIME"], D["MEMORY_WORKER"]):
            with self.subTest(role=role), patch.dict(rows[role], port=18300):
                with self.assertRaisesRegex(ValueError, "invalid or overlapping service port"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(rows["gateway"]["env"], BUNKER_MEMORY_URL="http://127.0.0.1:8080"):
            with self.assertRaisesRegex(ValueError, "private Gateway bindings"):
                D["validate_plan"](plan, manifest, "full", "gemma")

    def test_memory_network_keeps_secrets_and_the_internal_runtime_off_full_loopback(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, "owned-test")
            driver.module_secret = "fake-full-key"
            token = driver.state["token"]
            network = f"rc19-{token}-memory"
            details = [{"name": network, "driver": "bridge", "internal": True,
                        "dns_enabled": True, "labels": {D["OWNER"]: token}}]
            self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", driver.engine_env("oci"))
            with patch.object(driver, "engine") as podman:
                podman.return_value.stdout = json.dumps(details)
                driver.prepare_memory_network()
                self.assertEqual(podman.call_args_list[0].args,
                                 ("network", "create", "--driver=bridge", "--internal", "--label",
                                  f'{D["OWNER"]}={token}', network))
            self.assertIn(str(root / "memory-networks"), driver.engine_prefix("oci"))
            self.assertIn("--cgroup-manager=cgroupfs", driver.engine_prefix("oci"))
            with patch.object(driver, "systemd_podman_env", return_value={
                **driver.env, "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            }):
                environment = driver.engine_env("oci")
                self.assertEqual(environment["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
                self.assertEqual(environment["CONTAINERS_CONF_OVERRIDE"], str(root / "memory-containers.conf"))
                self.assertEqual(environment["XDG_RUNTIME_DIR"], str(root / "xdg-run"))
            self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", driver.env)
            roles = (D["MEMORY_DB"], D["MEMORY_RUNTIME"], D["MEMORY_WORKER"], D["MEMORY"])
            with patch.object(driver, "engine") as podman:
                for role in roles:
                    (root / "state" / role).mkdir(parents=True)
                    row = D["memory_service"](role, 18290)
                    driver.container(row, {"container": role}, row["argv"], row["env"], None)
            db, api, worker, provider = podman.call_args_list
            db_socket = root / "state" / D["MEMORY_DB"] / "socket"
            self.assertIn(f"type=bind,source={db_socket},target=/var/run/postgresql,rw", db.args)
            self.assertEqual(db_socket.stat().st_mode & 0o777, 0o700)
            self.assertIn("--user=999:999", db.args)
            self.assertIn("--userns=keep-id:uid=999,gid=999", db.args)
            self.assertIn("--read-only", db.args)
            self.assertNotIn("/var/run/postgresql:rw,noexec,nosuid,nodev,size=8m,uid=999,gid=999,mode=0775", db.args)
            for call in (db, api, worker, provider):
                self.assertIn("--network=" + network, call.args)
                self.assertNotIn(driver.memory_db_password, " ".join(call.args))
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", " ".join(call.args))
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", call.kwargs["process_env"])
            for call in (db, api, worker):
                self.assertNotIn("--publish", call.args)
                self.assertNotIn("BUNKER_MEMORY_TOKEN", call.kwargs["process_env"])
            self.assertIn("127.0.0.1:18290:8092", provider.args)
            self.assertEqual(provider.kwargs["process_env"],
                             {"BUNKER_MEMORY_TOKEN": driver.module_key(D["MEMORY_TOKEN_KEY"])})
            self.assertEqual(db.kwargs["process_env"], {"POSTGRES_PASSWORD": driver.memory_db_password})
            self.assertEqual(api.kwargs["process_env"], worker.kwargs["process_env"])
            self.assertIn(f":{driver.memory_db_password}@mem0plus-runtime-db:5432/memory_runtime",
                          api.kwargs["process_env"]["MEMORY_RUNTIME_POSTGRES_DSN"])
            self.assertNotIn("MEMORY_RUNTIME_POSTGRES_DSN", provider.kwargs["process_env"])

    def test_memory_postgres_refuses_an_existing_socket_mount(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            role = D["MEMORY_DB"]
            state = root / "state" / role
            state.mkdir(parents=True)
            (state / "socket").symlink_to(root)
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, "owned-test")
            driver.memory_network = "owned-network"
            row = D["memory_service"](role)
            with patch.object(driver, "engine") as podman:
                with self.assertRaisesRegex(ValueError, "new private PostgreSQL socket"):
                    driver.container(row, {"container": role}, row["argv"], row["env"], None)
            podman.assert_not_called()

    def test_full_memory_socket_requires_private_mount_and_preserves_owned_state_on_stop(self):
        check = D["full_memory_socket"]
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp, socket.socket(socket.AF_UNIX) as listener:
            root = Path(tmp).resolve()
            source = root / "host.sock"
            target = root / "xdg-run" / "systemd" / "private"
            target.parent.parent.mkdir(mode=0o700)
            target.parent.mkdir(mode=0o700)
            listener.bind(str(source))
            os.link(source, target)
            mount = f"29 1 1:1 / / rw - ext4 root rw\n31 29 0:44 /host {target} rw - tmpfs tmpfs rw\n"
            check(root, source, mount, fresh=True)
            with self.assertRaisesRegex(ValueError, "mounted privately"):
                check(root, source, "", fresh=True)
            with self.assertRaisesRegex(ValueError, "mounted privately"):
                check(root, source, mount.replace("rw -", "rw shared:5 -"), fresh=True)
            (target.parent.parent / "podman").mkdir()
            check(root, source, mount, fresh=False)
            with self.assertRaisesRegex(ValueError, "private Full"):
                check(root, source, mount, fresh=True)
            target.unlink()
            target.symlink_to(source)
            with self.assertRaisesRegex(ValueError, "current user's manager socket"):
                check(root, source, mount, fresh=False)

    def test_full_stop_requires_the_original_mount_namespace(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, ["boot", 1, 2])
            D["write_journal"](root, {**driver.state, "mount_namespace": [5, 6]})
            with patch.dict(G, {"full_mount_identity": lambda root, *, fresh: [5, 7]}):
                with patch.object(driver, "engine") as podman:
                    with self.assertRaisesRegex(ValueError, "mount namespace differs"):
                        driver.stop([])
                    podman.assert_not_called()
            with patch.dict(G, {"full_mount_identity": lambda root, *, fresh: [5, 6]}):
                driver.stop([])

    def test_stop_recovers_owned_initialized_container_after_interrupted_run(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, ["boot", 1, 2])
            entry = {"id": D["MEMORY"], "kind": "oci", "container": "owned-memory"}
            D["write_journal"](root, {**driver.state, "entries": [entry]})
            with patch.object(driver, "container_status", side_effect=[("initialized", 0), ("exited", 2)]) as status, \
                    patch.object(driver, "engine") as engine:
                driver.stop([])
            engine.assert_called_once_with("stop", "--time", "10", "owned-memory", store="oci")
            self.assertEqual(status.call_count, 2)
            self.assertTrue(json.loads((root / D["JOURNAL"]).read_bytes())["entries"][0]["stopped"])

    def test_vulkan_stop_waits_for_gpu_release_without_weakening_other_native_stops(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, ["boot", 1, 2])
            entries = [{"id": name, "kind": "native", "pid": pid}
                       for name, pid in (("vulkan", 101), ("gateway", 102), (D["WIKI_WORKER"], 103))]
            D["write_journal"](root, {**driver.state, "entries": entries})
            observed = []

            def stop(entry, token, timeout):
                self.assertEqual(token, driver.state["token"] + "-" + entry["id"])
                observed.append((entry["id"], timeout))

            with patch.dict(G, {"stop_native": stop}):
                driver.stop([])
            self.assertEqual(observed, [(D["WIKI_WORKER"], 60_000), ("gateway", 10_000), ("vulkan", 60_000)])
            self.assertTrue(all(entry["stopped"] for entry in json.loads((root / D["JOURNAL"]).read_bytes())["entries"]))

    def test_stop_refuses_initialized_container_that_remains_initialized(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, ["boot", 1, 2])
            entry = {"id": D["MEMORY"], "kind": "oci", "container": "owned-memory"}
            D["write_journal"](root, {**driver.state, "entries": [entry]})
            with patch.object(driver, "container_status", return_value=("initialized", 0)), \
                    patch.object(driver, "engine") as engine:
                with self.assertRaisesRegex(ValueError, "owned OCI service did not stop"):
                    driver.stop([])
            engine.assert_called_once_with("stop", "--time", "10", "owned-memory", store="oci")
            self.assertFalse(json.loads((root / D["JOURNAL"]).read_bytes())["entries"][0].get("stopped", False))

    def test_memory_readiness_requires_the_authenticated_production_backend(self):
        _, manifest = fixture()
        driver = D["Driver"](Path("/unused"), Path("/unused"), manifest, {"scope": "full"}, "owned-test")
        driver.module_secret = "fake-full-key"
        row = D["memory_service"](D["MEMORY"], 18290)
        with patch.object(D["http"].client, "HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"backend":"file"}'
            with self.assertRaisesRegex(ValueError, "expected readiness fields"):
                driver.memory_ready(row, time.monotonic() + 1, lambda: True)
            response.read.return_value = b'{"backend":"mem0plus-runtime-v1"}'
            driver.memory_ready(row, time.monotonic() + 1, lambda: True)
            self.assertEqual(connect.return_value.request.call_args.kwargs["headers"],
                             {"Authorization": "Bearer " + driver.module_key(D["MEMORY_TOKEN_KEY"])})

    def test_protocolist_mount_roles_match_the_signed_intake_contract(self):
        installer = runpy.run_path(str(ROOT / "install-amd-rc19.py"))
        self.assertEqual(D["PROTOCOLIST_MODELS"], installer["PROTOCOLIST_MODEL_FILES"])
        controller = runpy.run_path(str(ROOT / "activate-amd-rc19.py"))
        self.assertEqual(D["FULL"], controller["BASE_SERVICES"] | controller["FULL_SERVICES"])

    def test_exact_profiles_and_selected_model(self):
        plan, manifest = fixture()
        for scope, names in (("basic", D["BASIC"]), ("full", D["FULL"])):
            self.assertEqual({row["id"] for row in D["validate_plan"](plan, manifest, scope, "gemma")}, names)
        plan["profiles"]["basic"][0]["env"]["BUNKER_BAD"] = "@asset:wiki-zh"
        with self.assertRaisesRegex(ValueError, "unsafe service value"):
            D["validate_plan"](plan, manifest, "basic", "gemma")

    def test_rejects_bad_order_duplicate_ports_and_false_indexer_readiness(self):
        plan, manifest = fixture()
        for name, changes, error in (
            ("console", {"after": []}, "must follow Gateway"),
            ("console", {"port": plan["profiles"]["basic"][0]["port"]}, "overlapping"),
            ("wiki-indexer", {"probe": "/health"}, "invalid loopback"),
            ("vulkan", {"argv": ["@model:1"]}, "unsafe service value"),
            ("kiwix", {"uid": 0}, "non-root"),
            ("piper", {"mounts": []}, "signed Basic data"),
            ("kiwix", {"mounts": [{"source": "state:fake", "target": "/data/../run"}]}, "relative path"),
        ):
            with self.subTest(name=name, changes=changes):
                bad = copy.deepcopy(plan)
                next(row for row in bad["profiles"]["basic"] if row["id"] == name).update(changes)
                with self.assertRaisesRegex(ValueError, error):
                    D["validate_plan"](bad, manifest, "basic", "gemma")

    def test_incomplete_full_refuses_even_during_basic_preflight(self):
        plan, manifest = fixture()
        plan["profiles"]["full"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            D["validate_plan"](plan, manifest, "basic", "gemma")

    def test_full_wiki_requires_the_exact_apple_transport_and_pair(self):
        plan, manifest = fixture()
        row = next(item for item in plan["profiles"]["full"] if item["id"] == D["WIKI_WORKER"])
        self.assertIn(row, D["validate_plan"](plan, manifest, "full", "gemma"))
        with patch.dict(row, {"archives": ["wiki-ru"]}):
            with self.assertRaisesRegex(ValueError, "both selected top-mini"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(row, {"probe": "exit-zero"}):
            with self.assertRaisesRegex(ValueError, "invalid loopback"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        manifest["assets"][D["WIKI_TRANSPORT"]]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "pinned Apple transport"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_gateway_requires_stock_registry_and_unenrolled_devices(self):
        plan, manifest = fixture()
        rows = plan["profiles"]["full"]
        row = next(item for item in rows if item["id"] == D["AURA"])
        with patch.dict(row, {"env": row["env"] | {"MQTT_URL": "tcp://broker.invalid:1883"}}):
            with self.assertRaisesRegex(ValueError, "stock unenrolled binding"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        manifest["profiles"]["full"]["assets"].remove(D["REGISTRY_ROLE"])
        with self.assertRaisesRegex(ValueError, "must register stock modules"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_n8n_requires_local_engine_before_unenrolled_bridge(self):
        plan, manifest = fixture()
        rows = plan["profiles"]["full"]
        engine, bridge = (next(row for row in rows if row["id"] == D[key])
                          for key in ("N8N_ENGINE", "N8N_BRIDGE"))
        with patch.dict(engine, {"env": engine["env"] | {"N8N_LISTEN_ADDRESS": "0.0.0.0"}}):
            with self.assertRaisesRegex(ValueError, "loopback binding"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        for extra in ({"N8N_API_KEY": "test-key"}, {"N8N_WORKFLOW_MODE": "enrolled"},
                      {"N8N_BASE_URL": "http://example.invalid:5678"}):
            with self.subTest(extra=extra), patch.dict(bridge, {"env": bridge["env"] | extra}):
                with self.assertRaisesRegex(ValueError, "stock unenrolled binding"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        pos = rows.index(engine)
        rows[pos:pos + 2] = [bridge, engine]
        with self.assertRaisesRegex(ValueError, "module-n8n service order"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_protocolist_plan_locks_audio_inputs_model_and_effective_context(self):
        plan, manifest = fixture()
        manifest["models"][GEMMA] = manifest["models"]["gemma"]
        rows = plan["profiles"]["full"]
        api, worker, vulkan, gateway = (next(row for row in rows if row["id"] == name)
                                       for name in (D["PROTOCOLIST_API"], D["PROTOCOLIST_WORKER"], "vulkan", "gateway"))
        self.assertIn(worker, D["validate_plan"](plan, manifest, "full", GEMMA))
        for row, changes in (
            (worker, {"PROTOCOLIST_LLM_MODEL": "qwen"}),
            (worker, {"PROTOCOLIST_LLM_AUTH_MODE": "legacy"}),
            (worker, {"PROTOCOLIST_LLM_MAX_TOKENS": "512"}),
            (worker, {"PROTOCOLIST_LLM_URL": "http://example.invalid/v1/chat/completions"}),
            (api, {"PROTOCOLIST_LLM_WORKER_GRANT_FILE": "/tmp/external-grant"}),
        ):
            with self.subTest(changes=changes), patch.dict(row["env"], changes):
                with self.assertRaisesRegex(ValueError, "locked image, audio models and scoped worker"):
                    D["validate_plan"](plan, manifest, "full", GEMMA)
        with patch.dict(gateway["env"], {"LLM_URL": "http://other-runtime.invalid"}):
            with self.assertRaisesRegex(ValueError, "owned selected Vulkan"):
                D["validate_plan"](plan, manifest, "full", GEMMA)
        for key, value in (("BUNKER_LOCAL_LLM_SOCKET", "/tmp/foreign.sock"),
                           ("BUNKER_BOOTSTRAP_USER_ID", "usr_" + "0" * 32),
                           ("BUNKER_INSTALLED_CODER_TOOL_ENABLED", "false")):
            with self.subTest(key=key), patch.dict(gateway["env"], {key: value}):
                with self.assertRaisesRegex(ValueError, "owned selected Vulkan"):
                    D["validate_plan"](plan, manifest, "full", GEMMA)
        with patch.dict(vulkan, {"argv": ["127.0.0.1" if v == "@vulkan-host" else v for v in vulkan["argv"]]}):
            with self.assertRaisesRegex(ValueError, "advertise the accepted model"):
                D["validate_plan"](plan, manifest, "full", GEMMA)
        coder = next(row for row in rows if row["id"] == D["CODER"])
        with patch.dict(coder, {"workspace_user": "rc19-coder"}):
            with self.assertRaisesRegex(ValueError, "installed workspace owner"):
                D["validate_plan"](plan, manifest, "full", GEMMA)
        for argv in ([*vulkan["argv"], "-c", "8192"], [*vulkan["argv"][:-1], "2"],
                     ["8192" if val == "20992" else val for val in vulkan["argv"]]):
            with self.subTest(argv=argv), patch.dict(vulkan, {"argv": argv}):
                with self.assertRaisesRegex(ValueError, "single 20992-token slot"):
                    D["validate_plan"](plan, manifest, "full", GEMMA)
        manifest["profiles"]["full"]["assets"].remove("protocolist-whisper-vad")
        with self.assertRaisesRegex(ValueError, "selected signed data"):
            D["validate_plan"](plan, manifest, "full", GEMMA)

    def test_protocolist_worker_is_the_only_container_given_model_credentials(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = D["Driver"](root, root, manifest, {"scope": "full", "model": GEMMA}, "owned-test")
            driver.module_secret = "fake-module-secret"
            driver.protocolist_grant_sha = "1" * 64
            api, worker = (D["protocolist_service"](name, 18093)
                           for name in (D["PROTOCOLIST_API"], D["PROTOCOLIST_WORKER"]))
            for name in (api["id"], worker["id"]):
                (root / "state" / name).mkdir(parents=True)
            for mount in api["mounts"][1:]:
                role = mount["source"].removeprefix("asset:")
                manifest["assets"][role] = {"path": f"payload/{role}"}
            with patch.object(driver, "engine") as podman:
                for row in (api, worker):
                    env = {key: driver.expand(value, row, {"gateway": 18100}) for key, value in row["env"].items()}
                    driver.container(row, {"container": row["id"]}, [], env, None)
            api_call, worker_call = podman.call_args_list
            shared = root / "state" / D["PROTOCOLIST_API"] / "protocolist-data"
            mount = f"type=bind,source={shared},target=/var/lib/protocolist,rw"
            self.assertIn(mount, api_call.args)
            self.assertIn(mount, worker_call.args)
            self.assertFalse(any("GRANT" in arg or arg.startswith("PROTOCOLIST_LLM_") for arg in api_call.args))
            self.assertIn(f"type=bind,source={driver.protocolist_grant_path()},target={D['PROTOCOLIST_GRANT']},ro",
                          worker_call.args)
            self.assertIn(f"PROTOCOLIST_LLM_MODEL={GEMMA}", worker_call.args)
            self.assertIn("PROTOCOLIST_LLM_URL=http://127.0.0.1:18100/v1/chat/completions", worker_call.args)
            self.assertIn("PROTOCOLIST_LLM_MAX_TOKENS=4096", worker_call.args)
            for call in (api_call, worker_call):
                models = [arg for arg in call.args if ",target=/models/" in arg]
                self.assertEqual(len(models), 11)
                self.assertTrue(all(arg.endswith(",ro") for arg in models))
                self.assertEqual(call.kwargs["process_env"], {"BUNKER_MODULE_SIGNING_KEY": driver.module_key("protocolist")})

    def test_protocolist_fence_holds_the_stock_pipe_and_does_not_log_the_token(self):
        _, manifest = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = D["Driver"](root, root, manifest, {"scope": "full", "model": GEMMA}, "owned-test")
            driver.protocolist_grant_path().parent.mkdir(parents=True)
            grant_path = driver.openclaw_grant_path()
            grant_path.parent.mkdir(parents=True)
            grant_path.write_text("1" * 64, encoding="ascii")
            grant_path.chmod(0o400)
            gateway = {"id": "gateway", "kind": "native"}
            driver.state["entries"].append(gateway)
            process_fds = []

            def spawn(_entry, _argv, _cwd, _env, _log, *, pass_fds):
                process_fds.append(os.dup(pass_fds[0]))
                return lambda: True

            try:
                with patch.object(driver, "spawn", side_effect=spawn) as started:
                    alive = driver.start_full_gateway(gateway, ["/test/gateway"], root, {}, None)
                self.assertTrue(alive())
                fence_call, gateway_call = started.call_args_list
                self.assertEqual(fence_call.args[0]["id"], D["PROTOCOLIST_FENCE"])
                self.assertNotIn("BUNKER_LLM_CLIENTS", fence_call.args[3])
                grant = driver.protocolist_grant_path().read_bytes()
                self.assertEqual(driver.protocolist_grant_path().stat().st_mode & 0o777, 0o400)
                self.assertEqual(driver.protocolist_grant_sha, hashlib.sha256(grant).hexdigest())
                self.assertEqual(gateway_call.args[3]["BUNKER_LLM_CLIENTS"],
                                 "protocolist-worker=" + grant.decode() + ",openclaw=" + "1" * 64)
                self.assertNotIn(grant.decode(), " ".join(gateway_call.args[1]))
                self.assertNotIn(grant, (root / D["JOURNAL"]).read_bytes())
                self.assertEqual(os.read(process_fds[1], 16), bytes.fromhex(driver.state["token"]))
                with self.assertRaises(BlockingIOError):
                    os.read(process_fds[1], 1)
                os.close(process_fds.pop(0))
                self.assertEqual(os.read(process_fds[0], 1), b"")
            finally:
                for fd in process_fds:
                    os.close(fd)

    def test_protocolist_api_readiness_rejects_a_fake_audio_pipeline(self):
        row = D["protocolist_service"](D["PROTOCOLIST_API"], 18093)
        with patch.object(D["http"].client, "HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"status":"ready","pipeline_mode":"fake","asr_engine":"whisper-gigaam"}'
            with self.assertRaisesRegex(ValueError, "expected readiness fields"):
                D["probe"](row, time.monotonic() + 1, lambda: True, None, fields=D["PROTOCOLIST_READY"])
            response.read.return_value = json.dumps(D["PROTOCOLIST_READY"]).encode()
            D["probe"](row, time.monotonic() + 1, lambda: True, None, fields=D["PROTOCOLIST_READY"])

    def test_n8n_isolated_container_mounts_and_keys(self):
        plan, manifest = fixture()
        engine, bridge = [row for row in plan["profiles"]["full"] if row["id"] in
                          {D["N8N_ENGINE"], D["N8N_BRIDGE"]}]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, "owned-test")
            driver.module_secret = "fake-module-secret"
            for row in (engine, bridge):
                (root / "state" / row["id"]).mkdir(parents=True)
            driver.prepare_unenrolled_n8n()
            catalog = root / "state/module-n8n/workflows.json"
            self.assertEqual(catalog.read_bytes(), b'{"workflows":[]}\n')
            with self.assertRaises(FileExistsError):
                driver.prepare_unenrolled_n8n()
            ports = {row["id"]: row["port"] for row in (engine, bridge)}
            with patch.object(driver, "engine") as podman:
                for row in (engine, bridge):
                    env = {key: driver.expand(value, row, ports) for key, value in row["env"].items()}
                    keys = {"N8N_ENCRYPTION_KEY": "engine-test-key"} if row is engine else {}
                    driver.container(row, {"container": row["id"]}, [], env, None, secrets_env=keys)
                engine_call, bridge_call = podman.call_args_list
                self.assertIn("N8N_ENCRYPTION_KEY", engine_call.args)
                self.assertNotIn("engine-test-key", " ".join(engine_call.args))
                self.assertEqual(engine_call.kwargs["process_env"], {"N8N_ENCRYPTION_KEY": "engine-test-key"})
                engine_data = root / "state/n8n-engine/n8n-data"
                self.assertIn(f"type=bind,source={engine_data},target=/home/node/.n8n,rw", engine_call.args)
                self.assertIn(f"N8N_BASE_URL=http://127.0.0.1:{engine['port']}", bridge_call.args)
                self.assertIn(f"type=bind,source={catalog},target={D['N8N_CATALOG_TARGET']},ro", bridge_call.args)
                self.assertEqual(bridge_call.kwargs["process_env"], {"BUNKER_MODULE_SIGNING_KEY": driver.module_key("n8n")})
                self.assertIn("--read-only", bridge_call.args)

    def test_n8n_enrollment_uses_stock_allowlist_and_private_files(self):
        flow = {"alias": "qa-receipt", "display_name": "QA receipt", "description": "Local fixture",
                "workflow_id": "test-1", "webhook_path": "/webhook/qa-receipt"}
        data = {"schema": D["N8N_CONFIG_SCHEMA"], "api_key": "a" * 32,
                "webhook_authorization": "Bearer " + "b" * 32, "workflows": [flow]}
        result = D["parse_n8n_config"](json.dumps(data).encode())
        self.assertEqual(json.loads(result["workflows.json"]), {"workflows": [flow]})
        self.assertEqual(result["api-key"], b"a" * 32)
        for invalid in ([], [flow, flow], [flow | {"webhook_path": "https://external.example/"}],
                        [flow | {"timeout_seconds": True}]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                D["parse_n8n_config"](json.dumps(data | {"workflows": invalid}).encode())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "config.json"
            path.write_text(json.dumps(data))
            path.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "owner-only"):
                D["read_n8n_config"](path)
            path.chmod(0o600)
            self.assertEqual(D["read_n8n_config"](path), result)

    def test_n8n_admin_waits_for_editor_routes_after_engine_readiness(self):
        plan, manifest = fixture()
        row = next(r for r in plan["profiles"]["full"] if r["id"] == D["N8N_ENGINE"])
        driver = D["Driver"](Path("/component"), Path("/media"), manifest, {"scope": "full"}, "owned-test")
        with patch.dict(G, {"probe": Mock()}) as namespace:
            driver.n8n_admin_ready(row, 100, lambda: True)
            self.assertEqual([call.args[0]["probe"] for call in namespace["probe"].call_args_list],
                             ["/healthz/readiness", "/rest/settings"])

    def test_enrolled_n8n_waits_for_route_registration_but_refuses_bad_key(self):
        plan, manifest = fixture()
        bridge = next(r for r in plan["profiles"]["full"] if r["id"] == D["N8N_BRIDGE"])
        driver = D["Driver"](Path("/component"), Path("/media"), manifest, {"scope": "full"}, "owned-test")
        driver.n8n_ports = {D["N8N_ENGINE"]: 18096}
        entry = {"container": "test-bridge"}
        with patch.dict(G, {"probe": Mock(), "time": SimpleNamespace(monotonic=lambda: 10, sleep=Mock())}):
            with patch.object(driver, "engine", side_effect=[SimpleNamespace(returncode=1, stderr="HTTP/1.1 404 Not Found"),
                                                             SimpleNamespace(returncode=0, stderr="HTTP/1.1 200 OK")]) as engine:
                driver.n8n_ready(bridge, entry, 100, lambda: True)
                self.assertEqual(engine.call_count, 2)
            with patch.object(driver, "engine", return_value=SimpleNamespace(returncode=1, stderr="HTTP/1.1 401 Unauthorized")) as engine:
                with self.assertRaisesRegex(ValueError, "HTTP 401"):
                    driver.n8n_ready(bridge, entry, 100, lambda: True)
                self.assertEqual(engine.call_count, 1)

    def test_enrolled_n8n_engine_is_not_published_and_bridge_uses_file_secrets(self):
        plan, manifest = fixture()
        engine, bridge = [row for row in plan["profiles"]["full"] if row["id"] in
                          {D["N8N_ENGINE"], D["N8N_BRIDGE"]}]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "original" / "state"
            driver = D["Driver"](root, root, manifest, {"scope": "full"}, "owned-test", resume_state=origin)
            driver.module_secret = "fake-module-secret"
            driver.n8n_mode = "enrolled"
            driver.n8n_ports = {row["id"]: row["port"] for row in (engine, bridge)}
            driver.n8n_network = "owned-private-n8n"
            (origin / "n8n-engine/n8n-data").mkdir(parents=True, mode=0o700)
            (origin / "module-n8n/bridge-data").mkdir(parents=True, mode=0o700)
            with patch.object(driver, "engine") as podman:
                for row in (engine, bridge):
                    env = {key: driver.expand(value, row, driver.n8n_ports) for key, value in row["env"].items()}
                    driver.container(row, {"container": row["id"]}, [], env, None)
                engine_call, bridge_call = podman.call_args_list
                self.assertIn("--network=owned-private-n8n", engine_call.args)
                self.assertNotIn("--publish", engine_call.args)
                self.assertIn("N8N_LISTEN_ADDRESS=0.0.0.0", engine_call.args)
                self.assertIn("--network=owned-private-n8n", bridge_call.args)
                self.assertIn(f"127.0.0.1:{bridge['port']}:{bridge['port']}", bridge_call.args)
                self.assertIn(f"N8N_BASE_URL=http://n8n-engine:{engine['port']}", bridge_call.args)
                self.assertIn("N8N_WORKFLOW_MODE=enrolled", bridge_call.args)
                self.assertIn("N8N_API_KEY_FILE=/etc/bunker-n8n/api-key", bridge_call.args)
                self.assertIn(f"type=bind,source={origin / 'module-n8n/bridge-data'},target=/var/lib/bunker-n8n,rw", bridge_call.args)
                self.assertIn(f"type=bind,source={root / 'n8n-local/api-key'},target=/etc/bunker-n8n/api-key,ro", bridge_call.args)

    def test_enrolled_definition_requires_exact_apple_pin(self):
        raw = b"id: n8n\nruntime:\n  endpoint: http://bunker-module-n8n:8096\n#"
        raw += b"x" * (3934 - len(raw))
        digest = hashlib.sha256(raw).hexdigest()
        doc = {"n8n_enrolled": {"sha256": digest, "text": raw.decode()}}
        with patch.dict(G, {"N8N_ENROLLED_PIN": digest}):
            self.assertIn(b"endpoint: http://127.0.0.1:18097", D["enrolled_n8n_definition"](doc, 18097))
            changed = raw[:-1] + b"y"
            with self.assertRaisesRegex(ValueError, "differs from Apple"):
                D["enrolled_n8n_definition"]({"n8n_enrolled": {"text": changed.decode(), "sha256": hashlib.sha256(changed).hexdigest()}}, 18097)

    def test_stock_registry_changes_only_endpoint_and_rejects_enrolled_variants(self):
        definitions, ports = {}, {}
        for i, (name, (service, alias, port)) in enumerate(D["STOCK_GATEWAY_ROUTES"].items()):
            endpoint = "endpoint_env: BUNKER_PROTOCOLIST_URL" if alias is None else f"endpoint: http://{alias}:{port}"
            raw = f"id: {name}\nruntime:\n  {endpoint}\nhealth:\n  ready: /health\n"
            definitions[name] = {"text": raw, "sha256": hashlib.sha256(raw.encode()).hexdigest()}
            ports[service] = 18400 + i
        bundle = {"schema": D["REGISTRY_SCHEMA"], "modules": definitions}
        with self.assertRaisesRegex(ValueError, "exact RC19 archivarius"):
            D["render_module_registry"](bundle, ports)
        pins = {role: definitions[role]["sha256"] for role in definitions}
        with patch.dict(G, {"STOCK_MODULE_PINS": pins}):
            rendered = D["render_module_registry"](bundle, ports)
            for role in ("aura-home", "geo", "mcp-adapter", "media-library", "protocolist"):
                with self.subTest(role=role):
                    variant = definitions[role]["text"] + "# changed body with a matching supplied hash\n"
                    mutated = definitions | {role: {"text": variant, "sha256": hashlib.sha256(variant.encode()).hexdigest()}}
                    with self.assertRaisesRegex(ValueError, f"exact RC19 {role}"):
                        D["render_module_registry"](bundle | {"modules": mutated}, ports)
            with self.assertRaisesRegex(ValueError, "shared signed Gateway port: protocolist"):
                D["render_module_registry"](bundle, ports | {D["PROTOCOLIST_API"]: ports[D["MEDIA_LIBRARY"]]})
        protocolist = definitions["protocolist"]["text"].encode()
        self.assertEqual(rendered["protocolist"], protocolist)
        old = definitions["archivarius"]["text"]
        expected = old.replace("http://bunker-module-archivarius:8092", "http://127.0.0.1:18400")
        self.assertEqual(rendered["archivarius"], expected.encode())

    def test_gateway_checks_every_registered_module_before_starting(self):
        plan, manifest = fixture()
        gateway = next(row for row in plan["profiles"]["full"] if row["id"] == "gateway")
        for service, _, _ in D["STOCK_GATEWAY_ROUTES"].values():
            with self.subTest(service=service), patch.dict(gateway, {"after": [x for x in gateway["after"] if x != service]}):
                with self.assertRaisesRegex(ValueError, "Full Gateway must follow every registered module"):
                    D["validate_plan"](plan, manifest, "full", "gemma")

    def test_refuses_missing_full_archive_and_extra_basic_archive(self):
        plan, manifest = fixture()
        asset = "edia-zh-top-nopic-2026-09"
        manifest["profiles"]["full"]["assets"].remove(asset)
        kiwix = next(row for row in plan["profiles"]["full"] if row["id"] == "kiwix")
        mount = next(row for row in kiwix["mounts"] if row["source"] == "asset:" + asset)
        kiwix["mounts"].remove(mount)
        kiwix["argv"].remove(mount["target"])
        with self.assertRaisesRegex(ValueError, "must select its exact signed Wiki archives"):
            D["validate_plan"](plan, manifest, "full", "gemma")
        manifest["profiles"]["full"]["assets"].append(asset)
        manifest["profiles"]["basic"]["assets"].append(asset)
        with self.assertRaisesRegex(ValueError, "must select its exact signed Wiki archives"):
            D["validate_plan"](plan, manifest, "basic", "gemma")

    def test_refuses_an_e5_substitute_and_wrong_generation(self):
        plan, manifest = fixture()
        binding = next(row for row in plan["profiles"]["full"] if row["id"] == D["WIKI_E5_ROLE"])
        with patch.dict(binding, {"image": "sha256:" + "b" * 64}):
            with self.assertRaisesRegex(ValueError, "must bind the signed E5"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        gateway = next(row for row in plan["profiles"]["full"] if row["id"] == "gateway")
        gateway["env"]["BUNKER_WIKI_MULTILINGUAL_GENERATION"] = "wrong"
        with self.assertRaisesRegex(ValueError, "must use the exact RC19 E5 generation"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_refuses_valhalla_build_mode_and_unbudgeted_graph(self):
        plan, manifest = fixture()
        valhalla = next(row for row in plan["profiles"]["full"] if row["id"] == "valhalla")
        for field, value in (("argv", ["build_tiles"]), ("expand_bytes", 1), ("mounts", [{"source": "state:fake"}])):
            with self.subTest(field=field), patch.dict(valhalla, {field: value}):
                with self.assertRaisesRegex(ValueError, "must serve the selected signed road graph"):
                    D["validate_plan"](plan, manifest, "full", "gemma")

    def test_refuses_unbound_or_unbudgeted_geo(self):
        plan, manifest = fixture()
        geo = next(row for row in plan["profiles"]["full"] if row["id"] == "module-geo")
        for changes in ({"expand_bytes": 1},
                        {"env": geo["env"] | {"BUNKER_GEO_VALHALLA_URL": "http://127.0.0.1:8002"}}):
            with self.subTest(changes=changes), patch.dict(geo, changes):
                with self.assertRaisesRegex(ValueError, "complete signed local content"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        manifest["profiles"]["full"]["assets"].remove("geo-public-trust")
        with self.assertRaisesRegex(ValueError, "complete signed local content"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_refuses_archivarius_port_overlap_and_unreviewed_bridge(self):
        plan, manifest = fixture()
        rows = plan["profiles"]["full"]
        row = next(item for item in rows if item["id"] == D["ARCHIVARIUS"])
        later = next(item for item in rows if item["id"] == "gateway")
        for port in (row["port"], rows[0]["port"], later["port"]):
            with self.subTest(port=port), patch.dict(row, {"store_port": port}):
                with self.assertRaisesRegex(ValueError, "overlapping .*port"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        with patch.dict(row, {"env": {"ARCHIVARIUS_URL": "http://127.0.0.1:8000"}}):
            with self.assertRaisesRegex(ValueError, "separate owned store"):
                D["validate_plan"](plan, manifest, "full", "gemma")

    def test_requires_dataclerk_to_follow_the_local_embedder(self):
        plan, manifest = fixture()
        rows = plan["profiles"]["full"]
        row = next(item for item in rows if item["id"] == D["DATACLERK"])
        self.assertIn(row, D["validate_plan"](plan, manifest, "full", "gemma"))
        with patch.dict(row, {"after": []}):
            with self.assertRaisesRegex(ValueError, "local embeddings"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        for key, unsafe in (("DATACLERK_SUMMARY_URL", "http://127.0.0.1:8080/v1"),
                            ("DATACLERK_SUMMARY_MODEL", "qwen3.6-35b-a3b-q5")):
            with self.subTest(key=key), patch.dict(row["store"]["env"], {key: unsafe}):
                with self.assertRaisesRegex(ValueError, "selected-model summaries"):
                    D["validate_plan"](plan, manifest, "full", "gemma")
        archivarius = next(item for item in rows if item["id"] == D["ARCHIVARIUS"])
        with patch.dict(row, {"store_port": archivarius["store_port"]}):
            with self.assertRaisesRegex(ValueError, "overlapping .*port"):
                D["validate_plan"](plan, manifest, "full", "gemma")
        manifest["assets"]["embedding-model"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "pinned CPU-only All-MiniLM"):
            D["validate_plan"](plan, manifest, "full", "gemma")

    def test_full_refuses_coder_without_worker_probe_pinned_job_or_gateway_registration(self):
        plan, manifest = fixture()
        gateway_env = next(row["env"] for row in plan["profiles"]["full"] if row["id"] == "gateway")
        for name, changes, error in (
            (D["CODER"], {"probe": "/health/live"}, "signed package and job image"),
            (D["CODER"], {"coder_job_manifest": IMAGE}, "invalid Coder OCI identity"),
            (D["CODER"], {"env": {"CODER_SANDBOX_BACKEND": "fake"}}, "signed package and job image"),
            ("gateway", {"env": {k: v for k, v in gateway_env.items() if k != "BUNKER_CODER_URL"}}, "must register"),
            ("vulkan", {"argv": ["--model", "@model:0"]}, "advertise the accepted model"),
        ):
            with self.subTest(name=name, changes=changes):
                bad = copy.deepcopy(plan)
                next(row for row in bad["profiles"]["full"] if row["id"] == name).update(changes)
                with self.assertRaisesRegex(ValueError, error):
                    D["validate_plan"](bad, manifest, "full", "gemma")

    def test_refuses_unsigned_english_snapshot_and_inline_qdrant_token(self):
        plan, manifest = fixture()
        manifest["assets"][D["WIKI_EN_SNAPSHOT"]]["sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "must use its signed English Wiki snapshot"):
            D["validate_plan"](plan, manifest, "basic", "gemma")
        manifest["assets"][D["WIKI_EN_SNAPSHOT"]]["sha256"] = D["WIKI_EN_SNAPSHOT_SHA"]
        gateway = next(row for row in plan["profiles"]["basic"] if row["id"] == "gateway")
        gateway["env"]["QDRANT_API_KEY"] = "not-a-runtime-issued-key"
        with self.assertRaisesRegex(ValueError, "credentials are generated"):
            D["validate_plan"](plan, manifest, "basic", "gemma")


class TestNativeExtraction(unittest.TestCase):
    def unpack(self, root, filename="vulkan/lib.so.1", link="lib.so.1", budget=10):
        with tarfile.open(root / "test.tar", "w") as archive:
            for kind, name in (("file", filename), ("link", "vulkan/lib.so")):
                member = tarfile.TarInfo(name)
                if kind == "file":
                    member.size = 3
                    archive.addfile(member, io.BytesIO(b"abc"))
                else:
                    member.type = tarfile.SYMTYPE
                    member.linkname = link
                    archive.addfile(member)
        D["unpack"](root / "test.tar", root / "out", "vulkan", budget, time.monotonic() + 5)

    def test_inside_link_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.unpack(root)
            self.assertEqual((root / "out/vulkan/lib.so").read_bytes(), b"abc")

    def test_rejects_outside_links_archive_traversal_and_over_budget(self):
        for kwargs, error in (({"link": "../../outside"}, "escapes"), ({"filename": "../oops"}, "relative"),
                              ({"budget": 2}, "exceeds"), ({"link": "/etc/passwd"}, "unsafe")):
            with self.subTest(kwargs=kwargs), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ValueError, error):
                    self.unpack(Path(directory), **kwargs)


class TestRoadGraph(unittest.TestCase):
    def test_extracts_only_routing_members_and_binds_the_owned_config_to_loopback(self):
        body = {
            "metadata.json": b'{"schema_version":"bunker.geo.routing/v1","engine":"valhalla","profiles":["car"]}',
            "valhalla.json": b'{"httpd":{"service":{"listen":"tcp://*:8002"}},"mjolnir":{"tile_extract":"/custom_files/valhalla_tiles.tar"}}',
            "valhalla_tiles.tar": b"synthetic",
        }

        def append(archive, name, data):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inner = io.BytesIO()
            with tarfile.open(fileobj=inner, mode="w") as archive:
                for name, data in body.items():
                    append(archive, name, data)
            package = root / "road.tar"
            with tarfile.open(package, "w") as archive:
                append(archive, D["ROUTE_ENVELOPE"], inner.getvalue())
                append(archive, "not-a-routing-member", b"do not stage")
            bounds = {name: len(data) for name, data in body.items()}
            with patch.dict(G, {"ROUTE_MEMBERS": bounds, "ROUTE_ENVELOPE_BYTES": len(inner.getvalue())}):
                with self.assertRaisesRegex(ValueError, "exceeds signed expansion budget"):
                    D["unpack_valhalla"](package, root / "too-small", 1, time.monotonic() + 5)
                target = root / "graph"
                D["unpack_valhalla"](package, target, sum(bounds.values()), time.monotonic() + 5)
            self.assertEqual({p.name for p in target.iterdir()}, body.keys())
            config = json.loads((target / "valhalla.json").read_bytes())
            self.assertEqual(config["httpd"]["service"]["listen"], "tcp://127.0.0.1:8002")


class TestGeoContentExtraction(unittest.TestCase):
    def test_accepts_only_the_expected_pack_and_exact_expansion(self):
        prefix = "world-low/2026-11-23.1/"
        entries = [prefix + name for name in ("manifest.json", "manifest.sig", "basemap.pmtiles")]
        for paths, budget, error in (
            (entries, 3, None),
            (entries, 2, "exceeds"),
            (entries[:2], 3, "incomplete"),
            (entries + ["other/2026-11-23.1/extra"], 4, "unexpected path"),
        ):
            with self.subTest(paths=paths, budget=budget), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "pack.tar"
                with tarfile.open(source, "w") as archive:
                    for name in paths:
                        member = tarfile.TarInfo(name)
                        member.size = 1
                        archive.addfile(member, io.BytesIO(b"x"))
                args = (source, root / "content", "world-low", "2026-11-23.1", budget, time.monotonic() + 5)
                if error:
                    with self.assertRaisesRegex(ValueError, error):
                        D["unpack_geo_pack"](*args)
                else:
                    pack = D["unpack_geo_pack"](*args)
                    self.assertEqual((pack / "basemap.pmtiles").read_bytes(), b"x")


class TestLocalOciCarrier(unittest.TestCase):
    def test_retags_only_the_stale_registry_alias_without_mutating_the_carrier(self):
        manifest = json.dumps({"config": {"digest": IMAGE}}).encode()
        digest = hashlib.sha256(manifest).hexdigest()
        index = {"manifests": [{"digest": "sha256:" + digest, "size": len(manifest), "annotations": {
            "org.opencontainers.image.ref.name": "example.invalid/app@sha256:" + "b" * 64}}]}
        members = {"index.json": json.dumps(index).encode(), "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                   "blobs/sha256/" + digest: manifest}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "image.tar"
            with tarfile.open(source, "w") as archive:
                for name, data in members.items():
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
            before = source.read_bytes()
            with D["local_image_archive"](source, "valhalla", IMAGE, root, time.monotonic() + 5) as local:
                self.assertNotEqual(local, source)
                with tarfile.open(local, "r:") as archive:
                    fixed = json.load(archive.extractfile("index.json"))["manifests"][0]
                    self.assertEqual(fixed["annotations"]["org.opencontainers.image.ref.name"],
                                     "localhost/bunker-rc19-valhalla:offline")
                    self.assertEqual(fixed["digest"], "sha256:" + digest)
                    self.assertEqual(archive.extractfile("blobs/sha256/" + digest).read(), manifest)
            self.assertEqual(source.read_bytes(), before)
            self.assertFalse(local.exists())
            with self.assertRaisesRegex(ValueError, "does not contain its pinned image"):
                with D["local_image_archive"](source, "valhalla", "sha256:" + "c" * 64, root, time.monotonic() + 5):
                    self.fail("a different image digest must never be imported")


class TestHostBaseline(unittest.TestCase):
    def test_exact_host_prerequisites_are_checked_without_installing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "host-packages.tar"
            locked = "".join(f"{name}=1.2-3\n" for name in sorted(D["HOST_ROOTS"]))
            with tarfile.open(path, "w") as archive:
                for name, value in (("platform.tsv", "ubuntu\t26.04\tamd64\t20261123T000000Z\n"),
                                    ("roots.lock", locked)):
                    raw = value.encode()
                    entry = tarfile.TarInfo(f"host-packages/{name}")
                    entry.size = len(raw)
                    archive.addfile(entry, io.BytesIO(raw))
            with patch.object(Path, "read_text", return_value='ID=ubuntu\nVERSION_ID="26.04"\n'), \
                    patch.object(G["subprocess"], "run", return_value=subprocess.CompletedProcess([], 0, "ii \t1.2-3")) as cmd:
                D["check_host_baseline"](path)
                self.assertEqual(len(cmd.call_args_list), len(D["HOST_ROOTS"]))
                self.assertTrue(all(call.args[0][:2] == ["/usr/bin/dpkg-query", "-W"] for call in cmd.call_args_list))
                cmd.return_value = subprocess.CompletedProcess([], 0, "ii \t2.0-1")
                with self.assertRaisesRegex(ValueError, "host package differs"):
                    D["check_host_baseline"](path)


class TestOwnership(unittest.TestCase):
    def test_network_namespace_refuses_an_external_interface(self):
        with patch.object(G["sys"], "platform", "linux"), patch.object(G["os"], "geteuid", return_value=1000), \
                patch.object(G["os"], "pidfd_open", create=True), patch.object(G["signal"], "pidfd_send_signal", create=True), \
                patch.object(G["socket"], "if_nameindex", return_value=[(1, "lo"), (2, "eth0")]):
            with self.assertRaisesRegex(ValueError, "loopback-only"):
                D["namespace"]()

    def driver(self, directory, scope="basic"):
        _, manifest = fixture()
        return D["Driver"](Path(directory), Path(directory) / "prepared", manifest, {"scope": scope}, ["boot", 1, 2])

    def test_summary_fixture_rejects_swapped_dates(self):
        helper = runpy.run_path(str(ROOT / "check-rc19-dataclerk-wiring.py"))["fixture_summary_facts"]
        report = "\u0411\u044e\u0434\u0436\u0435\u0442\u043d\u044b\u0439 \u043e\u0442\u0447\u0435\u0442"
        meeting = "\u0412\u0441\u0442\u0440\u0435\u0447\u0430"
        monday = "\u043f\u043e\u043d\u0435\u0434\u0435\u043b\u044c\u043d\u0438\u043a"
        thursday = "\u0447\u0435\u0442\u0432\u0435\u0440\u0433"
        self.assertTrue(helper(f"{report}: {monday}. {meeting}: {thursday}."))
        self.assertFalse(helper(f"{report}: {thursday}. {meeting}: {monday}."))

    def test_private_oci_command_and_wrong_network_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            row = {"id": "kiwix", "image": IMAGE, "entrypoint": None, "mounts": [], "uid": 1000, "gid": 1000}
            with patch.dict(G, {"namespace": lambda: driver.netns}), \
                    patch.object(G["subprocess"], "run", return_value=subprocess.CompletedProcess([], 0)) as run:
                driver.container(row, {"container": "owned-test"}, ["--offline"], {}, None)
            command = run.call_args.args[0]
            self.assertEqual(command[1:6], ["--remote=false", "--root", str(driver.root / "oci"),
                                           "--runroot", str(driver.root / "oci-run")])
            self.assertIn("--pull=never", command)
            self.assertIn("--network=host", command)
            self.assertIn("--userns=keep-id:uid=1000,gid=1000", command)
            self.assertNotIn("--privileged", command)
            with patch.dict(G, {"namespace": lambda: ["different"]}):
                with self.assertRaisesRegex(ValueError, "namespace changed"):
                    driver.engine("info")

    def test_coder_job_store_is_separate_and_retains_systemd_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            self.assertIn("--remote=false", driver.engine_prefix("coder-oci"))
            self.assertIn("--cgroup-manager=systemd", driver.engine_prefix("coder-oci"))
            self.assertIn(str(driver.root / "coder-oci"), driver.engine_prefix("coder-oci"))
            self.assertNotIn(str(driver.root / "oci"), driver.engine_prefix("coder-oci"))

    def test_stock_wiki_workers_have_a_separate_delegated_store(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            self.assertIn("--cgroup-manager=systemd", driver.engine_prefix("wiki-oci"))
            self.assertIn(str(driver.root / "wiki-oci"), driver.engine_prefix("wiki-oci"))
            self.assertNotIn(str(driver.root / "coder-oci"), driver.engine_prefix("wiki-oci"))

    def test_wiki_worker_must_make_contact_before_counting_as_started(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            known = {"identity": driver.state["identity"]}
            D["write_journal"](driver.root, known | {"status": "scheduled"}, D["WIKI_WORKER_STATE"])
            with patch.object(time, "sleep"), patch.object(time, "monotonic", side_effect=[0, 0, 2]):
                with self.assertRaisesRegex(ValueError, "did not schedule"):
                    driver.wiki_worker_scheduled(lambda: True, 1)
            D["write_journal"](driver.root, known | {"status": "indexing"}, D["WIKI_WORKER_STATE"])
            driver.wiki_worker_scheduled(lambda: True, 1)
            with self.assertRaisesRegex(ValueError, "supervisor stopped"):
                driver.wiki_worker_scheduled(lambda: False, 1)

    def test_dataclerk_starts_store_before_bridge_and_uses_private_local_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            for name in ("logs", "state"):
                (driver.root / name).mkdir()
            driver.module_secret = "a" * 64
            driver.state["identity"]["model"] = "gemma-4-e4b-it-q6-k"
            row = D["dataclerk_service"](18091, 18191, IMAGE)
            entry = {"id": row["id"], "container": "owned-bridge", "kind": "oci"}
            driver.state["entries"].append(entry)
            with (
                patch.object(driver, "container", return_value=lambda: True) as start,
                patch.dict(G, {"probe": lambda *args, **kwargs: None}),
            ):
                self.assertTrue(driver.start_store_bridge(row, entry, None, {"embeddings": 18088, "vulkan": 18089})())
            store, bridge = start.call_args_list
            self.assertEqual([item["id"] for item in driver.state["entries"]], [D["DATACLERK_STORE"], D["DATACLERK"]])
            self.assertEqual(store.args[3]["DATACLERK_EMBEDDING_URL"], "http://127.0.0.1:18088")
            self.assertEqual(store.args[3]["DATACLERK_REQUIRE_HYBRID"], "true")
            self.assertEqual(store.args[3]["DATACLERK_SUMMARY_URL"], "http://127.0.0.1:18089/v1")
            self.assertEqual(store.args[3]["DATACLERK_SUMMARY_MODEL"], "gemma-4-e4b-it-q6-k")
            self.assertEqual(bridge.args[3]["DATACLERK_URL"], "http://127.0.0.1:18191")
            store_private, bridge_private = (call.kwargs["secrets_env"] for call in (store, bridge))
            self.assertIn("DATACLERK_ADMIN_TOKEN", store_private)
            self.assertEqual(bridge_private, {"BUNKER_MODULE_SIGNING_KEY": store_private["BUNKER_MODULE_SIGNING_KEY"]})
            for call in (store, bridge):
                self.assertNotIn("BUNKER_MODULE_SIGNING_KEY", call.args[3])

    def test_coder_registers_manifest_and_shares_only_the_derived_key(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory, "full")
            token = "a" * 64
            driver.module_secret = token
            driver.state["identity"]["model"] = "gemma"
            name = D["CODER"]
            carrier = driver.root / "native" / name / D["CODER_PACKAGE"]
            carrier.mkdir(parents=True)
            (carrier / "module.yaml").write_text("id: coder\n")
            (driver.root / "state" / name).mkdir(parents=True)
            (driver.root / "logs").mkdir()
            receipt = {"id": name, "kind": "native"}
            driver.state["entries"].append(receipt)
            row = {"port": 18094, "workspace_user": "@installed-owner", "coder_job_manifest": D["CODER_JOB_MANIFEST"]}
            with patch.object(driver, "spawn", return_value=lambda: True) as spawn, \
                    patch.object(driver, "coder_podman_env", return_value={"DBUS_SESSION_BUS_ADDRESS": "test-bus"}):
                self.assertTrue(driver.start_coder(row, receipt, {"vulkan": 18081}, None)())
            self.assertEqual([x["id"] for x in driver.state["entries"]], ["module-coder-worker", "module-coder"])
            worker_env, api_env = (call.args[3] for call in spawn.call_args_list)
            self.assertEqual(worker_env["BUNKER_MODULE_SIGNING_KEY"], api_env["BUNKER_MODULE_SIGNING_KEY"])
            self.assertNotIn(token, worker_env.values())
            self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", api_env)
            self.assertEqual(api_env["CODER_LISTEN_HOST"], "127.0.0.1")
            self.assertEqual(json.loads(api_env["CODER_WORKSPACE_ACL_JSON"]), {"rc19-test": [driver.installed_owner]})
            self.assertRegex(driver.installed_owner, r"^usr_[a-f0-9]{32}$")
            self.assertEqual(worker_env["CODER_LLM_MODEL"], "gemma")
            self.assertEqual((driver.root / "state/gateway/modules/coder/module.yaml").read_text(), "id: coder\n")

    def test_full_socket_and_owner_bindings_are_run_local(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            driver = self.driver(str(Path(directory).resolve()), "full")
            host = driver.expand("@vulkan-host", {}, {})
            endpoint = driver.expand("@vulkan-socket", {}, {})
            self.assertEqual(host, "127.0.0.1," + endpoint)
            self.assertEqual(Path(endpoint), driver.root / "state/vulkan/chat.sock")
            self.assertEqual(driver.expand("@installed-owner", {}, {}), driver.installed_owner)
            self.assertNotEqual(driver.installed_owner, self.driver(directory, "full").installed_owner)
            with self.assertRaisesRegex(ValueError, "require Full"):
                self.driver(directory).expand("@installed-owner", {}, {})

    def test_oci_refuses_foreign_owner_and_nonzero_job(self):
        with tempfile.TemporaryDirectory() as directory:
            driver = self.driver(directory)
            entry = {"container": "owned-test"}
            with patch.object(driver, "engine", side_effect=[subprocess.CompletedProcess([], 0),
                              subprocess.CompletedProcess([], 0, "another-owner running 0")]):
                with self.assertRaisesRegex(ValueError, "owner mismatch"):
                    driver.container_status(entry)
            with patch.object(driver, "container_status", return_value=("exited", 7)):
                with self.assertRaisesRegex(ValueError, "exited with code 7"):
                    driver.special_probe({"id": "wiki-indexer", "probe": "exit-zero"}, entry)

    def test_reused_pid_is_not_signalled(self):
        with patch.object(G["os"], "pidfd_open", return_value=23, create=True), patch.object(G["os"], "close"), \
                patch.object(G["signal"], "pidfd_send_signal", create=True) as deliver, \
                patch.dict(G, {"proc_fields": lambda _: ("S", 111, 22)}):
            with self.assertRaisesRegex(ValueError, "no longer proves ownership"):
                D["stop_pid"](111, 11, "token")
            deliver.assert_not_called()


if __name__ == "__main__":
    unittest.main()
