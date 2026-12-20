from copy import deepcopy
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch
from types import SimpleNamespace


ENTRY = Path(__file__).resolve().parents[1] / "install-amd-rc19.py"
SPEC = importlib.util.spec_from_file_location("install_amd_rc19", ENTRY)
INSTALL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(INSTALL)
BUILDER = runpy.run_path(str(ENTRY.with_name("build-amd-rc19-manifest.py")))
ACTIVATION = runpy.run_path(str(ENTRY.with_name("activate-amd-rc19.py")))
MODEL = "gemma-4-e4b-it-q6-k"
OTHER = "gemma-4-31b-it-q6-k"


def openssl(*args):
    return subprocess.run(["/usr/bin/openssl", *map(str, args)], check=True, capture_output=True).stdout


class TestInstallAMDRC19(unittest.TestCase):
    def test_n8n_options_are_only_full_admin_or_resume(self):
        control = ACTIVATION["control"]
        root = Path("/not-started")
        for action, scope, options in (("start", "basic", {"n8n_admin": True}),
                                       ("start", "full", {"n8n_config": root}),
                                       ("resume", "full", {"n8n_admin": True, "n8n_config": root}),
                                       ("stop", "full", {"n8n_admin": True})):
            if action == "resume":
                options = options | {"resume_from": "amd-rc19-first"}
            with self.subTest(action=action, scope=scope), self.assertRaisesRegex(ValueError, "invalid Full n8n activation mode"):
                control(action, root, root, "amd-rc19-test", "a" * 64, scope, MODEL, **options)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.media = self.root / "media"
        self.media.mkdir()
        (self.media / "payload").mkdir()
        self.state = self.root / "prepared"
        self.private = self.root / "test-private.pem"
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-out", self.private)
        key = self.media / INSTALL.KEY
        openssl("pkey", "-in", self.private, "-pubout", "-out", key)
        self.test_fingerprint = hashlib.sha256(openssl("pkey", "-pubin", "-in", key, "-outform", "DER")).hexdigest()
        basic = sorted(INSTALL.BASE_REQUIRED)
        full = sorted(INSTALL.BASE_REQUIRED | INSTALL.FULL_REQUIRED)
        models = {name: ["model-" + name] for name in sorted(INSTALL.MODELS)}
        assets = {}
        for asset in full + [files[0] for files in models.values()]:
            data = f"signed synthetic fixture {asset}\n".encode()
            relative = f"payload/{asset}.bin"
            (self.media / relative).write_bytes(data)
            assets[asset] = {"path": relative, "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        self.manifest = {"schema": INSTALL.SCHEMA, "release": INSTALL.RELEASE, "target": INSTALL.TARGET,
                         "host_class": INSTALL.HOST_CLASS, "core_revision": INSTALL.CORE,
                         "source_lock_sha256": INSTALL.SOURCE_LOCK, "assets": assets, "models": models,
                         "profiles": {scope: {"assets": files}
                                      for scope, files in (("basic", basic), ("full", full))}}
        self.sha = self.sign(self.manifest)

    def sign(self, value):
        manifest = self.media / INSTALL.MANIFEST
        manifest.write_bytes(json.dumps(value).encode())
        openssl("dgst", "-sha256", "-sign", self.private, "-out", self.media / INSTALL.SIGNATURE, manifest)
        return hashlib.sha256(manifest.read_bytes()).hexdigest()

    def run_kit(self, scope="basic", action="verify", model=MODEL, state=None, *, payload_mode=None):
        return INSTALL.run(action, self.media, self.sha, scope, model, state, key_fingerprint=self.test_fingerprint,
                           payload_mode=payload_mode)

    def mount_fixture(self, scope="full"):
        self.state.mkdir(mode=0o700)
        (self.state / "payload").mkdir()
        for row in INSTALL.selection(self.manifest, scope, MODEL):
            target = self.state / row["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            os.link(self.media / row["path"], target)

    def run_readonly(self, scope="full"):
        return self.run_kit(scope=scope, action="prepare", state=self.state, payload_mode=INSTALL.READONLY_PAYLOAD)

    def test_exact_basic_and_full_selections(self):
        basic = self.run_kit()
        full = self.run_kit(scope="full")
        self.assertEqual(basic["verified_asset_count"], len(INSTALL.BASE_REQUIRED) + 1)
        self.assertEqual(full["verified_asset_count"], len(self.manifest["assets"]))
        self.assertEqual(full["model"], MODEL)
        self.assertFalse(full["activated"])

    def test_rejects_untrusted_key_even_if_signature_is_cryptographically_valid(self):
        with self.assertRaisesRegex(ValueError, "unexpected product signing key"):
            INSTALL.run("verify", self.media, self.sha, "basic", MODEL)

    def test_wrong_inspected_digest_refuses_before_writing(self):
        self.sha = "f" * 64
        with self.assertRaisesRegex(ValueError, "reviewed SHA-256"):
            self.run_kit(action="prepare", state=self.state)
        self.assertFalse(self.state.exists())

    def test_tampered_signature_refused(self):
        fake = (self.media / INSTALL.SIGNATURE).read_bytes()
        (self.media / INSTALL.SIGNATURE).write_bytes(fake[:-1] + bytes([fake[-1] ^ 1]))
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_kit()

    def test_wrong_platform_version_and_source_do_not_fall_back(self):
        for key, value in (("target", "darwin/arm64"), ("release", "v1.0.0"), ("core_revision", "a" * 40)):
            with self.subTest(key=key):
                candidate = deepcopy(self.manifest)
                candidate[key] = value
                self.sha = self.sign(candidate)
                with self.assertRaisesRegex(ValueError, "not the frozen AMD RC19"):
                    self.run_kit()

    def test_full_without_road_graph_is_refused_even_for_basic(self):
        self.manifest["profiles"]["full"]["assets"].remove("geo-road-ru-by-lt-lv-ee")
        self.sha = self.sign(self.manifest)
        with self.assertRaisesRegex(ValueError, "Full is incomplete"):
            self.run_kit()

    def test_full_component_in_basic_refused(self):
        self.manifest["profiles"]["basic"]["assets"].append("module-coder")
        self.sha = self.sign(self.manifest)
        with self.assertRaisesRegex(ValueError, "undeclared component in Basic"):
            self.run_kit()

    def test_payload_corruption_refused(self):
        gateway = self.media / self.manifest["assets"]["gateway"]["path"]
        gateway.write_bytes(b"!" * gateway.stat().st_size)
        with self.assertRaisesRegex(ValueError, "payload SHA-256 differs"):
            self.run_kit(action="prepare", state=self.state)
        self.assertFalse(self.state.exists())

    def test_media_rejects_symlink_even_for_exact_bytes(self):
        path = self.media / self.manifest["assets"]["gateway"]["path"]
        other = self.root / "gateway"
        path.rename(other)
        path.symlink_to(other)
        with self.assertRaises(OSError):
            self.run_kit()

    def test_prepare_idempotence_and_selection_binding(self):
        with patch.object(INSTALL, "check_host"):
            result = self.run_kit(action="prepare", state=self.state)
            self.assertEqual(result, self.run_kit(action="prepare", state=self.state))
            self.assertTrue(result["prepared"])
            self.assertTrue((self.state / INSTALL.RECEIPT).is_file())
            self.assertFalse((self.state / "payload/module-coder.bin").exists())
            with self.assertRaisesRegex(ValueError, "unselected files|selection differs"):
                self.run_kit(action="prepare", state=self.state, model=OTHER)

    def test_readonly_full_preparation_reuses_every_inode_and_replays(self):
        self.mount_fixture()
        original_verify = INSTALL.verify_asset

        def verify_only(media, row, destination=None):
            self.assertIsNone(destination)
            return original_verify(media, row)

        with patch.object(INSTALL, "check_host"), patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)), \
                patch.object(INSTALL, "verify_asset", side_effect=verify_only):
            result = self.run_readonly()
            receipt = self.state / INSTALL.RECEIPT
            stamp = receipt.stat().st_ino, receipt.stat().st_mtime_ns
            self.assertEqual(result, self.run_readonly())
            self.assertEqual(stamp, (receipt.stat().st_ino, receipt.stat().st_mtime_ns))
            self.assertEqual(result["payload_mode"], INSTALL.READONLY_PAYLOAD)
            self.assertEqual(INSTALL.receipt_payload_mode(self.state, "full"), INSTALL.READONLY_PAYLOAD)
            for row in self.manifest["assets"].values():
                self.assertTrue((self.state / row["path"]).samefile(self.media / row["path"]))
            with self.assertRaisesRegex(ValueError, "invalid prepared payload mode"):
                INSTALL.receipt_payload_mode(self.state, "basic")
        with patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(ValueError, "mounted read-only"):
                INSTALL.require_readonly_payload(self.state, INSTALL.selection(self.manifest, "full", MODEL))

    def test_readonly_payload_refuses_writable_and_extra_files(self):
        self.mount_fixture()
        with patch.object(INSTALL, "check_host"), patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(ValueError, "mounted read-only"):
                self.run_readonly()
        self.assertFalse((self.state / INSTALL.RECEIPT).exists())
        (self.state / "payload/extra").write_bytes(b"not signed")
        with patch.object(INSTALL, "check_host"), patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.run_readonly()
        self.assertFalse((self.state / INSTALL.RECEIPT).exists())

    def test_readonly_payload_refuses_distinct_equal_bytes_and_partial_controls(self):
        self.mount_fixture()
        path = self.state / self.manifest["assets"]["gateway"]["path"]
        data = path.read_bytes()
        path.unlink()
        path.write_bytes(data)
        with patch.object(INSTALL, "check_host"), patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            with self.assertRaisesRegex(ValueError, "not the signed media inode"):
                self.run_readonly()
            path.unlink()
            os.link(self.media / self.manifest["assets"]["gateway"]["path"], path)
            (self.state / INSTALL.MANIFEST).write_bytes(b"partial controls")
            with self.assertRaisesRegex(ValueError, "only a pre-mounted payload"):
                self.run_readonly()
        self.assertFalse((self.state / INSTALL.RECEIPT).exists())

    def test_readonly_reuse_is_not_a_verify_mode(self):
        for scope in ("basic", "full"):
            with self.assertRaisesRegex(ValueError, "only supported for preparation"):
                self.run_kit(scope=scope, action="verify", state=self.state, payload_mode=INSTALL.READONLY_PAYLOAD)
        self.assertFalse(self.state.exists())

    def test_readonly_basic_only_admits_selected_assets_and_replays(self):
        self.mount_fixture("basic")
        with patch.object(INSTALL, "check_host"), patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            result = self.run_readonly("basic")
            self.assertEqual(result, self.run_readonly("basic"))
            self.assertEqual(result["payload_mode"], INSTALL.READONLY_PAYLOAD)
            self.assertEqual(INSTALL.receipt_payload_mode(self.state, "basic"), INSTALL.READONLY_PAYLOAD)
            self.assertFalse((self.state / "payload/module-coder.bin").exists())
            for row in INSTALL.selection(self.manifest, "basic", MODEL):
                self.assertTrue((self.state / row["path"]).samefile(self.media / row["path"]))
            os.link(self.media / "payload/module-coder.bin", self.state / "payload/module-coder.bin")
            with self.assertRaisesRegex(ValueError, "unselected files"):
                self.run_readonly("basic")

    def test_prepare_ignores_legacy_space_metadata(self):
        self.manifest["profiles"]["basic"].update(prepare_peak_bytes=1, min_free_after_bytes=10**18)
        self.sha = self.sign(self.manifest)
        with patch.object(INSTALL, "check_host"), patch("shutil.disk_usage", side_effect=AssertionError("space preflight")):
            result = self.run_kit(action="prepare", state=self.state)
        self.assertTrue(result["prepared"])

    def test_actual_no_space_during_prepare_does_not_write_success_receipt(self):
        verify_asset = INSTALL.verify_asset

        def verify_or_write(media, row, destination=None):
            if destination is not None:
                raise OSError(errno.ENOSPC, "No space left")
            return verify_asset(media, row)

        with patch.object(INSTALL, "check_host"), patch.object(INSTALL, "verify_asset", side_effect=verify_or_write):
            with self.assertRaises(OSError) as error:
                self.run_kit(action="prepare", state=self.state)
        self.assertEqual(error.exception.errno, errno.ENOSPC)
        self.assertTrue(self.state.exists())
        self.assertFalse((self.state / INSTALL.RECEIPT).exists())

    def test_host_gate_leaves_state_absent(self):
        with patch.object(INSTALL.platform, "system", return_value="Darwin"):
            with self.assertRaisesRegex(ValueError, "requires Linux AMD64"):
                self.run_kit(action="prepare", state=self.state)
        self.assertFalse(self.state.exists())

    def test_cli_has_no_activation_or_test_trust_override(self):
        for argv in (("install",), ("verify", "--trusted-key", self.test_fingerprint)):
            self.assertEqual(subprocess.run([sys.executable, "-B", str(ENTRY), *argv], capture_output=True).returncode, 2)

    def test_manifest_builder_reads_the_actual_payload(self):
        layout = {"assets": {role: row["path"] for role, row in self.manifest["assets"].items()},
                  "models": self.manifest["models"], "profiles": self.manifest["profiles"]}
        self.assertEqual(BUILDER["build"](self.media, layout), self.manifest)
        (self.media / layout["assets"]["gateway"]).unlink()
        with self.assertRaises(FileNotFoundError):
            BUILDER["build"](self.media, layout)


class TestActivateAMDRC19(unittest.TestCase):
    id = "amd-rc19-gemma-01"

    def setUp(self):
        self.fixture = TestInstallAMDRC19()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.runtime = self.fixture.root / "runtime"
        self.runtime.mkdir(mode=0o700)
        patches = patch.dict(ACTIVATION["I"], {"check_host": lambda: None})
        patches.start()
        self.addCleanup(patches.stop)
        p = patch.dict(ACTIVATION["control"].__globals__, {"probe": lambda _: None, "assert_ports_free": lambda _: None})
        p.start()
        self.addCleanup(p.stop)

    def activate_fixture(self, scope="basic", *, readonly=False, full_services=False):
        f = self.fixture
        driver = b"""import argparse, json, os
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument('action')
for key in ('prepared', 'runtime', 'run-id', 'scope', 'model', 'manifest-sha256'):
    p.add_argument('--' + key)
a = p.parse_args()
assert 'BUNKER_FIXTURE_SECRET' not in os.environ
identity = {'release': 'v1.2.0-rc19', 'prepared': a.prepared, 'run_id': a.run_id, 'scope': a.scope,
            'model': a.model, 'manifest_sha256': a.manifest_sha256}
services = ['gateway', 'console', 'vulkan', 'kiwix', 'qdrant', 'embeddings', 'wiki-indexer', 'whisper', 'piper']
if a.scope == 'full':
    services.extend(FULL_FIXTURE_SERVICES)
runtime = Path(a.runtime)
if a.action == 'start':
    (runtime / 'state').mkdir(mode=0o700)
elif a.action == 'resume':
    journal = json.loads((runtime / 'activation.json').read_text())
    assert (runtime.parent / journal['state_run_id'] / 'state' / 'chat').read_bytes() == b'fixture chat'
    assert not (runtime / 'state').exists()
print(json.dumps({'schema': 'bunker.amd395-activation-driver/v1', 'identity': identity,
                  'result': 'stopped' if a.action == 'stop' else 'ready',
                  'healthy_services': [] if a.action == 'stop' else services}))
"""
        driver = driver.replace(b"FULL_FIXTURE_SERVICES", repr(sorted(ACTIVATION["FULL_SERVICES"]) if full_services else []).encode("ascii"))
        (f.media / INSTALL.DRIVER_PATH).write_bytes(driver)
        plan = b"{}"
        (f.media / INSTALL.PLAN_PATH).write_bytes(plan)
        m = f.manifest
        m["schema"] = INSTALL.ACTIVATION_SCHEMA
        m["activation"] = {"protocol": INSTALL.DRIVER_PROTOCOL, "profiles": {
            name: {"gateway_port": 18080, "console_port": 18081, "timeout_seconds": 30}
            for name in ("basic", "full")}}
        m["assets"][INSTALL.DRIVER_ROLE] = {"path": INSTALL.DRIVER_PATH, "size_bytes": len(driver),
                                              "sha256": hashlib.sha256(driver).hexdigest()}
        m["assets"][INSTALL.PLAN_ROLE] = {"path": INSTALL.PLAN_PATH, "size_bytes": len(plan),
                                         "sha256": hashlib.sha256(plan).hexdigest()}
        for role in sorted(INSTALL.BASE_ACTIVATION_DATA | INSTALL.FULL_ACTIVATION_DATA):
            relative = f"payload/{role}.bin"
            blob = role.encode()
            (f.media / relative).write_bytes(blob)
            m["assets"][role] = {"path": relative, "size_bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
        fixture_pins = INSTALL.protocolist_model_pins_sha(m["assets"])
        for namespace in (vars(INSTALL), ACTIVATION["I"]["validate"].__globals__, BUILDER["INSTALL"]["validate"].__globals__):
            fake_stock = patch.dict(namespace, PROTOCOLIST_MODEL_PINS_SHA=fixture_pins)
            fake_stock.start()
            self.addCleanup(fake_stock.stop)
        for profile in m["profiles"].values():
            profile["assets"].extend((INSTALL.DRIVER_ROLE, INSTALL.PLAN_ROLE, *sorted(INSTALL.BASE_ACTIVATION_DATA)))
        m["profiles"]["full"]["assets"].extend(sorted(INSTALL.FULL_ACTIVATION_DATA))
        f.sha = f.sign(m)
        with patch.object(INSTALL, "check_host"):
            if readonly:
                f.mount_fixture(scope)
                with patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
                    f.run_readonly(scope)
            else:
                f.run_kit(scope=scope, action="prepare", state=f.state)

    def control(self, action, scope="basic", run_id=None, model=MODEL, resume_from=None):
        f = self.fixture
        return ACTIVATION["control"](action, f.state, self.runtime, run_id or self.id, f.sha, scope, model,
                                     key_fingerprint=f.test_fingerprint, resume_from=resume_from)

    def test_activation_rechecks_readonly_full_payload_before_start(self):
        self.activate_fixture("full", readonly=True)
        with patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(ValueError, "mounted read-only"):
                self.control("start", scope="full")
        self.assertFalse((self.runtime / self.id).exists())
        self.assertFalse((self.runtime / ACTIVATION["SLOT"]).exists())

    def test_activation_rechecks_readonly_basic_payload_before_start(self):
        self.activate_fixture("basic", readonly=True)
        with patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(ValueError, "mounted read-only"):
                self.control("start", scope="basic")
        self.assertFalse((self.runtime / self.id).exists())
        self.assertFalse((self.runtime / ACTIVATION["SLOT"]).exists())
        with patch.object(INSTALL.os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            self.assertEqual(self.control("start")["phase"], "active")
            self.assertEqual(self.control("stop")["phase"], "stopped")

    def test_unsigned_v2_builder_refuses_test_driver_and_invalid_stock_plan(self):
        self.activate_fixture()
        f = self.fixture
        layout = {"assets": {role: row["path"] for role, row in f.manifest["assets"].items()},
                  "models": f.manifest["models"], "profiles": f.manifest["profiles"],
                  "activation": f.manifest["activation"]}
        with self.assertRaisesRegex(ValueError, "differs from the reviewed checkout"):
            BUILDER["build"](f.media, layout)
        stock = ENTRY.with_name("amd395-rc19-activation-driver.py")
        (f.media / INSTALL.DRIVER_PATH).write_bytes(stock.read_bytes())
        with self.assertRaisesRegex(ValueError, "invalid service plan"):
            BUILDER["build"](f.media, layout)

    def test_active_full_requires_the_locked_protocolist_inputs_even_for_basic(self):
        self.activate_fixture()
        f = self.fixture
        role = "protocolist-gigaam-tokenizer"
        manifest = deepcopy(f.manifest)
        manifest["profiles"]["full"]["assets"].remove(role)
        f.sha = f.sign(manifest)
        with self.assertRaisesRegex(ValueError, "missing locked Protocolist assets: protocolist-gigaam-tokenizer"):
            f.run_kit()
        manifest = deepcopy(f.manifest)
        manifest["assets"][role]["sha256"] = "0" * 64
        f.sha = f.sign(manifest)
        with self.assertRaisesRegex(ValueError, "differ from the signed Apple RC19 inventory"):
            f.run_kit()

    def test_builder_refuses_missing_protocolist_input_before_hashing_payload(self):
        layout = {"assets": {"gateway": "payload/not-present"}, "models": {}, "profiles": {"full": {"assets": []}},
                  "activation": {}}
        with self.assertRaisesRegex(ValueError, "missing locked Protocolist assets"):
            BUILDER["build"](self.fixture.media, layout)

    def test_readback_binds_service_image_and_aura_gateway(self):
        role = "aura-home-console"
        image, digest = "sha256:" + "a" * 64, "b" * 64
        manifest = {"release": INSTALL.RELEASE, "target": INSTALL.TARGET,
                    "assets": {role: {"sha256": digest, "size_bytes": 17}},
                    "activation": {"profiles": {"full": {"gateway_port": 18080}}}}
        row = {"role": role, "sha256": digest, "size_bytes": 17, "observed_sha256": digest,
               "oci_config_digest": image, "status": "matched"}
        readback = {"schema": "bunker.amd395-rc19-input-readback/v1", "release": INSTALL.RELEASE,
                    "target": INSTALL.TARGET, "rows": [row]}
        service = {"id": role, "image": image, "probe": "/api/healthz", "after": ["gateway"],
                   "env": {"AURA_CONSOLE_VERSION": "0.4.2",
                           "AURA_UPSTREAM_URL": "http://127.0.0.1:18080/v1/modules/aura-home"}}
        plan = {"profiles": {"full": [service]}}
        BUILDER["bind_intake"](manifest, plan, readback)
        row["status"] = "missing_at_bound_path"
        with self.assertRaisesRegex(ValueError, "input binding not verified"):
            BUILDER["bind_intake"](manifest, plan, readback)
        row["status"] = "matched"
        service["image"] = "sha256:" + "c" * 64
        with self.assertRaisesRegex(ValueError, "not the reviewed Linux readback"):
            BUILDER["bind_intake"](manifest, plan, readback)
        service["image"] = image
        service["env"]["AURA_UPSTREAM_URL"] = "http://127.0.0.1:18081/v1/modules/aura-home"
        with self.assertRaisesRegex(ValueError, "must bind to the prepared Gateway"):
            BUILDER["bind_intake"](manifest, plan, readback)

    def test_workers_share_their_reviewed_service_carriers(self):
        image, carrier_sha = "sha256:" + "1" * 64, "2" * 64
        for role, worker_role in (("module-protocolist", "protocolist-worker"), ("memory-runtime", "memory-runtime-worker")):
            with self.subTest(role=role):
                manifest = {"release": INSTALL.RELEASE, "target": INSTALL.TARGET,
                            "assets": {role: {"sha256": carrier_sha, "size_bytes": 17}}}
                readback = {"schema": "bunker.amd395-rc19-input-readback/v1", "release": INSTALL.RELEASE,
                            "target": INSTALL.TARGET, "rows": [{"role": role, "sha256": carrier_sha, "size_bytes": 17,
                                                               "observed_sha256": carrier_sha, "status": "matched",
                                                               "oci_config_digest": image}]}
                worker = {"id": worker_role, "image": image}
                plan = {"profiles": {"full": [{"id": role, "image": image}, worker]}}
                BUILDER["bind_intake"](manifest, plan, readback)
                worker["image"] = "sha256:" + "3" * 64
                with self.assertRaisesRegex(ValueError, "reviewed Linux readback: " + worker_role):
                    BUILDER["bind_intake"](manifest, plan, readback)

    def test_prepare_only_kit_cannot_activate(self):
        with patch.object(INSTALL, "check_host"):
            self.fixture.run_kit(action="prepare", state=self.fixture.state)
        with self.assertRaisesRegex(ValueError, "preparation only"):
            self.control("start")
        self.assertFalse((self.runtime / ACTIVATION["SLOT"]).exists())

    def test_signed_driver_uses_clean_environment_and_owned_lifecycle(self):
        self.activate_fixture()
        with patch.dict("os.environ", {"BUNKER_FIXTURE_SECRET": "synthetic"}):
            self.assertEqual(self.control("start")["phase"], "active")
        with self.assertRaisesRegex(ValueError, "another run owns"):
            self.control("start", run_id="amd-rc19-other")
        self.assertEqual(self.control("stop")["phase"], "stopped")
        self.assertIsNone(json.loads((self.runtime / ACTIVATION["SLOT"]).read_text())["run"])
        with self.assertRaisesRegex(ValueError, "run ID already used"):
            self.control("start")

    def test_stop_refuses_another_identity_without_changing_the_owner(self):
        self.activate_fixture()
        started = self.control("start")
        with self.assertRaisesRegex(ValueError, "prepared selection differs|recorded owner"):
            self.control("stop", run_id="amd-rc19-other")
        self.assertEqual(json.loads((self.runtime / ACTIVATION["SLOT"]).read_text())["run"], started["identity"])

    def test_basic_resume_preserves_state_and_requires_the_latest_stopped_generation(self):
        self.activate_fixture()
        self.control("start")
        original = self.runtime / self.id
        marker = original / "state" / "chat"
        marker.write_bytes(b"fixture chat")
        next_id, later_id = "amd-rc19-resumed-once", "amd-rc19-resumed-twice"
        with self.assertRaisesRegex(ValueError, "another run owns"):
            self.control("resume", run_id=next_id, resume_from=self.id)
        self.control("stop")
        before = (original / "activation.json").read_bytes()
        resumed = self.control("resume", run_id=next_id, resume_from=self.id)
        self.assertEqual((resumed["phase"], resumed["state_run_id"], resumed["resumed_from"]),
                         ("active", self.id, self.id))
        self.control("stop", run_id=next_id)
        with self.assertRaisesRegex(ValueError, "already has a successor"):
            self.control("resume", run_id=later_id, resume_from=self.id)
        again = self.control("resume", run_id=later_id, resume_from=next_id)
        self.assertEqual((again["state_run_id"], again["resumed_from"]), (self.id, next_id))
        self.assertEqual((original / "activation.json").read_bytes(), before)
        self.assertEqual(marker.read_bytes(), b"fixture chat")

    def test_basic_resume_refuses_cross_scope_and_an_unclean_predecessor(self):
        self.activate_fixture()
        other = "amd-rc19-resumed-basic"
        with self.assertRaisesRegex(ValueError, "prepared state is incomplete|prepared selection differs"):
            self.control("resume", scope="full", run_id=other, resume_from=self.id)
        self.control("start")
        self.control("stop")
        journal = self.runtime / self.id / "activation.json"
        record = json.loads(journal.read_text())
        record["first_failure"] = "synthetic stop refusal"
        journal.write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "cleanly stopped profile"):
            self.control("resume", run_id=other, resume_from=self.id)
        self.assertFalse((journal.parent / "resume-child.json").exists())

    def test_full_resume_reuses_original_storage_and_refuses_a_second_successor(self):
        self.activate_fixture("full", full_services=True)
        original = self.runtime / self.id
        successor = self.runtime / "amd-rc19-full-resumed"
        for root in (original, successor):
            root.mkdir(mode=0o700)
            (root / "xdg-run").mkdir(mode=0o700)
        self.control("start", scope="full")
        marker = original / "state/chat"
        marker.write_bytes(b"fixture chat")
        inode = marker.stat().st_ino
        self.control("stop", scope="full")
        result = self.control("resume", scope="full", run_id=successor.name, resume_from=self.id)
        self.assertEqual((result["phase"], result["state_run_id"]), ("active", self.id))
        self.control("stop", scope="full", run_id=successor.name)
        self.assertEqual((marker.read_bytes(), marker.stat().st_ino), (b"fixture chat", inode))
        with self.assertRaisesRegex(ValueError, "already has a successor"):
            self.control("resume", scope="full", run_id="amd-rc19-full-third", resume_from=self.id)

    def test_failed_health_preserves_first_failure_until_explicit_stop(self):
        self.activate_fixture()

        def refused(_policy):
            raise ValueError("synthetic readiness refusal")

        with patch.dict(ACTIVATION["control"].__globals__, {"probe": refused}):
            with self.assertRaisesRegex(RuntimeError, "start not confirmed"):
                self.control("start")
        journal = self.runtime / self.id / "activation.json"
        self.assertEqual(json.loads(journal.read_text())["phase"], "recovery_required")
        with self.assertRaisesRegex(ValueError, "another run owns"):
            self.control("start", run_id="amd-rc19-other")
        stopped = self.control("stop")
        self.assertIn("synthetic readiness refusal", stopped["first_failure"])
        self.assertEqual(stopped["phase"], "stopped")

    def test_tampered_prepared_driver_cannot_run(self):
        self.activate_fixture()
        driver = self.fixture.state / INSTALL.DRIVER_PATH
        driver.write_bytes(b"!" * driver.stat().st_size)
        with self.assertRaisesRegex(ValueError, "payload SHA-256 differs"):
            self.control("start")
        self.assertFalse((self.runtime / self.id).exists())

    def test_full_cannot_claim_success_with_only_basic_services(self):
        self.activate_fixture(scope="full")
        runtime = self.runtime / self.id
        runtime.mkdir(mode=0o700)
        (runtime / "xdg-run").mkdir(mode=0o700)
        with self.assertRaisesRegex(RuntimeError, "start not confirmed"):
            self.control("start", scope="full")
        data = json.loads((self.runtime / self.id / "activation.json").read_text())
        self.assertIn("wrong service coverage", data["first_failure"])

    def test_full_runtime_refuses_prior_state_and_symlink(self):
        create = ACTIVATION["create_run_directory"]
        runtime = self.runtime / self.id
        runtime.mkdir(mode=0o700)
        target = runtime / "xdg-run"
        target.symlink_to(self.runtime)
        with self.assertRaises((ValueError, OSError)):
            create(runtime, "full")
        target.unlink()
        target.mkdir(mode=0o700)
        self.assertIsNone(create(runtime, "full"))
        with self.assertRaisesRegex(ValueError, "run ID already used"):
            create(runtime, "basic")
        (runtime / "activation.json").write_text("first result")
        with self.assertRaisesRegex(ValueError, "preserve prior attempts"):
            create(runtime, "full")
        self.assertEqual((runtime / "activation.json").read_text(), "first result")

    def test_corrupted_ownership_record_cannot_be_overwritten(self):
        self.activate_fixture()
        slot = self.runtime / ACTIVATION["SLOT"]
        slot.write_bytes(b'{"wrong":null}')
        with self.assertRaisesRegex(ValueError, "invalid active-run record"):
            self.control("start")
        self.assertEqual(slot.read_bytes(), b'{"wrong":null}')

    def test_activation_does_not_consult_available_space(self):
        self.activate_fixture()
        with patch("shutil.disk_usage", side_effect=AssertionError("space preflight")):
            self.assertEqual(self.control("start")["phase"], "active")
            self.assertEqual(self.control("stop")["phase"], "stopped")

    def test_activation_keeps_first_write_error_if_disk_cannot_hold_recovery_record(self):
        self.activate_fixture()
        write_record = ACTIVATION["write_record"]

        def persist(root, name, record):
            if record.get("phase") == "recovery_required":
                raise OSError(errno.ENOSPC, "recovery journal write failed")
            return write_record(root, name, record)

        failed_driver = Mock(side_effect=OSError(errno.ENOSPC, "first driver write failed"))
        with patch.dict(ACTIVATION["control"].__globals__, invoke=failed_driver, write_record=persist):
            with self.assertRaisesRegex(RuntimeError, "first driver write failed.*could not write recovery receipt"):
                self.control("start")
        self.assertIsNotNone(json.loads((self.runtime / ACTIVATION["SLOT"]).read_text())["run"])


class TestActivationReadback(unittest.TestCase):
    def test_healthy_legacy_gateway_does_not_count_as_rc19(self):
        gateway = Mock()
        gateway.getresponse.return_value = Mock(status=200, **{"read.return_value": b'{"commit":"old"}'})
        with patch.object(ACTIVATION["http"].client, "HTTPConnection", return_value=gateway) as connect:
            with self.assertRaisesRegex(ValueError, "/version did not match commit"):
                ACTIVATION["probe"]({"gateway_port": 18080, "console_port": 18081})
        connect.assert_called_once_with("127.0.0.1", 18080, timeout=15)
        gateway.request.assert_called_once_with("GET", "/version")

    def test_signed_loopback_ports_core_commit_readiness_and_console(self):
        gateway, console = Mock(), Mock()
        version = json.dumps({"commit": INSTALL.CORE}).encode()
        gateway.getresponse.side_effect = [Mock(status=200, **{"read.return_value": version}),
                                           Mock(status=200, **{"read.return_value": b'{"status":"ready"}'})]
        console.getresponse.return_value = Mock(status=200, **{"read.return_value": b"<", "getheader.return_value": "text/html"})
        with patch.object(ACTIVATION["http"].client, "HTTPConnection", side_effect=[gateway, console]) as connect:
            ACTIVATION["probe"]({"gateway_port": 18080, "console_port": 18081})
        self.assertEqual(connect.call_args_list, [call("127.0.0.1", 18080, timeout=15), call("127.0.0.1", 18081, timeout=15)])
        self.assertEqual(gateway.request.call_args_list, [call("GET", "/version"), call("GET", "/health/ready")])
        console.request.assert_called_once_with("GET", "/")


if __name__ == "__main__":
    unittest.main()
