import errno
import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
S = runpy.run_path(str(ROOT / "stage-amd-rc19-payload.py"))


class TestPayloadStaging(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name).resolve()
        self.source = root / "source"
        self.media = root / "media"
        self.source.mkdir()
        self.media.mkdir(mode=0o700)
        i = S["INSTALL"]
        roles = i["BASE_REQUIRED"] | i["BASE_ACTIVATION_DATA"] | i["FULL_REQUIRED"] | i["FULL_ACTIVATION_DATA"]
        roles |= {"model-" + name for name in i["MODELS"]} | {f"wiki-extra-{index}" for index in range(6)}
        self.pins = []
        for role in sorted(roles):
            is_zim = role in {"wiki-en", "wiki-ru", "wiki-zh"} or role.startswith("wiki-extra-")
            name = role + (".zim" if is_zim else ".bin")
            data = role.encode()
            (self.source / name).write_bytes(data)
            self.pins.append({"role": role, "source": name, "size_bytes": len(data),
                              "sha256": hashlib.sha256(data).hexdigest(), "oci_config_digest": None})
        self.readback = {"schema": "bunker.amd395-rc19-input-readback/v1", "release": i["RELEASE"], "target": i["TARGET"],
                         "rows": [pin | {"status": "matched", "observed_sha256": pin["sha256"]} for pin in self.pins]}
        pins_sha = i["protocolist_model_pins_sha"]({pin["role"]: pin for pin in self.pins})
        fake_stock = patch.dict(i["require_protocolist_models"].__globals__, PROTOCOLIST_MODEL_PINS_SHA=pins_sha)
        fake_stock.start()
        self.addCleanup(fake_stock.stop)

    def stage(self, previous=None, **options):
        return S["stage"](self.source, self.media, self.pins, self.readback, previous, **options)

    def test_exact_payload_and_no_trust_controls(self):
        with patch("builtins.print"):
            result = self.stage()
        self.assertFalse(result["signed"])
        self.assertFalse(result["service_plan_present"])
        self.assertEqual(len(result["assets"]), len(self.pins))
        for pin in self.pins:
            path = self.media / result["assets"][pin["role"]]
            self.assertEqual(path.read_bytes(), (self.source / pin["source"]).read_bytes())
            self.assertTrue(path.samefile(self.source / pin["source"]))
        self.assertEqual([path.name for path in self.media.iterdir()], ["payload"])

    def test_source_data_changed_even_after_a_matching_readback(self):
        pin = self.pins[0]
        (self.source / pin["source"]).write_bytes(b"x" * pin["size_bytes"])
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            self.stage()

    def test_hardlink_stages_same_inode_without_writing_payload_bytes(self):
        verify = S["INSTALL"]["verify_asset"]
        with patch.dict(S["INSTALL"]["link_verified_payload"].__globals__, verify_asset=Mock(wraps=verify)), patch("builtins.print"):
            result = self.stage(hardlink=True)
            calls = S["INSTALL"]["link_verified_payload"].__globals__["verify_asset"].call_args_list
        self.assertEqual(result["staging_mode"], "hardlink")
        self.assertEqual(len(calls), len(self.pins))
        self.assertTrue(all(call.args[0] == self.media and len(call.args) == 2 for call in calls))
        for pin in self.pins:
            target = self.media / result["assets"][pin["role"]]
            self.assertTrue(target.samefile(self.source / pin["source"]))
            self.assertFalse(target.is_symlink())

    def test_hardlink_refuses_stale_digest_and_source_symlink(self):
        pin = self.pins[0]
        source = self.source / pin["source"]
        source.write_bytes(b"x" * pin["size_bytes"])
        with self.assertRaisesRegex(ValueError, "SHA-256 differs"):
            self.stage(hardlink=True)
        other = self.media.parent / "other"
        other.mkdir(mode=0o700)
        renamed = source.with_suffix(".original")
        source.rename(renamed)
        source.symlink_to(renamed)
        with self.assertRaises(OSError):
            S["stage"](self.source, other, self.pins, self.readback, hardlink=True)
        self.assertEqual(list(other.rglob("*.bin")), [])

    def test_hardlink_error_never_falls_back_to_copy(self):
        with patch("os.link", side_effect=OSError(errno.EXDEV, "Cross-device link")):
            with self.assertRaises(OSError) as error:
                self.stage(hardlink=True)
        self.assertEqual(error.exception.errno, errno.EXDEV)
        self.assertFalse(any(path.is_file() for path in self.media.rglob("*")))

    def test_stages_without_consulting_available_space(self):
        with patch("shutil.disk_usage", side_effect=AssertionError("space must not gate staging")), patch("builtins.print"):
            result = self.stage()
        self.assertEqual(len(result["assets"]), len(self.pins))

    def test_actual_no_space_does_not_return_a_staging_receipt(self):
        failing_write = Mock(side_effect=OSError(errno.ENOSPC, "No space left"))
        with patch.dict(S["INSTALL"]["link_verified_payload"].__globals__, verify_asset=failing_write):
            with self.assertRaises(OSError) as error:
                self.stage()
        self.assertEqual(error.exception.errno, errno.ENOSPC)
        self.assertTrue((self.media / "payload").exists())

    def test_explicit_copy_refuses_same_filesystem_before_staging(self):
        with self.assertRaisesRegex(ValueError, "copying local inputs"):
            self.stage(hardlink=False)
        self.assertEqual(list(self.media.iterdir()), [])

    def test_refuses_missing_or_substituted_protocolist_input_before_copy(self):
        role = "protocolist-whisper-vad"
        pin = next(row for row in self.pins if row["role"] == role)
        readback = next(row for row in self.readback["rows"] if row["role"] == role)
        with patch.dict(pin, sha256="1" * 64), patch.dict(readback, sha256="1" * 64, observed_sha256="1" * 64):
            with self.assertRaisesRegex(ValueError, "differ from the signed Apple RC19 inventory"):
                self.stage()
        self.pins.remove(pin)
        self.readback["rows"].remove(readback)
        with self.assertRaisesRegex(ValueError, "missing locked Protocolist assets: protocolist-whisper-vad"):
            self.stage()
        self.assertEqual(list(self.media.iterdir()), [])

    def test_refuses_known_nonexecutable_n8n_before_copy(self):
        pin = next(row for row in self.pins if row["role"] == "module-n8n")
        observed = next(row for row in self.readback["rows"] if row["role"] == "module-n8n")
        blocked = S["INSTALL"]["N8N_UNUSABLE_CONFIG"]
        with patch.dict(pin, oci_config_digest=blocked), patch.dict(observed, oci_config_digest=blocked):
            with self.assertRaisesRegex(ValueError, "n8n bridge is root-owned mode 0700"):
                self.stage()
        self.assertEqual(list(self.media.iterdir()), [])

    def test_append_extends_only_a_known_unsigned_payload(self):
        pin = self.pins[0]
        role = pin["role"]
        relative = f"payload/{role}/{pin['source']}"
        old = self.media / relative
        old.parent.mkdir(parents=True)
        old.write_bytes((self.source / pin["source"]).read_bytes())
        before = old.stat()
        previous = {"release": self.readback["release"], "target": self.readback["target"], "signed": False,
                    "service_plan_present": False, "assets": {role: relative}, "payload_bytes": pin["size_bytes"]}
        with patch("builtins.print"):
            result = self.stage(previous)
        self.assertEqual(old.stat().st_ino, before.st_ino)
        self.assertEqual(old.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(len(result["assets"]), len(self.pins))
        signed = result | {"signed": True}
        with self.assertRaisesRegex(ValueError, "only a previous unsigned payload"):
            self.stage(signed)


if __name__ == "__main__":
    unittest.main()
