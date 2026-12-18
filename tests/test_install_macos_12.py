import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
import sys
from unittest.mock import patch


B = runpy.run_path(str(Path(__file__).parents[1] / "install-macos-1.2.py"))
T = B["T"]
FILE = "models/test.gguf"
OWNER = "external/fixture.bin"
BYTES = b"fixture-model\x00-content"
OWNER_BYTES = b"separately supplied fixture"


def command(*args):
    return subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True, timeout=15).stdout


class MacOS12InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        cls.key, cls.public = root / "fixture.key", root / "fixture.pem"
        command("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", cls.key)
        command("pkey", "-in", cls.key, "-pubout", "-out", cls.public)
        cls.pin = hashlib.sha256(command("pkey", "-pubin", "-in", cls.public, "-outform", "DER")).hexdigest()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.assets, self.owner, self.medium = root / "assets", root / "supplied", root / "medium"
        self.assets.mkdir()
        self.owner.mkdir()
        (self.owner / OWNER).parent.mkdir()
        (self.owner / OWNER).write_bytes(OWNER_BYTES)
        (self.assets / B["KEY"]).write_bytes(self.public.read_bytes())
        file_pin, owner_pin = (B["sum_pin"](data) for data in (BYTES, OWNER_BYTES))
        source = root / "model"
        source.write_bytes(BYTES)
        row = T["describe"](source, FILE, file_pin, part_bytes=8)
        self.part_files = []
        offset = 0
        for part in row["parts"]:
            size = part["size_bytes"]
            target = self.assets / part["name"]
            target.write_bytes(BYTES[offset:offset + size])
            self.part_files.append(target)
            offset += size

        media_index = T["canonical"]({"files": {FILE: file_pin, OWNER: owner_pin}})
        index_sha = B["sum_pin"](media_index)["sha256"]
        transport = {"schema": T["SCHEMA"], "release": B["RELEASE"], "target": "darwin/arm64",
                     "media_index_sha256": index_sha, "files": {FILE: row}}
        self.sign(B["TRANSPORT"], B["TRANSPORT_SIGNATURE"], transport)
        shell = b"#!/bin/sh\nexit 99\n"
        kit = T["canonical"]({"version": B["CARRIER"], "files": {
            "scripts/install/install-macos-desktop.sh": B["sum_pin"](shell)}})
        descriptor = T["canonical"]({"version": B["CARRIER"], "media_index_sha256": index_sha,
                                     "installer_kit_index_sha256": B["sum_pin"](kit)["sha256"]})
        self.control_files = {B["ENTRY"]: shell, B["INDEX"]: media_index, "kit/media-index.json": media_index,
                              "kit/installer-kit-index.json": kit, "subjects/desktop-product-descriptor.json": descriptor,
                              "signatures/desktop-product-descriptor.sig": b"fixture"}
        self.outer = {"schema": B["SCHEMA"], "release": B["RELEASE"], "target": "darwin/arm64",
                      "signed_carrier_version": B["CARRIER"], "distribution": "public",
                      "transport": self.asset_pin(B["TRANSPORT"]),
                      "transport_signature": self.asset_pin(B["TRANSPORT_SIGNATURE"]), "owner_media": {OWNER: False}}
        self.pack()

    def asset_pin(self, name):
        return B["sum_pin"]((self.assets / name).read_bytes())

    def sign(self, name, signature, value):
        target = self.assets / name
        target.write_bytes(T["canonical"](value))
        command("dgst", "-sha256", "-sign", self.key, "-out", self.assets / signature, target)

    def pack(self, *, link=False):
        with tarfile.open(self.assets / B["CONTROL"], "w:gz") as tar:
            for name, data in self.control_files.items():
                member = tarfile.TarInfo(name)
                member.mode = 0o500 if name == B["ENTRY"] else 0o400
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
            if link:
                member = tarfile.TarInfo("kit/trick")
                member.type = tarfile.SYMTYPE
                member.linkname = "../outside"
                tar.addfile(member)
        self.outer["control"] = self.asset_pin(B["CONTROL"])
        self.sign(B["MANIFEST"], B["SIGNATURE"], self.outer)

    def prepare(self, *, owner=True):
        return B["prepare"](B["Assets"](self.assets), self.medium, self.owner if owner else None,
                            trusted_key=self.pin)

    def test_installer_download_mode_passes_verified_owner_media_to_preparation(self):
        globals_ = B["main"].__globals__
        seen = {}
        cache = self.assets.parent / "cache"
        def fake_download(directory, **kwargs):
            directory.mkdir()
            seen["download"] = (directory, kwargs)
            return {"owner_media": {OWNER: False}}, {}
        def fake_owner(directory, release, **kwargs):
            seen["owner"] = (directory, release)
            return self.owner
        def fake_prepare(assets, medium, owner):
            seen["prepare"] = (assets.local, medium, owner)
            return self.medium / B["ENTRY"]
        argv = ["install-macos-1.2.py", "full", "--download-cache", str(cache),
                "--medium", str(self.medium), "--prepare-only"]
        with patch.object(sys, "argv", argv), \
                patch.object(globals_["runpy"], "run_path",
                             return_value={"T": T, "download": fake_download,
                                           "acquire_owner_media": fake_owner}), \
                patch.dict(globals_, {"prepare": fake_prepare}):
            self.assertEqual(B["main"](), 0)
        self.assertEqual(seen["download"][0], cache)
        self.assertEqual(seen["prepare"], (cache, self.medium, self.owner))

    def local_medium(self):
        for name, data in self.control_files.items():
            target = self.medium / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        key = self.medium / B["KIT_KEY"]
        key.parent.mkdir(parents=True)
        key.write_bytes(self.public.read_bytes())
        command("dgst", "-sha256", "-sign", self.key, "-out", self.medium / B["DESCRIPTOR_SIGNATURE"],
                self.medium / B["DESCRIPTOR"])

    def test_local_signed_medium_needs_no_transport_or_payload_copy(self):
        self.local_medium()
        self.assertEqual(B["local_entry"](self.medium, trusted_key=self.pin), self.medium / B["ENTRY"])
        self.assertFalse((self.medium / "media" / FILE).exists())

    def test_local_rejects_changed_installer_or_wrong_product_key(self):
        self.local_medium()
        with self.assertRaises(T["TransportError"]):
            B["local_entry"](self.medium)
        (self.medium / B["ENTRY"]).write_bytes(b"#!/bin/sh\nexit 0\n")
        with self.assertRaisesRegex(T["TransportError"], "do not bind"):
            B["local_entry"](self.medium, trusted_key=self.pin)

    def test_local_rejects_mismatched_media_indexes(self):
        self.local_medium()
        (self.medium / "kit/media-index.json").write_bytes(b"{}")
        with self.assertRaisesRegex(T["TransportError"], "indexes disagree"):
            B["local_entry"](self.medium, trusted_key=self.pin)

    def test_prepares_and_reopens_exact_local_medium_without_running_entry(self):
        entry = self.prepare()
        self.assertEqual(entry, self.medium / B["ENTRY"])
        self.assertEqual((self.medium / "media" / FILE).read_bytes(), BYTES)
        self.assertEqual((self.medium / "media" / OWNER).read_bytes(), OWNER_BYTES)
        self.assertEqual(self.prepare(), entry)

    def test_download_verified_local_cache_can_assemble(self):
        downloader = runpy.run_path(str(Path(__file__).parents[1] / "download-macos-1.2.py"))
        self.assets.chmod(0o700)
        release_sha = hashlib.sha256(T["canonical"](self.outer)).hexdigest()
        _, envelope = downloader["download"](self.assets, jobs=2, trusted_key=self.pin,
                                            expected_release=release_sha, stream=io.StringIO())
        self.assertEqual(len(envelope["files"][FILE]["parts"]), len(self.part_files))
        entry = self.prepare()
        self.assertEqual(entry, self.medium / B["ENTRY"])
        self.assertEqual((self.medium / "media" / FILE).read_bytes(), BYTES)

    def test_download_rejects_wrong_pinned_release(self):
        downloader = runpy.run_path(str(Path(__file__).parents[1] / "download-macos-1.2.py"))
        self.assets.chmod(0o700)
        with self.assertRaisesRegex(downloader["T"]["TransportError"], "expected signed"):
            downloader["download"](self.assets, trusted_key=self.pin, expected_release="0" * 64, stream=io.StringIO())

    def test_owner_media_missing_or_wrong_refuses_before_public_payload(self):
        with self.assertRaisesRegex(T["TransportError"], "requires --owner-media"):
            self.prepare(owner=False)
        self.assertFalse((self.medium / "media" / FILE).exists())
        (self.owner / OWNER).write_bytes(OWNER_BYTES[::-1])
        with self.assertRaisesRegex(T["TransportError"], "differs from its signed"):
            self.prepare()
        self.assertFalse((self.medium / "media" / FILE).exists())

    def test_all_owner_media_requires_no_redistributed_parts(self):
        envelope = json.loads((self.assets / B["TRANSPORT"]).read_bytes())
        envelope["files"] = {}
        self.sign(B["TRANSPORT"], B["TRANSPORT_SIGNATURE"], envelope)
        self.outer["transport"] = self.asset_pin(B["TRANSPORT"])
        self.outer["transport_signature"] = self.asset_pin(B["TRANSPORT_SIGNATURE"])
        self.outer["owner_media"][FILE] = False
        self.sign(B["MANIFEST"], B["SIGNATURE"], self.outer)
        for part in self.part_files:
            part.unlink()
        supplied = self.owner / FILE
        supplied.parent.mkdir()
        supplied.write_bytes(BYTES)
        self.prepare()
        self.assertEqual((self.medium / "media" / FILE).read_bytes(), BYTES)
        self.assertEqual((self.medium / "media" / OWNER).read_bytes(), OWNER_BYTES)

    def test_rejects_bad_part_and_can_resume_after_correction(self):
        first = self.part_files[0]
        original = first.read_bytes()
        first.write_bytes(original[::-1])
        with self.assertRaisesRegex(T["TransportError"], "part SHA-256 differs"):
            self.prepare()
        self.assertFalse((self.medium / "media" / FILE).exists())
        first.write_bytes(original)
        self.prepare()

    def test_rejects_nonpublic_manifest_before_creating_staging(self):
        self.outer["distribution"] = "private"
        self.sign(B["MANIFEST"], B["SIGNATURE"], self.outer)
        with self.assertRaisesRegex(T["TransportError"], "not the signed public"):
            self.prepare()
        self.assertFalse(self.medium.exists())

    def test_rejects_symlink_even_in_signed_control_archive(self):
        self.pack(link=True)
        with self.assertRaisesRegex(T["TransportError"], "unsafe or duplicate"):
            self.prepare()
        self.assertFalse((self.medium / B["ENTRY"]).exists())

    def test_rejects_cache_corruption_without_replacing_file(self):
        self.prepare()
        staged = self.medium / "media" / FILE
        staged.chmod(0o600)
        staged.write_bytes(BYTES[::-1])
        with self.assertRaisesRegex(T["TransportError"], "differs from its signed"):
            self.prepare()
        self.assertEqual(staged.read_bytes(), BYTES[::-1])

    def test_default_fetch_uses_fixed_release_https_and_size_limit(self):
        def fetch(command, **_):
            self.assertEqual(command[-1], B["BASE"] + "/test.part")
            self.assertEqual(command[command.index("--proto-redir") + 1], "=https")
            self.assertEqual(command[command.index("--max-filesize") + 1], str(len(BYTES)))
            Path(command[command.index("--output") + 1]).write_bytes(BYTES)
            return subprocess.CompletedProcess(command, 0)

        with patch.object(subprocess, "run", side_effect=fetch):
            with B["Assets"]().open("test.part", len(BYTES), B["sum_pin"](BYTES)) as file:
                self.assertEqual(file.read_bytes(), BYTES)
            self.assertFalse(file.exists())

    def test_external_fetch_keeps_the_signed_digest_check(self):
        def fetch(command, **_):
            self.assertEqual(command[-1], "https://download.aigrid.cc/v1.2.0/test.part")
            self.assertEqual(command[command.index("--proto-redir") + 1], "=https")
            Path(command[command.index("--output") + 1]).write_bytes(BYTES[::-1])
            return subprocess.CompletedProcess(command, 0)

        with patch.object(subprocess, "run", side_effect=fetch):
            source = B["Assets"](url="https://download.aigrid.cc/v1.2.0/")
            with self.assertRaisesRegex(T["TransportError"], "differs from its signed"):
                with source.open("test.part", len(BYTES), B["sum_pin"](BYTES)):
                    self.fail("unverified asset was exposed")

    def test_external_source_rejects_non_https_and_ambiguous_urls(self):
        for url in ("http://download.aigrid.cc", "https://user@download.aigrid.cc",
                    "https://download.aigrid.cc/a?b", "https://download.aigrid.cc/a#b",
                    "https://download.aigrid.cc/a/../b", "https://download.aigrid.cc//a",
                    "https://download.aigrid.cc/%2e%2e", "https://download.aigrid.cc:0/a"):
            with self.subTest(url=url), self.assertRaises(T["TransportError"]):
                B["Assets"](url=url)
