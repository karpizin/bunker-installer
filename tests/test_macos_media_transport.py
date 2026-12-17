import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import unittest


M = runpy.run_path(str(Path(__file__).parents[1] / "macos-media-transport.py"))
PATH = "models/fixture.gguf"
DATA = b"byte-exact offline media fixture\0"


def command(*args):
    return subprocess.run(["/usr/bin/openssl", *args], check=True, capture_output=True, timeout=15).stdout


class MacMediaTransportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        cls.key = root / "fixture-private.pem"
        cls.public = root / "fixture-public.pem"
        command("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(cls.key))
        command("pkey", "-in", str(cls.key), "-pubout", "-out", str(cls.public))
        cls.pin = hashlib.sha256(command("pkey", "-pubin", "-in", str(cls.public), "-outform", "DER")).hexdigest()

    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.parts = self.root / "parts"
        self.parts.mkdir()
        source = self.root / "fixture"
        source.write_bytes(DATA)
        self.entry = M["describe"](
            source, PATH, {"size_bytes": len(DATA), "sha256": hashlib.sha256(DATA).hexdigest()}, part_bytes=8,
        )
        offset = 0
        for entry in self.entry["parts"]:
            size = entry["size_bytes"]
            (self.parts / entry["name"]).write_bytes(DATA[offset:offset + size])
            offset += size
        self.index = self.root / "media-index.json"
        self.index.write_bytes(M["canonical"]({"files": {PATH: {"size_bytes": len(DATA), "sha256": self.entry["sha256"]}}}))
        self.manifest = self.root / "envelope.json"
        self.signature = self.root / "envelope.sig"
        self.envelope = {"schema": M["SCHEMA"], "release": "v1.2.0", "target": "darwin/arm64",
                         "media_index_sha256": hashlib.sha256(self.index.read_bytes()).hexdigest(),
                         "files": {PATH: self.entry}}
        self.sign()

    def sign(self):
        self.manifest.write_bytes(M["canonical"](self.envelope))
        command("dgst", "-sha256", "-sign", str(self.key), "-out", str(self.signature), str(self.manifest))

    def verified(self):
        envelope = M["authenticated"](self.manifest, self.signature, self.public, trusted_key=self.pin)
        M["bind_index"](envelope, self.index)
        return envelope

    def test_verified_signed_parts_reassemble_byte_exact(self):
        output = self.root / "output"
        result = M["assemble"](self.verified(), PATH, self.parts, output)
        self.assertEqual(output.read_bytes(), DATA)
        self.assertEqual(result["sha256"], self.entry["sha256"])
        with self.assertRaises(M["TransportError"]):
            M["assemble"](self.verified(), PATH, self.parts, output)

    def test_tampered_part_never_publishes_partial_result(self):
        first = self.parts / self.entry["parts"][0]["name"]
        first.write_bytes(b"badbytes")
        output = self.root / "output"
        with self.assertRaisesRegex(M["TransportError"], "part SHA-256 differs"):
            M["assemble"](self.verified(), PATH, self.parts, output)
        self.assertFalse(output.exists())

    def test_unsigned_edit_and_fixture_key_are_not_trusted_by_product(self):
        with self.assertRaisesRegex(M["TransportError"], "unexpected product signing key"):
            M["authenticated"](self.manifest, self.signature, self.public)
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        with self.assertRaises(subprocess.CalledProcessError):
            self.verified()

    def test_reordered_parts_rejected_even_with_valid_signature(self):
        self.entry["parts"].reverse()
        self.sign()
        with self.assertRaisesRegex(M["TransportError"], "invalid or reordered"):
            self.verified()

    def test_valid_envelope_cannot_override_media_index(self):
        self.entry["sha256"] = "f" * 64
        self.sign()
        with self.assertRaisesRegex(M["TransportError"], "differs from the media index"):
            self.verified()
        document = json.loads(self.index.read_bytes())
        self.index.write_text(json.dumps(document))
        with self.assertRaisesRegex(M["TransportError"], "media index does not match"):
            self.verified()
