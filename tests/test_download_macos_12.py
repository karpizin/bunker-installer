import hashlib
import io
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import tempfile
import tarfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.request import Request, build_opener

D = runpy.run_path(str(Path(__file__).parents[1] / "download-macos-1.2.py"))
T = D["T"]
BODY = b"abc123" * 300000


class DownloadTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name).resolve()
        self.part = {"name": "test.part", "size_bytes": len(BODY),
                     "sha256": hashlib.sha256(BODY).hexdigest()}
        self.requests = []
        self.break_once = False
        self.wrong_range = False
        self.no_range = False
        self.payloads = {self.part["name"]: BODY}
        self.guard = threading.Lock()
        self.active = self.max_active = 0
        self.parallel_gate = None
        scenario = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                name = self.path.rsplit("/", 1)[-1]
                body = scenario.payloads[name]
                offset = self.headers.get("Range")
                with scenario.guard:
                    scenario.requests.append((name, offset))
                    broken = scenario.break_once
                    scenario.break_once = False
                    scenario.active += 1
                    scenario.max_active = max(scenario.max_active, scenario.active)
                try:
                    if scenario.parallel_gate is not None:
                        scenario.parallel_gate.wait(timeout=3)
                    start = int(offset[6:-1]) if offset else 0
                    self.send_response(206 if offset and not scenario.no_range else 200)
                    if offset:
                        declared = start + 1 if scenario.wrong_range else start
                        self.send_header("Content-Range", f"bytes {declared}-{len(body)-1}/{len(body)}")
                    self.send_header("Content-Length", str(len(body) - start))
                    self.end_headers()
                    if broken:
                        self.wfile.write(body[start:start + D["BLOCK"]])
                        self.wfile.flush()
                        self.connection.shutdown(socket.SHUT_WR)
                        self.close_connection = True
                    elif not (scenario.wrong_range or scenario.no_range):
                        self.wfile.write(body[start:])
                finally:
                    with scenario.guard:
                        scenario.active -= 1

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.base = f"http://127.0.0.1:{server.server_port}"

    def fetch(self, *, attempts=3):
        stream = io.StringIO()
        progress = D["Progress"]([self.part], self.directory, stream=stream)
        D["fetch_part"](self.directory, self.base, self.part, progress, threading.Event(),
                        opener=build_opener(), attempts=attempts, sleep=lambda _: None)
        progress.update(force=True)
        return stream.getvalue()

    def test_disconnect_resume_and_reuse(self):
        self.break_once = True
        self.assertIn("1/1 parts verified", self.fetch())
        self.assertEqual(self.requests, [("test.part", None), ("test.part", f"bytes={D['BLOCK']}-")])
        self.assertEqual((self.directory / "test.part").read_bytes(), BODY)
        self.fetch()
        self.assertEqual(len(self.requests), 2)

    def test_interrupted_run_retains_partial_for_next_invocation(self):
        self.break_once = True
        with self.assertRaises(D["Retryable"]):
            self.fetch(attempts=1)
        partial = D["partial_path"](self.directory, "test.part")
        self.assertEqual(partial.read_bytes(), BODY[:D["BLOCK"]])
        self.fetch()
        self.assertEqual((self.directory / "test.part").read_bytes(), BODY)

    def test_wrong_range_and_ignored_range_do_not_append(self):
        partial = D["partial_path"](self.directory, "test.part")
        partial.write_bytes(BODY[:12])
        for field in ("wrong_range", "no_range"):
            setattr(self, field, True)
            with self.assertRaises(T["TransportError"]):
                self.fetch()
            self.assertEqual(partial.read_bytes(), BODY[:12])
            self.assertFalse((self.directory / "test.part").exists())
            setattr(self, field, False)

    def test_corrupt_part_not_sealed(self):
        partial = D["partial_path"](self.directory, "test.part")
        partial.write_bytes(BODY[::-1])
        with self.assertRaisesRegex(T["TransportError"], "SHA-256"):
            self.fetch()
        self.assertFalse((self.directory / "test.part").exists())
        self.assertEqual(self.requests, [])

    def test_parallel_workers(self):
        self.payloads["second.part"] = BODY
        parts = [self.part, {**self.part, "name": "second.part"}]
        self.parallel_gate = threading.Barrier(2)
        envelope = {"files": {"test": {"parts": parts}}}
        namespace = D["download"].__globals__
        with patch.dict(namespace, {"fetch_controls": lambda *a, **k: ({}, envelope)}), \
                patch.dict(D["B"], {"asset_base": lambda value: value}):
            D["download"](self.directory, jobs=2, base=self.base, stream=io.StringIO())
        self.assertEqual(self.max_active, 2)
        self.assertTrue(all((self.directory / part["name"]).read_bytes() == BODY for part in parts))

    def test_explicit_source_resumes_without_restarting(self):
        self.break_once = True
        progress = D["Progress"]([self.part], self.directory, stream=io.StringIO())
        D["fetch_part"](self.directory, "", self.part, progress, threading.Event(),
                        url=self.base + "/test.part", opener=build_opener(),
                        attempts=3, sleep=lambda _: None)
        self.assertEqual(self.requests, [("test.part", None),
                                         ("test.part", f"bytes={D['BLOCK']}-")])
        self.assertEqual((self.directory / self.part["name"]).read_bytes(), BODY)

    def test_cross_origin_redirect_drops_authorization(self):
        request = Request("https://registry-1.docker.io/v2/n8nio/n8n/blobs/sha256:abc",
                          headers={"Authorization": "Bearer private"})
        redirect = D["SecureRedirect"]()
        external = redirect.redirect_request(request, None, 302, "Found", {},
                                             "https://cdn.example.net/blob")
        self.assertNotIn("authorization", {key.lower() for key in external.headers})
        same = redirect.redirect_request(request, None, 302, "Found", {},
                                         "https://registry-1.docker.io/other")
        self.assertIn("authorization", {key.lower() for key in same.headers})
        with self.assertRaisesRegex(T["TransportError"], "unsafe download redirect"):
            redirect.redirect_request(request, None, 302, "Found", {}, "http://cdn.example.net/blob")

    def test_owner_bootstrap_is_exact_and_small(self):
        archive = Path(__file__).parents[1] / D["BOOTSTRAP"]
        self.assertEqual(D["B"]["digest"](archive), D["BOOTSTRAP_SHA"])
        with tarfile.open(archive, "r:gz") as source:
            pins = {member.name: D["B"]["sum_pin"](source.extractfile(member).read())
                    for member in source.getmembers()}
        root = self.directory / "owner"
        root.mkdir()
        names = D["load_owner_bootstrap"](root, pins)
        self.assertEqual(len(names), 6)
        self.assertTrue(all((root / name).is_file() for name in names))
        self.assertLess(archive.stat().st_size, 100000)

    def test_official_n8n_layers_match_local_carrier(self):
        archive = Path(__file__).parents[1] / D["BOOTSTRAP"]
        with tarfile.open(archive, "r:gz") as source:
            member = source.getmember(D["N8N"] + "blobs/sha256/e0296904391514048abd4bbb3d72242220b88504fb2731cbbf894e4edbd4ace7")
            local = json.load(source.extractfile(member))
        names = [D["N8N"] + "blobs/sha256/" + row["digest"][7:] for row in local["layers"][:-1]]
        official = {"schemaVersion": 2, "layers": local["layers"][:-1]}
        reads = iter(({"token": "test"}, official))
        with patch.dict(D["docker_sources"].__globals__, {"read_json": lambda *a, **k: next(reads)}):
            sources = D["docker_sources"](local, names)
        self.assertEqual(len(sources), 11)
        self.assertTrue(all(url.startswith("https://registry-1.docker.io/") for url, _ in sources.values()))

    def test_hugging_face_token_is_hidden_or_supplied_by_environment(self):
        globals_ = D["hf_token"].__globals__
        with patch.dict(globals_["_HF_ACCESS"], {"token": None}), \
                patch.dict(os.environ, {"HF_TOKEN": "hf_fixture"}):
            self.assertEqual(D["hf_token"](), "hf_fixture")
        with patch.dict(globals_["_HF_ACCESS"], {"token": None}), \
                patch.dict(os.environ, {}, clear=True), \
                patch.object(globals_["sys"], "stdin", SimpleNamespace(isatty=lambda: True)), \
                patch.object(globals_["getpass"], "getpass", return_value="hf_prompted") as prompt:
            self.assertEqual(D["hf_token"](), "hf_prompted")
            prompt.assert_called_once()
