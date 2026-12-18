import hashlib
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.request import build_opener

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
