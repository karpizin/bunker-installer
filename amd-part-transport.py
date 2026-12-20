# Generated from the v1.2-apple downloader (7b894ae), exact transport functions.
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import ssl
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

T = runpy.run_path(str(Path(__file__).with_name("macos-media-transport.py")))
require = T["require"]
BLOCK = 1 << 20
RETRYABLE_HTTP = {408, 429, 500, 502, 503, 504}

def check_file(path, expected):
    source = T["own_file"](path)
    require(source.stat().st_size == expected["size_bytes"], "asset differs from signed size")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for block in iter(lambda: stream.read(BLOCK), b""):
            digest.update(block)
    require(digest.hexdigest() == expected["sha256"], "asset differs from signed SHA-256")

B = {"own_file": T["own_file"], "check_file": check_file}


class Retryable(OSError):
    pass

class SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        require(url.scheme == "https" and url.hostname and not url.username and not url.password,
                "unsafe download redirect")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        old = urlsplit(req.full_url)
        if (old.scheme, old.hostname, old.port) != (url.scheme, url.hostname, url.port):
            for fields in (redirected.headers, redirected.unredirected_hdrs):
                for key in list(fields):
                    if key.lower() == "authorization":
                        del fields[key]
        return redirected

def partial_path(directory, name):
    return directory / ("." + name + ".partial")

def local_size(path):
    if not os.path.lexists(path):
        return 0
    return B["own_file"](path).stat().st_size

class Progress:
    def __init__(self, parts, directory, *, stream=None):
        self.total = sum(part["size_bytes"] for part in parts)
        self.count = len(parts)
        self.stream = sys.stderr if stream is None else stream
        self.lock = threading.Lock()
        self.sizes = {}
        self.verified = set()
        for part in parts:
            name, size = part["name"], part["size_bytes"]
            target, partial = directory / name, partial_path(directory, name)
            require(not (os.path.lexists(target) and os.path.lexists(partial)),
                    f"both completed and partial files exist: {name}")
            present = local_size(target) or local_size(partial)
            require(present <= size, f"oversized cached part: {name}")
            self.sizes[name] = present
        self.initial = sum(self.sizes.values())
        self.started = time.monotonic()
        self.last = 0.0
        self.tty = self.stream.isatty()

    def update(self, name=None, size=None, *, verified=False, force=False):
        with self.lock:
            if name is not None:
                self.sizes[name] = size
                if verified:
                    self.verified.add(name)
            now = time.monotonic()
            if not force and now - self.last < (1 if self.tty else 10):
                return
            present = sum(self.sizes.values())
            rate = max(0, present - self.initial) / max(now - self.started, 0.001)
            percentage = 100 * present / self.total if self.total else 100
            line = (f"{percentage:6.2f}% | {present / 1e9:.2f}/{self.total / 1e9:.2f} GB"
                    f" | {len(self.verified)}/{self.count} parts verified"
                    f" | {rate / 1e6:.2f} MB/s")
            print(("\r" if self.tty else "") + line,
                  end="" if self.tty and not force else "\n", file=self.stream, flush=True)
            self.last = now

    def retry(self, name, delay, error):
        with self.lock:
            print(f"\nRetry {name}: {error}; resuming in {delay}s.", file=self.stream, flush=True)

def verify_part(path, part):
    try:
        B["check_file"](path, part)
    except T["TransportError"] as error:
        raise T["TransportError"](f"{path.name}: {error}") from error

def open_response(opener, request):
    try:
        return opener.open(request, timeout=30)
    except HTTPError as error:
        if error.code not in RETRYABLE_HTTP:
            raise T["TransportError"](f"download refused: HTTP {error.code}") from error
        raise Retryable(f"HTTP {error.code}") from error
    except URLError as error:
        if isinstance(error.reason, ssl.SSLCertVerificationError):
            raise T["TransportError"]("HTTPS certificate verification failed") from error
        raise Retryable("connection failed") from error
    except (TimeoutError, ConnectionError, http.client.HTTPException) as error:
        raise Retryable("connection interrupted") from error

def transfer_once(opener, base, directory, part, stop, progress, *, url=None, headers=None):
    name, size = part["name"], part["size_bytes"]
    partial = partial_path(directory, name)
    offset = local_size(partial)
    require(offset <= size, f"oversized partial: {name}")
    if offset == size:
        return
    headers = {"Accept-Encoding": "identity", "User-Agent": "BunkerAI-1.2-downloader", **(headers or {})}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    request = Request(url or f"{base}/{name}", headers=headers)
    with open_response(opener, request) as response:
        require(response.status == (206 if offset else 200), f"server did not honor the signed byte range: {name}")
        if offset:
            require(response.headers.get("Content-Range") == f"bytes {offset}-{size - 1}/{size}",
                    f"unexpected Content-Range: {name}")
        require(response.headers.get("Content-Encoding", "identity").lower() == "identity",
                f"unexpected content encoding: {name}")
        if response.headers.get("Content-Length") is not None:
            require(response.headers["Content-Length"] == str(size - offset), f"unexpected response length: {name}")
        with partial.open("ab" if os.path.lexists(partial) else "xb") as output:
            require(output.tell() == offset, f"partial changed while opening: {name}")
            while offset < size:
                if stop.is_set():
                    raise Retryable("download cancelled")
                try:
                    block = response.read(min(BLOCK, size - offset))
                except (OSError, http.client.HTTPException) as error:
                    raise Retryable("response interrupted") from error
                if not block:
                    raise Retryable("response truncated")
                output.write(block)
                offset += len(block)
                progress.update(name, offset)
            try:
                extra = response.read(1)
            except (OSError, http.client.HTTPException) as error:
                raise Retryable("response interrupted") from error
            require(not extra, f"response exceeds signed size: {name}")
            output.flush()
            os.fsync(output.fileno())

def fetch_part(directory, base, part, progress, stop, *, opener=None, attempts=8, sleep=None,
               url=None, headers=None):
    name, size = part["name"], part["size_bytes"]
    target = directory / name
    partial = partial_path(directory, name)
    if os.path.lexists(target):
        verify_part(target, part)
        progress.update(name, size, verified=True)
        return
    if opener is None:
        opener = build_opener(SecureRedirect())
    for attempt in range(attempts):
        if stop.is_set():
            raise Retryable("download cancelled")
        try:
            transfer_once(opener, base, directory, part, stop, progress, url=url, headers=headers)
            verify_part(partial, part)
            break
        except Retryable as error:
            if attempt == attempts - 1 or stop.is_set():
                raise
            delay = min(2 ** attempt, 30)
            progress.retry(name, delay, error)
            if sleep is None:
                stop.wait(delay)
            else:
                sleep(delay)
    require(not os.path.lexists(target), f"destination appeared: {name}")
    partial.rename(target)
    progress.update(name, size, verified=True)

def read_json(opener, request, *, limit, digest=None):
    with open_response(opener, request) as response:
        require(response.status == 200, "unexpected source response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "source metadata exceeds its limit")
    if digest is not None:
        require(hashlib.sha256(raw).hexdigest() == digest, "source manifest differs from pinned digest")
    return json.loads(raw, object_pairs_hook=T["unique"])
