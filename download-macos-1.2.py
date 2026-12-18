#!/usr/bin/env python3
"""Download and verify the signed macOS 1.2 delivery, with persistent resume."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
import http.client
import json
import os
from pathlib import Path
import runpy
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


B = runpy.run_path(str(Path(__file__).with_name("install-macos-1.2.py")))
T = B["T"]
require = B["require"]
BASE = "https://download.aigrid.cc/v1.2.0"
RELEASE_SHA = "76490db56401137f8eb07557e4d94761d2e55751a8104e3cdedfa7d324e38e49"
CONTROL_LIMITS = {
    B["KEY"]: 16384, B["MANIFEST"]: 4 << 20, B["SIGNATURE"]: 8192,
    B["TRANSPORT"]: 4 << 20, B["TRANSPORT_SIGNATURE"]: 8192,
    B["CONTROL"]: B["MAX_CONTROL"],
}
BLOCK = 1 << 20
LOCK = ".bunker-download.lock"
MAX_JOBS = 8
RETRYABLE_HTTP = {408, 429, 500, 502, 503, 504}


class Retryable(OSError):
    pass


class SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        require(url.scheme == "https" and url.hostname and not url.username and not url.password,
                "unsafe download redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def partial_path(directory, name):
    return directory / ("." + name + ".partial")


def local_size(path):
    if not os.path.lexists(path):
        return 0
    return B["own_file"](path).stat().st_size


def authenticate(directory, *, trusted_key, expected_release):
    release, envelope, release_sha = B["read_release"](B["Assets"](directory), trusted_key=trusted_key)
    require(release_sha == expected_release, "this is not the expected signed 1.2 delivery")
    controls = B["load_control"](directory / B["CONTROL"], release["control"])
    index = controls[B["INDEX"]][0]
    require(B["sum_pin"](index)["sha256"] == envelope["media_index_sha256"],
            "control index differs from the signed transport")
    media = json.loads(index, object_pairs_hook=T["unique"])["files"]
    require(set(media) == set(envelope["files"]) | set(release["owner_media"])
            and all(all(row[key] == media[name][key] for key in ("size_bytes", "sha256"))
                    for name, row in envelope["files"].items()),
            "transport and owner media do not cover the signed index")
    return release, envelope


def fetch_controls(directory, base, *, trusted_key, expected_release):
    if all(os.path.lexists(directory / name) for name in CONTROL_LIMITS):
        return authenticate(directory, trusted_key=trusted_key, expected_release=expected_release)
    # Never commit untrusted metadata to the persistent cache.
    with tempfile.TemporaryDirectory(prefix="bunker-download-controls-") as scratch:
        temp = Path(scratch).resolve()
        remote = B["Assets"](url=base)
        for name, limit in CONTROL_LIMITS.items():
            with remote.open(name, limit) as source:
                shutil.copyfile(source, temp / name)
        result = authenticate(temp, trusted_key=trusted_key, expected_release=expected_release)
        for name in CONTROL_LIMITS:
            data = (temp / name).read_bytes()
            B["seal"](directory / name, B["sum_pin"](data), False, lambda stream: stream.write(data))
        return result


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


def transfer_once(opener, base, directory, part, stop, progress):
    name, size = part["name"], part["size_bytes"]
    partial = partial_path(directory, name)
    offset = local_size(partial)
    require(offset <= size, f"oversized partial: {name}")
    if offset == size:
        return
    headers = {"Accept-Encoding": "identity", "User-Agent": "BunkerAI-1.2-downloader"}
    if offset:
        headers["Range"] = f"bytes={offset}-"
    request = Request(f"{base}/{name}", headers=headers)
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


def fetch_part(directory, base, part, progress, stop, *, opener=None, attempts=8, sleep=None):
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
            transfer_once(opener, base, directory, part, stop, progress)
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


def download(directory, *, base=BASE, jobs=4, trusted_key=T["PRODUCT_KEY"],
             expected_release=RELEASE_SHA, stream=None):
    require(1 <= jobs <= MAX_JOBS, "choose 1 to 8 download jobs")
    base = B["asset_base"](base)
    directory = directory.absolute()
    B["safe_directory"](directory.parent)
    directory.mkdir(mode=0o700, exist_ok=True)
    B["safe_directory"](directory)
    info = directory.stat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "download directory must be private")
    with os.fdopen(os.open(directory / LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                          0o600), "wb") as lock:
        require(stat.S_ISREG(os.fstat(lock.fileno()).st_mode), "unsafe download lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        release, envelope = fetch_controls(directory, base, trusted_key=trusted_key,
                                           expected_release=expected_release)
        parts = [part for row in envelope["files"].values() for part in row["parts"]]
        progress = Progress(parts, directory, stream=stream)
        remaining = progress.total - progress.initial
        require(shutil.disk_usage(directory).free >= remaining + (16 << 20 if remaining else 0),
                f"insufficient free space for {remaining} bytes of remaining downloads")
        progress.update(force=True)
        stop = threading.Event()
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            tasks = [pool.submit(fetch_part, directory, base, part, progress, stop) for part in parts]
            try:
                for task in as_completed(tasks):
                    task.result()
            except BaseException:
                stop.set()
                for task in tasks:
                    task.cancel()
                raise
        progress.update(force=True)
        require(len(progress.verified) == len(parts), "not all parts verified")
        return release, envelope


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", required=True, type=Path, help="private persistent download directory")
    parser.add_argument("--jobs", type=int, default=4, help="parallel downloads (1-8, default 4)")
    parser.add_argument("--assets-url", default=BASE, help="HTTPS mirror of the signed release")
    parser.add_argument("--medium", type=Path, help="also assemble the verified offline medium")
    parser.add_argument("--owner-media", type=Path, help="separately supplied media tree for assembly")
    args = parser.parse_args()
    try:
        require(sys.version_info >= (3, 9), "Python 3.9 or newer is required")
        require(os.geteuid() != 0, "run as a non-root user")
        require(args.medium is not None or args.owner_media is None, "--owner-media requires --medium")
        if args.medium is not None:
            medium, assets = args.medium.absolute(), args.assets.absolute()
            require(not medium.is_relative_to(assets) and not assets.is_relative_to(medium),
                    "keep downloads and assembled medium separate")
        release, envelope = download(args.assets, base=args.assets_url, jobs=args.jobs)
        print(f"Verified all {sum(len(row['parts']) for row in envelope['files'].values())} parts "
              f"and signed controls for {release['release']}.")
        if args.medium is not None:
            B["prepare"](B["Assets"](B["safe_directory"](args.assets)), args.medium, args.owner_media)
            print(f"Verified medium assembled at {args.medium}. No services started.")
    except KeyboardInterrupt:
        print("\nInterrupted. Rerun the same command to resume.", file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException,
            subprocess.SubprocessError) as error:
        print(f"Download or assembly stopped: {error}. Verified and partial downloads retained.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
