#!/usr/bin/env python3
"""Download and verify the signed macOS 1.2 delivery, with persistent resume."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
import getpass
import hashlib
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
import tarfile
import tempfile
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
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
BOOTSTRAP = "owner-bootstrap-macos-1.2.tar.gz"
BOOTSTRAP_SHA = "1f207dfac6097f1b0939cee703da2c36515033f9db9c1dfb39544374ee08fece"
N8N = "full/oci/docker.n8n.io/n8nio/n8n/"
PYANNOTE = "full/protocolist/models/pyannote/speaker-diarization-community-1/"
N8N_CHILD = "554a160f8db8bb0b5f1097dcb5551a66294c388bfbc430443e0c0d7074e8938c"
PYANNOTE_REVISION = "3533c8cf8e369892e6b79ff1bf80f7b0286a54ee"
_HF_ACCESS = {"token": None}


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


def signed_owner_index(directory, release):
    controls = B["load_control"](directory / B["CONTROL"], release["control"])
    media = json.loads(controls[B["INDEX"]][0], object_pairs_hook=T["unique"])["files"]
    return {name: media[name] for name in release["owner_media"]}


def read_json(opener, request, *, limit, digest=None):
    with open_response(opener, request) as response:
        require(response.status == 200, "unexpected source response")
        raw = response.read(limit + 1)
    require(0 < len(raw) <= limit, "source metadata exceeds its limit")
    if digest is not None:
        require(hashlib.sha256(raw).hexdigest() == digest, "source manifest differs from pinned digest")
    return json.loads(raw, object_pairs_hook=T["unique"])


def hf_token():
    token = _HF_ACCESS["token"] or os.environ.get("HF_TOKEN")
    if not token:
        require(sys.stdin.isatty(), "set HF_TOKEN for non-interactive pyannote downloads")
        token = getpass.getpass("Hugging Face read token for pyannote (hidden): ")
    require(type(token) is str and 0 < len(token) < 8192 and "\n" not in token and "\r" not in token,
            "invalid Hugging Face token")
    _HF_ACCESS["token"] = token
    return token


def load_owner_bootstrap(owner_root, pins):
    archive_path = Path(__file__).with_name(BOOTSTRAP)
    require(B["digest"](archive_path) == BOOTSTRAP_SHA, "owner bootstrap differs from signed installer")
    names = {N8N + name for name in ("index.json", "oci-layout",
             "blobs/sha256/e0296904391514048abd4bbb3d72242220b88504fb2731cbbf894e4edbd4ace7",
             "blobs/sha256/dde1c611c99710432b80d0d66468e12b2e1ceb414dccd392c131fea14fe148c1",
             "blobs/sha256/29b561ea8fbffe91922a426d7f563a949ca6f57099f3fb4c7734123114855ef3")}
    names.add(PYANNOTE + ".protocolist-model.json")
    require(names <= pins.keys(), "owner bootstrap is not covered by the signed release")
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        require({member.name for member in members} == names and len(members) == len(names)
                and all(member.isfile() and member.size == pins[member.name]["size_bytes"] for member in members),
                "owner bootstrap has unexpected contents")
        for member in members:
            source = archive.extractfile(member)
            require(source is not None, "owner bootstrap member is unreadable")
            data = source.read(member.size + 1)
            require(len(data) == member.size, "owner bootstrap member was truncated")
            target = B["file_target"](owner_root, member.name)
            B["seal"](target, pins[member.name], False, lambda output, data=data: output.write(data))
    return names


def docker_sources(local_manifest, missing):
    opener = build_opener(SecureRedirect())
    token_url = "https://auth.docker.io/token?" + urlencode({
        "service": "registry.docker.io", "scope": "repository:n8nio/n8n:pull"})
    token = read_json(opener, Request(token_url), limit=65536)["token"]
    require(type(token) is str and 0 < len(token) < 8192, "invalid Docker Hub token")
    headers = {"Authorization": "Bearer " + token,
               "Accept": "application/vnd.oci.image.manifest.v1+json"}
    registry = "https://registry-1.docker.io/v2/n8nio/n8n"
    official = read_json(opener, Request(f"{registry}/manifests/sha256:{N8N_CHILD}", headers=headers),
                         limit=131072, digest=N8N_CHILD)
    local_layers = local_manifest["layers"]
    require(official["schemaVersion"] == 2 and len(local_layers) == len(official["layers"]) + 1
            and [(row["digest"], row["size"]) for row in local_layers[:-1]]
            == [(row["digest"], row["size"]) for row in official["layers"]],
            "official n8n layers do not match the signed RC19 image")
    descriptors = {row["digest"][7:]: row["size"] for row in official["layers"]}
    require(all(name.removeprefix(N8N + "blobs/sha256/") in descriptors for name in missing),
            "n8n owner file is not in the pinned official image")
    return {name: (f"{registry}/blobs/sha256:{name.removeprefix(N8N + 'blobs/sha256/')}", headers)
            for name in missing}


def acquire_owner_media(directory, release, *, jobs=4, stream=None):
    pins = signed_owner_index(directory, release)
    require(len(pins) == 22 and all(name.startswith((N8N, PYANNOTE)) for name in pins),
            "unexpected owner media in the signed release")
    owner_root = directory / "owner-media"
    owner_root.mkdir(mode=0o700, exist_ok=True)
    B["safe_directory"](owner_root)
    boot = load_owner_bootstrap(owner_root, pins)
    model = json.loads((owner_root / PYANNOTE / ".protocolist-model.json").read_bytes(),
                       object_pairs_hook=T["unique"])
    require(model["model_id"] == "pyannote/speaker-diarization-community-1"
            and model["revision"] == PYANNOTE_REVISION, "pyannote revision differs from signed RC19")
    local_manifest = json.loads((owner_root / N8N / "blobs/sha256/e0296904391514048abd4bbb3d72242220b88504fb2731cbbf894e4edbd4ace7").read_bytes(),
                                object_pairs_hook=T["unique"])
    missing = []
    for name, pin in pins.items():
        target = B["file_target"](owner_root, name)
        if target.exists():
            B["check_file"](target, pin)
        elif name not in boot:
            missing.append(name)
    if not missing:
        print("Owner media: all 22 files verified locally; no external download needed.", file=stream or sys.stderr)
        return owner_root
    n8n_missing = [name for name in missing if name.startswith(N8N)]
    hf_missing = [name for name in missing if name.startswith(PYANNOTE)]
    token = hf_token() if hf_missing else None
    sources = docker_sources(local_manifest, n8n_missing) if n8n_missing else {}
    if hf_missing:
        for name in hf_missing:
            relative = name.removeprefix(PYANNOTE)
            sources[name] = ("https://huggingface.co/pyannote/speaker-diarization-community-1/resolve/"
                             + PYANNOTE_REVISION + "/" + quote(relative, safe="/") + "?download=true",
                             {"Authorization": "Bearer " + token})
    blob_root = directory / "owner-blobs"
    blob_root.mkdir(mode=0o700, exist_ok=True)
    B["safe_directory"](blob_root)
    blobs = {}
    for name in missing:
        pin = pins[name]
        key = pin["sha256"]
        source = sources[name]
        if key in blobs:
            require(blobs[key][1:] == (pin, source), "conflicting owner blob sources")
        else:
            blobs[key] = (name, pin, source)
    parts = [{"name": key, **pin} for key, (_, pin, _) in blobs.items()]
    progress = Progress(parts, blob_root, stream=stream)
    print(f"Owner media: {len(missing)} files, {progress.total / 1e6:.1f} MB; "
          f"{(progress.total - progress.initial) / 1e6:.1f} MB remain from Docker Hub and Hugging Face.",
          file=stream or sys.stderr)
    progress.update(force=True)
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        tasks = [pool.submit(fetch_part, blob_root, "", part, progress, stop,
                             url=blobs[part["name"]][2][0], headers=blobs[part["name"]][2][1])
                 for part in parts]
        try:
            for task in as_completed(tasks):
                task.result()
        except BaseException:
            stop.set()
            for task in tasks:
                task.cancel()
            raise
    progress.update(force=True)
    for name in missing:
        target = B["file_target"](owner_root, name)
        source = B["own_file"](blob_root / pins[name]["sha256"])
        if not target.exists():
            os.link(source, target)
        B["check_file"](target, pins[name])
    return owner_root


def download(directory, *, base=BASE, jobs=4, trusted_key=T["PRODUCT_KEY"],
             expected_release=RELEASE_SHA, stream=None, include_owner=True):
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
        owner_total = owner_remaining = 0
        if include_owner and release.get("owner_media"):
            pins = signed_owner_index(directory, release)
            owner_total = sum(pin["size_bytes"] for pin in pins.values())
            missing_hf = False
            for name, pin in pins.items():
                target = directory / "owner-media" / name
                if target.exists():
                    B["check_file"](target, pin)
                else:
                    owner_remaining += pin["size_bytes"]
                    missing_hf |= name.startswith(PYANNOTE) and not name.endswith("/.protocolist-model.json")
        print(f"Planned download: {(progress.total + owner_total) / 1e9:.2f} GB total; "
              f"{(remaining + owner_remaining) / 1e9:.2f} GB not yet in the verified cache "
              f"({len(parts)} release parts, {len(release.get('owner_media', {})) if include_owner else 0} owner files).",
              file=stream or sys.stderr)
        if include_owner and release.get("owner_media"):
            if missing_hf:
                hf_token()
        require(shutil.disk_usage(directory).free >= remaining + owner_remaining +
                (16 << 20 if remaining + owner_remaining else 0),
                f"insufficient free space for {remaining + owner_remaining} bytes of remaining downloads")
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
    parser.add_argument("--public-only", action="store_true", help="download only the public release parts")
    args = parser.parse_args()
    try:
        require(sys.version_info >= (3, 9), "Python 3.9 or newer is required")
        require(os.geteuid() != 0, "run as a non-root user")
        require(args.medium is not None or args.owner_media is None, "--owner-media requires --medium")
        require(not (args.public_only and args.medium), "--public-only cannot assemble a complete medium")
        if args.medium is not None:
            medium, assets = args.medium.absolute(), args.assets.absolute()
            require(not medium.is_relative_to(assets) and not assets.is_relative_to(medium),
                    "keep downloads and assembled medium separate")
        release, envelope = download(args.assets, base=args.assets_url, jobs=args.jobs,
                                     include_owner=not (args.public_only or args.owner_media))
        print(f"Verified all {sum(len(row['parts']) for row in envelope['files'].values())} parts "
              f"and signed controls for {release['release']}.")
        if args.medium is not None:
            owner = args.owner_media or acquire_owner_media(args.assets, release, jobs=args.jobs)
            B["prepare"](B["Assets"](B["safe_directory"](args.assets)), args.medium, owner)
            print(f"Verified medium assembled at {args.medium}. No services started.")
        elif release["owner_media"] and not args.public_only:
            acquire_owner_media(args.assets, release, jobs=args.jobs)
    except KeyboardInterrupt:
        print("\nInterrupted. Rerun the same command to resume.", file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, http.client.HTTPException,
            subprocess.SubprocessError) as error:
        print(f"Download or assembly stopped: {error}. Verified and partial downloads retained.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
