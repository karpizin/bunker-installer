#!/usr/bin/env python3
"""Verify the signed macOS 1.2 medium and invoke its stock installer."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import urlsplit


T = runpy.run_path(str(Path(__file__).with_name("macos-media-transport.py")))
require, own_file = T["require"], T["own_file"]
SCHEMA = "bunker.macos-public-install/v1"
RELEASE = "v1.2.0"
CARRIER = "v1.2.0-rc19"
BASE = "https://download.aigrid.cc/v1.2.0"
MANIFEST = "macos-1.2-release.json"
SIGNATURE = "macos-1.2-release.sig"
KEY = "bunker-product-release-2026.pem"
KIT_KEY = "kit/docs/keys/" + KEY
CONTROL = "macos-1.2-control.tar.gz"
TRANSPORT = "macos-media-transport.json"
TRANSPORT_SIGNATURE = "macos-media-transport.sig"
ENTRY = "kit/scripts/install/install-macos-desktop.sh"
INDEX = "media/media-index.json"
KIT_INDEX = "kit/installer-kit-index.json"
DESCRIPTOR = "subjects/desktop-product-descriptor.json"
DESCRIPTOR_SIGNATURE = "signatures/desktop-product-descriptor.sig"
MAX_CONTROL = 32 << 20
MODELS = ("qwen-en", "qwen-27b-en", "gemma-en", "gemma-e4b-en")


def pin(value, limit):
    require(type(value) is dict and set(value) == {"sha256", "size_bytes"}
            and type(value["sha256"]) is str and T["HASH"].fullmatch(value["sha256"])
            and type(value["size_bytes"]) is int and 0 < value["size_bytes"] <= limit, "invalid asset pin")
    return value


def digest(path):
    sha = hashlib.sha256()
    with own_file(path).open("rb") as stream:
        for block in iter(lambda: stream.read(T["BLOCK"]), b""):
            sha.update(block)
    return sha.hexdigest()


def check_file(path, expected):
    require(own_file(path).stat().st_size == expected["size_bytes"] and digest(path) == expected["sha256"],
            "asset differs from its signed size or SHA-256")


def asset_base(value):
    require(re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?(?:/[a-zA-Z0-9_.~/-]*)?", value),
            "assets URL must be HTTPS without credentials, query, or fragment")
    url = urlsplit(value)
    path = url.path.rstrip("/")
    require(url.port != 0 and not url.path.startswith("//")
            and (not path or all(part not in ("", ".", "..") for part in path[1:].split("/"))),
            "invalid assets URL port or path")
    return value.rstrip("/")


class Assets:
    def __init__(self, local=None, *, url=None):
        require(local is None or url is None, "choose a local directory or an assets URL")
        self.local = local
        self.base = BASE if url is None else asset_base(url)

    @contextmanager
    def open(self, name, limit, expected=None):
        require(T["FILENAME"].fullmatch(name) and name not in {".", ".."}, "unsafe asset name")
        if self.local is not None:
            candidate = self.local / name
            require(os.path.lexists(candidate), f"missing local release asset: {name}")
            file = own_file(candidate)
            require(0 < file.stat().st_size <= limit, "local asset exceeds its bound")
            if expected:
                check_file(file, expected)
            yield file
            return
        with tempfile.TemporaryDirectory(prefix="bunker-macos-fetch-") as scratch:
            file = Path(scratch).resolve() / name
            result = subprocess.run(
                ["/usr/bin/curl", "-q", "--fail", "--silent", "--show-error", "--location",
                 "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
                 "--connect-timeout", "15", "--max-time", "600", "--max-filesize", str(limit),
                 "--output", str(file), f"{self.base}/{name}"], capture_output=True, timeout=610)
            require(result.returncode == 0, f"could not download release asset: {name} (curl {result.returncode})")
            require(0 < own_file(file).stat().st_size <= limit, "download exceeds its bound")
            if expected:
                check_file(file, expected)
            yield file

    @contextmanager
    def part(self, row):
        # assemble_from authenticates the bytes while copying. Only one part
        # is downloaded at a time; there is no second copy of the full medium.
        with self.open(row["name"], row["size_bytes"]) as file, file.open("rb") as stream:
            yield stream


def read_release(assets, *, trusted_key=T["PRODUCT_KEY"]):
    with (assets.open(MANIFEST, 4 << 20) as manifest, assets.open(SIGNATURE, 8192) as sig,
          assets.open(KEY, 16384) as key):
        release = T["signed_json"](manifest, sig, key, trusted_key=trusted_key)
        require(type(release) is dict and set(release) == {
            "schema", "release", "target", "signed_carrier_version", "distribution", "control",
            "transport", "transport_signature", "owner_media",
        } and (release["schema"], release["release"], release["target"], release["signed_carrier_version"],
               release["distribution"]) == (SCHEMA, RELEASE, "darwin/arm64", CARRIER, "public"),
                "this is not the signed public macOS 1.2 release")
        pin(release["control"], MAX_CONTROL)
        pin(release["transport"], 4 << 20)
        pin(release["transport_signature"], 8192)
        owner = release["owner_media"]
        require(type(owner) is dict and all(T["path_name"](name) and type(executable) is bool
                                             for name, executable in owner.items()), "invalid owner media list")
        with (assets.open(TRANSPORT, 4 << 20, release["transport"]) as transport,
              assets.open(TRANSPORT_SIGNATURE, 8192, release["transport_signature"]) as transport_sig):
            envelope = T["authenticated"](transport, transport_sig, key, trusted_key=trusted_key)
        require(bool(owner) or bool(envelope["files"]), "signed release contains no media delivery plan")
        require(not set(owner).intersection(envelope["files"]), "media cannot be both public and owner-supplied")
        return release, envelope, hashlib.sha256(T["canonical"](release)).hexdigest()


def safe_directory(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path and path.is_dir(), "expected a canonical directory")
    return path


def read_small(path, limit):
    with own_file(path).open("rb") as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, "invalid signed control file size")
    return data


def bind_bootstrap(descriptor, kit_raw, media_sha, entry_pin):
    kit = json.loads(kit_raw, object_pairs_hook=T["unique"])
    require(descriptor["version"] == kit["version"] == CARRIER
            and descriptor["installer_kit_index_sha256"] == sum_pin(kit_raw)["sha256"]
            and descriptor["media_index_sha256"] == media_sha
            and kit["files"][ENTRY.removeprefix("kit/")] == entry_pin,
            "control files do not bind the expected carrier and installer")


def local_entry(medium, *, trusted_key=T["PRODUCT_KEY"]):
    descriptor = T["signed_json"](medium / DESCRIPTOR, medium / DESCRIPTOR_SIGNATURE,
                                  medium / KIT_KEY, trusted_key=trusted_key)
    kit = read_small(medium / KIT_INDEX, 4 << 20)
    index = read_small(medium / INDEX, 4 << 20)
    require(read_small(medium / "kit/media-index.json", 4 << 20) == index, "media indexes disagree")
    entry = own_file(medium / ENTRY)
    bind_bootstrap(descriptor, kit, sum_pin(index)["sha256"], sum_pin(read_small(entry, 4 << 20)))
    return entry


def file_target(root, relative):
    target = root / T["path_name"](relative)
    current = root
    for piece in target.relative_to(root).parts[:-1]:
        current /= piece
        current.mkdir(mode=0o700, exist_ok=True)
        require(not current.is_symlink() and current.is_dir(), "unsafe destination directory")
    require(not target.is_symlink(), "unsafe destination link")
    return target


def load_control(archive, expected):
    files, total, count = {}, 0, 0
    with own_file(archive).open("rb") as stream:
        raw = stream.read(MAX_CONTROL + 1)
    require(sum_pin(raw) == expected, "control archive bytes differ")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for entry in tar:
            relative = T["path_name"](entry.name)
            count += 1
            require(count <= 1024 and (relative in {"kit", "subjects", "signatures", "media", INDEX}
                    or relative.startswith(("kit/", "subjects/", "signatures/"))), "unexpected control archive entry")
            if entry.isdir():
                continue
            require(entry.isreg() and relative not in files and 0 < entry.size <= 4 << 20,
                    "unsafe or duplicate control file")
            total += entry.size
            require(total <= MAX_CONTROL, "control archive exceeds its expanded size limit")
            with tar.extractfile(entry) as stream:
                data = stream.read(entry.size + 1)
            require(len(data) == entry.size, "control file was truncated")
            files[relative] = (data, bool(entry.mode & stat.S_IXUSR))
    require(all(name in files for name in (ENTRY, INDEX, "kit/media-index.json", KIT_INDEX,
                                          DESCRIPTOR, DESCRIPTOR_SIGNATURE)), "incomplete control archive")
    require(files["kit/media-index.json"][0] == files[INDEX][0], "control archive media indexes disagree")
    descriptor = json.loads(files[DESCRIPTOR][0], object_pairs_hook=T["unique"])
    bind_bootstrap(descriptor, files[KIT_INDEX][0], sum_pin(files[INDEX][0])["sha256"],
                   sum_pin(files[ENTRY][0]))
    return files


def seal(target, expected, executable, write):
    if target.exists():
        check_file(target, expected)
        require(bool(target.stat().st_mode & stat.S_IXUSR) == executable, "cached executable mode differs")
        return
    with tempfile.TemporaryDirectory(prefix=".bunker-control-", dir=target.parent) as tmp:
        stage = Path(tmp) / "file"
        with stage.open("xb") as stream:
            write(stream)
        check_file(stage, expected)
        stage.chmod(0o500 if executable else 0o400)
        os.link(stage, target)


def sum_pin(data):
    return {"size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def prepare(assets, medium, owner_dir=None, *, trusted_key=T["PRODUCT_KEY"]):
    release, envelope, release_sha = read_release(assets, trusted_key=trusted_key)
    medium = medium.absolute()
    safe_directory(medium.parent)
    require(not medium.is_symlink(), "unsafe staging medium")
    medium.mkdir(mode=0o700, exist_ok=True)
    safe_directory(medium)
    info = medium.stat()
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077, "staging medium must be private")
    lock = medium / ".bunker-1.2.lock"
    with os.fdopen(os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "wb") as fd:
        require(stat.S_ISREG(os.fstat(fd.fileno()).st_mode), "unsafe staging lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = medium / ".bunker-1.2-release"
        if marker.exists():
            with own_file(marker).open("rb") as stream:
                require(stream.read(65) == release_sha.encode(), "staging belongs to a different release")
        else:
            require(not any(item != lock for item in medium.iterdir()), "choose an empty private staging medium")
            with marker.open("xb") as f:
                f.write(release_sha.encode())
        with assets.open(CONTROL, MAX_CONTROL, release["control"]) as archive:
            files = load_control(archive, release["control"])
        for name, (data, executable) in files.items():
            seal(file_target(medium, name), sum_pin(data), executable, lambda stream: stream.write(data))
        media = T["bind_index"](envelope, medium / INDEX)
        require(set(media) == set(envelope["files"]) | set(release["owner_media"])
                and INDEX.removeprefix("media/") not in media, "public and owner media do not cover the signed index")
        owner = release["owner_media"]
        if owner:
            require(owner_dir is not None, "this signed release requires --owner-media for separately supplied files")
            owner_dir = safe_directory(owner_dir)
            require(not owner_dir.is_relative_to(medium) and not medium.is_relative_to(owner_dir),
                    "keep owner media and staging separate")
            for name in owner:
                pin(media[name], 1 << 50)
                check_file(owner_dir / name, media[name])
        for name, value in media.items():
            T["path_name"](name)
            pin(value, 1 << 50)
        remaining = sum(row["size_bytes"] for name, row in media.items() if not (medium / "media" / name).exists())
        require(shutil.disk_usage(medium).free >= remaining + (T["PART_BYTES"] if remaining else 0),
                f"insufficient staging space for {remaining} bytes of verified media")
        for name, row in media.items():
            target = file_target(medium, "media/" + name)
            executable = owner[name] if name in owner else envelope["files"][name]["executable"]
            if target.exists():
                seal(target, row, executable, None)
            elif name in owner:
                def copy_owner(output):
                    with own_file(owner_dir / name).open("rb") as source:
                        shutil.copyfileobj(source, output, T["BLOCK"])
                seal(target, row, executable, copy_owner)
            else:
                T["assemble_from"](envelope, name, target, assets.part)
        # Do not hand an extra, unmanifested file (or any symlink) to the installer.
        expected = set(files) | {"media/" + name for name in media} | {marker.name, lock.name}
        actual = set()
        for item in medium.rglob("*"):
            require(not item.is_symlink(), "unexpected staging symlink")
            if not item.is_dir():
                own_file(item)
                actual.add(item.relative_to(medium).as_posix())
        require(actual == expected, "unexpected file in the prepared medium")
    return own_file(medium / ENTRY)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("profile", choices=("basic", "full"))
    medium_args = parser.add_mutually_exclusive_group(required=True)
    medium_args.add_argument("--medium", type=Path, help="new private staging directory or a matching cache")
    medium_args.add_argument("--signed-medium", type=Path, help="existing signed local medium; no download or repack")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--assets", type=Path, help="offline asset directory")
    source.add_argument("--assets-url", help="HTTPS URL of the signed asset directory; default: download.aigrid.cc")
    parser.add_argument("--download-cache", type=Path, help="download all signed media before preparing the medium")
    parser.add_argument("--download-jobs", type=int, default=4, help="parallel downloads (1-8, default 4)")
    parser.add_argument("--owner-media", type=Path, help="separately supplied exact media tree")
    parser.add_argument("--content-variant", choices=MODELS, default="qwen-en")
    parser.add_argument("--state-root", type=Path, help="new installation directory; required unless preparing only")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare-only", action="store_true")
    mode.add_argument("--verify-only", action="store_true", help="run the stock offline profile checks without starting services")
    args = parser.parse_args()
    download_error = None
    try:
        require(sys.version_info >= (3, 9), "Python 3.9 or newer is required")
        require(os.geteuid() != 0 and (platform.system(), platform.machine()) == ("Darwin", "arm64"),
                "run as a non-root user on native Apple Silicon macOS")
        require(args.prepare_only != (args.state_root is not None), "choose --prepare-only or supply --state-root")
        require(args.signed_medium is None or not (args.assets or args.assets_url is not None
                                                   or args.download_cache
                                                   or args.owner_media or args.prepare_only),
                "--signed-medium cannot be combined with delivery or preparation options")
        require(args.download_cache is None or args.assets is None,
                "--download-cache and --assets cannot be combined")
        medium = (args.signed_medium or args.medium).absolute()
        if args.download_cache is not None:
            cache = args.download_cache.absolute()
            require(not cache.is_relative_to(medium) and not medium.is_relative_to(cache),
                    "keep the download cache and assembled medium separate")
        if args.state_root is not None:
            state = args.state_root.absolute()
            safe_directory(state.parent)
            require(not os.path.lexists(state) and not state.is_relative_to(medium) and not medium.is_relative_to(state),
                    "use a new state directory separate from the staging medium")
        if args.signed_medium is not None:
            entry = local_entry(safe_directory(medium))
        else:
            if args.download_cache is not None:
                downloader = runpy.run_path(str(Path(__file__).with_name("download-macos-1.2.py")))
                download_error = downloader["T"]["TransportError"]
                release, _ = downloader["download"](cache, base=args.assets_url or BASE,
                                                       jobs=args.download_jobs,
                                                       include_owner=args.owner_media is None)
                if args.owner_media is None:
                    args.owner_media = downloader["acquire_owner_media"](cache, release,
                                                                         jobs=args.download_jobs)
                args.assets = cache
                args.assets_url = None
            assets = Assets(safe_directory(args.assets) if args.assets else None, url=args.assets_url)
            entry = prepare(assets, medium, args.owner_media)
        if args.prepare_only:
            print("Signed macOS 1.2 medium verified and prepared; no services were started.")
            return 0
        state.mkdir(mode=0o700)
        command = ["/bin/sh", str(entry), args.profile, "--state-root", str(state)]
        if args.verify_only:
            command.append("--verify-only")
        if args.content_variant != "qwen-en":
            command += ["--content-variant", args.content_variant]
        os.execve(command[0], command, {"HOME": str(Path.home()), "LC_ALL": "C",
                                      "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"})
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
        safe = type(error) in (T["TransportError"], download_error)
        print(f"macOS 1.2 preparation refused: {error if safe else type(error).__name__}",
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
