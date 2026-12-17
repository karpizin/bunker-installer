#!/usr/bin/env python3
"""Prepare the exact RC19 Coder source and AMD64 wheelhouse, without signing."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tarfile
import tomllib
from urllib.parse import urlsplit


REVISION = "3914de860aa787d2435d7397a5dd00945c2033a6"
ARM_PACKAGE_SHA = "d9ed4eaae040b09ff237a3ecddd8e7118a9fc46f88bfdad771ba81998a1f3cab"
PREFIX = "bunker-module-coder/"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def distribution(filename):
    name, version = filename[:-4].rsplit("-", 3)[0].split("-", 1)
    return re.sub(r"[-_.]+", "-", name.lower()), version


def amd_wheel(lock, arm_name, python_minor=12):
    name, version = distribution(arm_name)
    candidates = []
    for package in lock["package"]:
        if (package["name"], package["version"]) != (name, version):
            continue
        for wheel in package.get("wheels", []):
            url = urlsplit(wheel["url"])
            filename = url.path.rsplit("/", 1)[-1]
            if not filename.endswith(".whl"):
                continue
            _, python, abi, platform = filename[:-4].rsplit("-", 3)
            compatible = (python == abi == f"cp3{python_minor}" or abi == "abi3"
                          and python in {f"cp3{minor}" for minor in range(9, python_minor + 1)})
            if compatible and "manylinux" in platform and "x86_64" in platform:
                require(url.scheme == "https" and url.netloc == "files.pythonhosted.org"
                        and not url.query and not url.fragment, "expected the pinned Python package host")
                require(re.fullmatch(r"sha256:[0-9a-f]{64}", wheel["hash"])
                        and type(wheel["size"]) is int and 0 < wheel["size"] <= 128 << 20, "invalid Coder wheel pin")
                candidates.append((filename, wheel))
    require(len(candidates) == 1, f"expected one CPython 3.{python_minor} AMD64 wheel for {name}=={version}")
    return candidates[0]


def stage(arm, source, output, packager, native_wheelhouse=None, python_minor=12):
    require(output.resolve(strict=True) == output and output.is_dir(), "expected a canonical output directory")
    require(sha(arm) == ARM_PACKAGE_SHA, "source is not the frozen RC19 Coder package")
    packager["validate_archive"](arm, require_offline=True)
    wheelhouse = output / "offline-wheels"
    wheelhouse.mkdir()
    rows = []
    with tarfile.open(arm, "r:gz") as archive:
        lock = tomllib.loads(archive.extractfile(PREFIX + "uv.lock").read().decode())
        for member in archive:
            if not member.isfile() or not member.name.startswith(PREFIX + "offline-wheels/") or not member.name.endswith(".whl"):
                continue
            filename = member.name.rsplit("/", 1)[-1]
            if filename.endswith("-none-any.whl"):
                with archive.extractfile(member) as stream, (wheelhouse / filename).open("xb") as file:
                    shutil.copyfileobj(stream, file)
                origin = "unchanged RC19 portable wheel"
            else:
                require("aarch64" in filename, "unexpected native wheel in the frozen Mac carrier")
                filename, pin = amd_wheel(lock, filename, python_minor)
                path = wheelhouse / filename
                require(not path.exists(), "AMD64 wheel destination already exists")
                if native_wheelhouse is not None:
                    cached = native_wheelhouse / filename
                    require(cached.is_file() and not cached.is_symlink() and cached.stat().st_size == pin["size"]
                            and sha(cached) == pin["hash"][7:], f"cached AMD64 wheel differs: {filename}")
                    shutil.copyfile(cached, path)
                else:
                    subprocess.run([
                        "curl", "--fail", "--silent", "--show-error", "--proto", "=https",
                        "--connect-timeout", "6", "--max-time", "90", "--max-filesize", str(pin["size"]),
                        "--output", str(path), pin["url"],
                    ], check=True)
                require(path.stat().st_size == pin["size"] and sha(path) == pin["hash"][7:],
                        f"AMD64 wheel differs from the frozen source lock: {filename}")
                origin = pin["url"]
            rows.append({"wheel": filename, "sha256": sha(wheelhouse / filename), "source": origin})
    require(rows, "the validated Coder package had no wheels")
    python_suffix = "" if python_minor == 12 else f"-cp3{python_minor}"
    payload = output / f"bunker-coder-0.4.6-linux-amd64{python_suffix}-unsigned.tar.gz"
    with payload.open("xb") as stream:
        subprocess.run(["git", "-C", str(source), "archive", "--format=tar.gz",
                        "--prefix=" + PREFIX, REVISION], stdout=stream, check=True)
    packager["validate_archive"](payload)
    packager["append_wheelhouse"](payload, wheelhouse)
    packager["validate_archive"](payload, require_offline=True)
    return {"role": "coder-native-package", "target": "linux/amd64", "python": f"3.{python_minor}",
            "revision": REVISION, "frozen_arm_package_sha256": ARM_PACKAGE_SHA,
            "archive": payload.name, "archive_sha256": sha(payload), "bytes": payload.stat().st_size,
            "wheels": rows, "signed": False, "installed_full": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("arm-package", "source", "output", "ops-packager"):
        parser.add_argument("--" + arg, required=True, type=Path)
    parser.add_argument("--native-wheelhouse", type=Path)
    parser.add_argument("--python-minor", type=int, choices=(12, 14), default=12)
    args = parser.parse_args()
    try:
        result = stage(args.arm_package, args.source, args.output, runpy.run_path(str(args.ops_packager)),
                       args.native_wheelhouse, args.python_minor)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        parser.exit(2, f"AMD64 Coder package refused: {err}\n")


if __name__ == "__main__":
    main()
