#!/usr/bin/env python3
"""Verify a signed transport envelope and assemble byte-exact Mac media files."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile


PRODUCT_KEY = "1e7ad26b66b4f5eab9e60f9ae630b3f57f59fd19fe8c33dfadf3282b4127ae5b"
SCHEMA = "bunker.macos-public-media-transport/v1"
PART_BYTES = 1 << 30
BLOCK = 1 << 20
HASH = re.compile(r"[0-9a-f]{64}")
FILENAME = re.compile(r"[A-Za-z0-9_.+@()\[\]-]+")


class TransportError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise TransportError(message)


def path_name(value):
    require(type(value) is str and value and not value.startswith("/") and len(value) <= 1024,
            "invalid media path")
    path = PurePosixPath(value)
    require(path.as_posix() == value and all(piece not in {".", ".."} and FILENAME.fullmatch(piece)
                                             for piece in path.parts), "unsafe media path")
    return value


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate manifest key")
    return obj


def own_file(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path and stat.S_ISREG(path.lstat().st_mode),
            "expected a regular file without symlinks")
    return path


def asset_name(relative, number):
    identity = hashlib.sha256(path_name(relative).encode()).hexdigest()
    return f"bunker-1.2.0-mac-{identity}.part{number:04d}"


def describe(source, relative, expected, *, part_bytes=PART_BYTES):
    """Read once, hash each part and the whole file, without storing chunks."""
    path_name(relative)
    require(1 <= part_bytes <= PART_BYTES and type(expected["size_bytes"]) is int and expected["size_bytes"] > 0
            and HASH.fullmatch(expected["sha256"]), "invalid source size or digest")
    source = own_file(source)
    st = source.stat()
    require(st.st_size == expected["size_bytes"], "source size differs")
    whole = hashlib.sha256()
    offset, number, parts = 0, 1, []
    with source.open("rb") as stream:
        while offset < st.st_size:
            size = min(part_bytes, st.st_size - offset)
            digest, left = hashlib.sha256(), size
            while left:
                block = stream.read(min(BLOCK, left))
                require(block, "source truncated")
                digest.update(block)
                whole.update(block)
                left -= len(block)
            parts.append({"name": asset_name(relative, number), "size_bytes": size, "sha256": digest.hexdigest()})
            offset += size
            number += 1
        require(not stream.read(1) and whole.hexdigest() == expected["sha256"], "original media SHA-256 differs")
    return {**expected, "executable": bool(st.st_mode & stat.S_IXUSR), "parts": parts}


def validate(manifest):
    require(type(manifest) is dict and set(manifest) == {"schema", "release", "target", "media_index_sha256", "files"}
            and (manifest["schema"], manifest["release"], manifest["target"]) == (SCHEMA, "v1.2.0", "darwin/arm64")
            and type(manifest["media_index_sha256"]) is str and HASH.fullmatch(manifest["media_index_sha256"]),
            "unsupported signed transport envelope")
    files, total_parts, names = manifest["files"], 0, set()
    require(type(files) is dict, "invalid transport file list")
    for relative, row in files.items():
        path_name(relative)
        require(type(row) is dict and set(row) == {"sha256", "size_bytes", "executable", "parts"}
                and type(row["sha256"]) is str and HASH.fullmatch(row["sha256"])
                and type(row["size_bytes"]) is int and row["size_bytes"] > 0 and type(row["executable"]) is bool
                and type(row["parts"]) is list and row["parts"], "invalid transport file row")
        total_size = 0
        for number, part in enumerate(row["parts"], 1):
            require(type(part) is dict and set(part) == {"name", "size_bytes", "sha256"}
                    and part["name"] == asset_name(relative, number) and part["name"] not in names
                    and type(part["size_bytes"]) is int and 0 < part["size_bytes"] <= PART_BYTES
                    and type(part["sha256"]) is str and HASH.fullmatch(part["sha256"]),
                    "invalid or reordered transport part")
            names.add(part["name"])
            total_size += part["size_bytes"]
        require(total_size == row["size_bytes"], "part lengths do not sum to the signed file length")
        total_parts += len(row["parts"])
        require(total_parts <= 996, "transport leaves no space for release metadata assets")
    return manifest


def signed_json(manifest, signature, public_key, *, trusted_key=PRODUCT_KEY):
    """Read JSON only after verifying the exact bytes with the product key."""
    limits = ((manifest, 4 << 20), (signature, 8192), (public_key, 16384))
    with tempfile.TemporaryDirectory(prefix="bunker-transport-proof-") as temp:
        proof = Path(temp)
        for i, (source, limit) in enumerate(limits):
            with own_file(source).open("rb") as stream:
                payload = stream.read(limit + 1)
            require(0 < len(payload) <= limit, "transport trust file exceeds bounds")
            (proof / str(i)).write_bytes(payload)
        key = subprocess.run(["/usr/bin/openssl", "pkey", "-pubin", "-in", str(proof / "2"), "-outform", "DER"],
                             capture_output=True, check=True, timeout=15).stdout
        require(hashlib.sha256(key).hexdigest() == trusted_key, "unexpected product signing key")
        subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-verify", str(proof / "2"), "-signature", str(proof / "1"),
                        str(proof / "0")], check=True, capture_output=True, timeout=15)
        return json.loads((proof / "0").read_bytes(), object_pairs_hook=unique)


def authenticated(manifest, signature, public_key, *, trusted_key=PRODUCT_KEY):
    return validate(signed_json(manifest, signature, public_key, trusted_key=trusted_key))


def bind_index(manifest, index):
    with own_file(index).open("rb") as stream:
        raw = stream.read((4 << 20) + 1)
    require(len(raw) <= 4 << 20 and hashlib.sha256(raw).hexdigest() == manifest["media_index_sha256"],
            "media index does not match the signed transport envelope")
    media = json.loads(raw, object_pairs_hook=unique)["files"]
    require(all(name in media and all(row[key] == media[name][key] for key in ("sha256", "size_bytes"))
                for name, row in manifest["files"].items()), "transport file differs from the media index")
    return media


def assemble(manifest, relative, parts, destination):
    parts = parts.absolute()
    require(parts.resolve(strict=True) == parts and parts.is_dir(), "unsafe parts directory")

    @contextmanager
    def source(part):
        with own_file(parts / part["name"]).open("rb") as stream:
            yield stream

    return assemble_from(manifest, relative, destination, source)


def assemble_from(manifest, relative, destination, source):
    # The caller completes signature verification before opening the parts.
    row = manifest["files"].get(path_name(relative))
    require(row is not None, "file is not in the signed transport envelope")
    destination = destination.absolute()
    parent = destination.parent
    require(parent.resolve(strict=True) == parent and parent.is_dir() and not os.path.lexists(destination),
            "unsafe or existing destination")
    whole = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix=".bunker-assemble-", dir=parent) as temp:
        staged = Path(temp) / "media"
        with staged.open("xb") as output:
            for part in row["parts"]:
                digest = hashlib.sha256()
                with source(part) as stream:
                    left = part["size_bytes"]
                    while left:
                        block = stream.read(min(BLOCK, left))
                        require(block, "part truncated")
                        digest.update(block)
                        whole.update(block)
                        output.write(block)
                        left -= len(block)
                    require(not stream.read(1) and digest.hexdigest() == part["sha256"], "part SHA-256 differs")
            require(output.tell() == row["size_bytes"] and whole.hexdigest() == row["sha256"],
                    "reconstructed file differs from the signed medium")
            output.flush()
            os.fsync(output.fileno())
        staged.chmod(0o500 if row["executable"] else 0o400)
        os.link(staged, destination)
    return {"path": relative, "size_bytes": row["size_bytes"], "sha256": whole.hexdigest()}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("manifest", "signature", "public-key", "media-index", "parts", "destination"):
        cli.add_argument("--" + name, required=True, type=Path)
    cli.add_argument("--media-path", required=True)
    args = cli.parse_args()
    try:
        verified = authenticated(args.manifest, args.signature, args.public_key)
        bind_index(verified, args.media_index)
        print(json.dumps(assemble(verified, args.media_path, args.parts, args.destination)))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Media assembly refused: {error if type(error) is TransportError else type(error).__name__}",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
