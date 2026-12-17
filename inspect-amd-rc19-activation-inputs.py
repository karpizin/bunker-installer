#!/usr/bin/env python3
"""List exact archived service identities and logical expansion, without activation."""

import argparse
import hashlib
import json
from pathlib import Path
import tarfile


NATIVE = {"console", "vulkan-runtime", "module-coder"}
GEO_ENVELOPES = {"geo-world-low", "geo-world-z9", "geo-cities-z12",
                 "geo-world-names", "geo-road-ru-by-lt-lv-ee"}


def small(archive, name):
    member = archive.getmember(name)
    if not member.isfile() or not 0 < member.size <= 2 << 20:
        raise ValueError(f"invalid metadata member: {name}")
    with archive.extractfile(member) as stream:
        return stream.read()


def blob(digest):
    algorithm, value = digest.split(":")
    if algorithm != "sha256" or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("invalid OCI SHA-256 digest")
    return "blobs/sha256/" + value


def image_layout(archive):
    names = archive.getnames()
    if "manifest.json" in names:
        image, = json.loads(small(archive, "manifest.json"))
        return image["Config"], image["Layers"]
    index = json.loads(small(archive, "index.json"))
    descriptor, = index["manifests"]
    for _ in range(3):
        raw = small(archive, blob(descriptor["digest"]))
        if hashlib.sha256(raw).hexdigest() != descriptor["digest"][7:]:
            raise ValueError("OCI manifest differs from descriptor")
        manifest = json.loads(raw)
        if "config" in manifest:
            return blob(manifest["config"]["digest"]), [blob(row["digest"]) for row in manifest["layers"]]
        descriptor, = manifest["manifests"]
    raise ValueError("excessive nesting in OCI layout")


def image_info(archive, expected):
    config_path, layer_paths = image_layout(archive)
    raw = small(archive, config_path)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("archive config differs from the verified RC19 intake")
    config = json.loads(raw)
    if (config.get("os"), config.get("architecture")) != ("linux", "amd64"):
        raise ValueError("archive image is not Linux AMD64")
    settings = config["config"]
    layer_data = []
    for path in layer_paths:
        member = archive.getmember(path)
        if not member.isfile():
            raise ValueError(f"invalid image layer: {path}")
        with archive.extractfile(member) as stream, tarfile.open(fileobj=stream, mode="r|*") as layer:
            logical = sum(item.size for item in layer if item.isfile())
        layer_data.append({"carrier_bytes": member.size, "logical_file_bytes": logical})
    return {"oci_config_digest": expected, "user": settings.get("User", ""), "exposed_ports": settings.get("ExposedPorts", {}),
            "entrypoint": settings.get("Entrypoint"), "cmd": settings.get("Cmd"), "layers": layer_data}


def inspect(media, layout, readback):
    if layout["release"] != readback["release"] or layout["target"] != readback["target"]:
        raise ValueError("layout and readback are from different releases")
    result = {}
    for row in readback["rows"]:
        role = row["role"]
        if row["status"] != "matched":
            raise ValueError(f"unverified input: {role}")
        digest = row["oci_config_digest"]
        if not digest and role not in NATIVE | GEO_ENVELOPES:
            continue
        path = media / layout["assets"][role]
        if path.resolve(strict=True) != path or not path.is_relative_to(media) or path.stat().st_size != row["size_bytes"]:
            raise ValueError(f"staged archive differs from the inventory: {role}")
        with tarfile.open(path, "r:*") as archive:
            if digest:
                result[role] = image_info(archive, digest)
            else:
                result[role] = {"logical_file_bytes": sum(item.size for item in archive if item.isfile())}
    return {"release": layout["release"], "target": layout["target"], "archives": result,
            "runtime_peak_measured": False, "services_started": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("media", "staging-receipt", "input-readback"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.staging_receipt.open() as stream:
            layout = json.load(stream)
        with args.input_readback.open() as stream:
            readback = json.load(stream)
        print(json.dumps(inspect(args.media.resolve(strict=True), layout, readback), indent=2))
    except (OSError, ValueError, KeyError, tarfile.TarError) as err:
        parser.exit(2, f"Archived service inspection refused: {err}\n")


if __name__ == "__main__":
    main()
