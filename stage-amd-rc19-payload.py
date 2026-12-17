#!/usr/bin/env python3
"""Stage verified RC19 inputs in private, unsigned release media."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import stat


HERE = Path(__file__).parent
INSTALL = runpy.run_path(str(HERE / "install-amd-rc19.py"))
INTAKE = runpy.run_path(str(HERE / "verify-rc19-amd64-intake.py"))
require = INSTALL["require"]


def existing_payload(media, previous, pins, layout):
    if previous is None:
        require(not any(media.iterdir()), "expected an empty private media directory")
        return set()
    require(previous.get("release") == INSTALL["RELEASE"] and previous.get("target") == INSTALL["TARGET"]
            and previous.get("signed") is False and previous.get("service_plan_present") is False,
            "only a previous unsigned payload receipt can be extended")
    assets = previous["assets"]
    require(type(assets) is dict and assets and all(layout.get(role) == path for role, path in assets.items())
            and previous["payload_bytes"] == sum(pins[role]["size_bytes"] for role in assets),
            "previous staging receipt does not match the retained payload")
    expected = set(assets.values())
    parents = {str(parent) for path in expected for parent in PurePosixPath(path).parents} - {"."}
    seen = set()
    for parent, directories, files in os.walk(media):
        directory = Path(parent)
        for name in directories:
            path = directory / name
            require(not path.is_symlink() and path.relative_to(media).as_posix() in parents,
                    "unexpected directory or symbolic link in unsigned media")
        for name in files:
            path = directory / name
            relative = path.relative_to(media).as_posix()
            require(relative in expected and path.is_file() and not path.is_symlink(),
                    "unexpected file in unsigned media; do not extend a sealed or partial bundle")
            seen.add(relative)
    require(seen == expected, "previous staging payload is incomplete")
    for role, path in assets.items():
        require((media / path).stat().st_size == pins[role]["size_bytes"],
                f"retained payload size differs: {role}")
    return set(assets)


def verified_payload(bindings, readback):
    require(readback["schema"] == "bunker.amd395-rc19-input-readback/v1"
            and readback["release"] == INSTALL["RELEASE"] and readback["target"] == INSTALL["TARGET"],
            "expected the pinned AMD RC19 input readback")
    rows = {row["role"]: row for row in readback["rows"]}
    wanted = {row["role"]: row for row in bindings}
    require(len(rows) == len(readback["rows"]) and len(wanted) == len(bindings) and rows.keys() == wanted.keys(),
            "readback coverage differs from bindings")
    INSTALL["require_protocolist_models"](wanted, wanted.keys())
    INSTALL["reject_unusable_n8n"](wanted.get("module-n8n", {}))
    basic = INSTALL["BASE_REQUIRED"] | INSTALL["BASE_ACTIVATION_DATA"] | {"model-gemma-4-e4b-it-q6-k"}
    require(basic | INSTALL["FULL_REQUIRED"] | INSTALL["FULL_ACTIVATION_DATA"]
            | {"model-" + name for name in INSTALL["MODELS"]} <= wanted.keys(),
            "readback is missing a required product asset")
    require(sum(row["source"].endswith(".zim") for row in wanted.values()) == 9, "incomplete Basic and Full Wiki inventory")
    for role, pin in wanted.items():
        row = rows[role]
        require(all(row.get(key) == value for key, value in pin.items())
                and row.get("status") == "matched" and row.get("observed_sha256") == pin["sha256"],
                f"unverified input: {role}")
    return wanted, {role: f"payload/{role}/{PurePosixPath(pin['source']).name}" for role, pin in wanted.items()}


def link_payload(source, media, relative, pin):
    with INSTALL["regular_file"](source, pin["source"]) as stream:
        original = os.fstat(stream.fileno())
        require(original.st_uid == os.geteuid(), f"hardlink source has a different owner: {pin['role']}")
        require(original.st_dev == media.stat().st_dev, f"hardlink needs the same filesystem: {pin['role']}")
        target = media / relative
        os.link(source / pin["source"], target, follow_symlinks=False)
        linked = target.lstat()
        require(stat.S_ISREG(linked.st_mode) and os.path.samestat(original, linked),
                f"hardlink source changed during staging: {pin['role']}")
        INSTALL["verify_asset"](media, dict(pin, path=relative))
        require(os.path.samestat(original, target.lstat()), f"hardlink target changed during staging: {pin['role']}")
    INSTALL["sync_directory"](target.parent)


def stage(source, media, bindings, readback, previous=None, *, hardlink=False):
    source, media = (INSTALL["canonical_dir"](path) for path in (source, media))
    require(not source.is_relative_to(media), "input root must not be inside the media")
    require(media.stat().st_uid == os.geteuid() and stat.S_IMODE(media.stat().st_mode) == 0o700,
            "expected a private media directory")
    require(not hardlink or previous is None, "hardlink staging requires a fresh unsigned media directory")
    wanted, layout = verified_payload(bindings, readback)
    retained = existing_payload(media, previous, wanted, layout)
    medium_bytes = sum(row["size_bytes"] for row in wanted.values())

    for role, pin in wanted.items():
        if role in retained:
            continue
        target = media / layout[role]
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if hardlink:
            link_payload(source, media, layout[role], pin)
        else:
            with target.open("xb") as output:
                INSTALL["verify_asset"](source, dict(pin, path=pin["source"]), output)
                output.flush()
                os.fsync(output.fileno())
        print(f"staged {role} {pin['size_bytes']}", flush=True)
    return {"release": INSTALL["RELEASE"], "target": INSTALL["TARGET"], "signed": False,
            "service_plan_present": False, "assets": layout, "payload_bytes": medium_bytes,
            "staging_mode": "hardlink" if hardlink else "copy"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "media", "bindings", "readback", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--previous-receipt", type=Path, help="Extend a retained unsigned payload, without replacing files")
    parser.add_argument("--hardlink-payload", action="store_true", help="Link owned inputs on the same filesystem; never copy")
    args = parser.parse_args()
    try:
        require(args.receipt.is_absolute() and not os.path.lexists(args.receipt)
                and not args.receipt.is_relative_to(args.media), "use a new receipt outside the unsigned media")
        with args.bindings.open() as stream:
            bindings = list(INTAKE["parse_bindings"](stream))
        with args.readback.open() as stream:
            readback = json.load(stream, object_pairs_hook=INSTALL["TRUST"]["unique"])
        previous = None
        if args.previous_receipt is not None:
            with args.previous_receipt.open() as stream:
                previous = json.load(stream, object_pairs_hook=INSTALL["TRUST"]["unique"])
        receipt = stage(args.source, args.media, bindings, readback, previous, hardlink=args.hardlink_payload)
        with args.receipt.open("x") as stream:
            json.dump(receipt, stream, indent=2)
            stream.write("\n")
    except (OSError, KeyError, TypeError, ValueError) as err:
        parser.exit(2, f"Unsigned staging refused: {err}\n")


if __name__ == "__main__":
    main()
