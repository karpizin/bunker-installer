#!/usr/bin/env python3
"""Verify and prepare the local, signed AMD RC19 kit; never activate services."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import runpy
import stat
import subprocess
import tempfile


TRUST = runpy.run_path(str(Path(__file__).with_name("macos-media-transport.py")))
require, path_name, signed_json = TRUST["require"], TRUST["path_name"], TRUST["signed_json"]
HASH, PRODUCT_KEY = TRUST["HASH"], TRUST["PRODUCT_KEY"]
SCHEMA = "bunker.linux-amd395-offline-kit/v1"
ACTIVATION_SCHEMA = "bunker.linux-amd395-offline-kit/v2"
DRIVER_PROTOCOL = "bunker.amd395-activation-driver/v1"
DRIVER_ROLE = "amd-activation-driver"
DRIVER_PATH = "payload/amd395-rc19-activation-driver.py"
PLAN_ROLE = "amd-service-plan"
PLAN_PATH = "payload/amd395-rc19-services.json"
RELEASE = "v1.2.0-rc19"
TARGET = "linux/amd64"
HOST_CLASS = "amd-ryzen-ai-max-plus-395"
CORE = "81d76966eba539344ac85e8ec7dc6320ba78dc11"
SOURCE_LOCK = "1e6f9ae585ea816d7f6cc9e9579fcfd4450659625ac173fccca2c270957c4c59"
MANIFEST = "linux-amd395-rc19-kit.json"
SIGNATURE = "linux-amd395-rc19-kit.sig"
KEY = "bunker-product-release-2026.pem"
RECEIPT = "prepared-amd395-rc19.json"
TRUST_FILES = {MANIFEST: 4 << 20, SIGNATURE: 8192, KEY: 16384}
MODELS = frozenset(("gemma-4-e4b-it-q6-k", "gemma-4-31b-it-q6-k",
                    "qwen3.6-27b-ud-iq3-xxs-mtp", "qwen3.6-35b-a3b-mtp-ud-q5-k-m"))
BASE_REQUIRED = frozenset(("gateway", "console", "vulkan-runtime", "host-packages", "wiki-en",
                           "embeddings", "wiki-indexer", "kiwix", "qdrant", "whisper", "piper"))
BASE_ACTIVATION_DATA = frozenset(("embedding-model", "whisper-model", "voice-en-model", "voice-en-config",
                                  "voice-ru-model", "voice-ru-config", "wiki-en-snapshot"))
PROTOCOLIST_MODEL_FILES = {
    "protocolist-gigaam-weights": "gigaam/v3_e2e_rnnt.ckpt",
    "protocolist-gigaam-tokenizer": "gigaam/v3_e2e_rnnt_tokenizer.model",
    "protocolist-diarization-metadata": "pyannote/speaker-diarization-community-1/.protocolist-model.json",
    "protocolist-diarization-config": "pyannote/speaker-diarization-community-1/config.yaml",
    "protocolist-diarization-embedding": "pyannote/speaker-diarization-community-1/embedding/pytorch_model.bin",
    "protocolist-diarization-plda": "pyannote/speaker-diarization-community-1/plda/plda.npz",
    "protocolist-diarization-transform": "pyannote/speaker-diarization-community-1/plda/xvec_transform.npz",
    "protocolist-diarization-segmentation": "pyannote/speaker-diarization-community-1/segmentation/pytorch_model.bin",
    "protocolist-whisper-turbo-q5": "whisper/ggml-large-v3-turbo-q5_0.bin",
    "protocolist-whisper-turbo": "whisper/ggml-large-v3-turbo.bin",
    "protocolist-whisper-vad": "whisper/ggml-silero-v6.2.0.bin",
}
PROTOCOLIST_MODEL_PINS_SHA = "6374657f870baf6c8fd9cbaf13ba49f573ce58192d88d76be224521a3a4825c7"
N8N_UNUSABLE_CONFIG = "sha256:e1de6c0aeb6f43d4b997ba64da11b7657365000acff2951ef93b47a5281e50fc"
N8N_UNUSABLE_ARCHIVE = "c15c96588064c63216d5525cada1f8f46de9102c50ac2934346d115dd7cb4592"
FULL_ACTIVATION_DATA = frozenset(("wiki-multilingual-model", "wiki-apple-transport", "mediaman-apple-transport", "geo-public-trust",
                                  "full-module-registry", "openclaw-apple-transport", *PROTOCOLIST_MODEL_FILES))
FULL_REQUIRED = frozenset(("wiki-ru", "wiki-zh", "geo-world-low", "geo-world-z9", "geo-cities-z12",
                           "geo-world-names", "geo-ru-addresses", "geo-road-ru-by-lt-lv-ee",
                           "module-archivarius", "module-aura-home", "module-coder", "module-dataclerk",
                           "module-geo", "module-mcp-adapter", "module-media-library", "module-memory",
                           "module-n8n", "module-openclaw", "module-protocolist", "memory-runtime",
                           "coder-job", "aura-home-console", "n8n-engine", "pgvector", "valhalla"))
BLOCK = 1 << 20


@contextmanager
def regular_file(root, relative):
    parts = PurePosixPath(path_name(relative)).parts
    parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for component in parts[:-1]:
            child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "media asset is not a regular file")
            yield stream
    finally:
        os.close(parent)


def canonical_dir(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path and path.is_dir(), "expected a canonical directory")
    return path


def read_trust(media, reviewed_sha, *, key_fingerprint=PRODUCT_KEY):
    require(HASH.fullmatch(reviewed_sha), "expected the independently reviewed manifest SHA-256")
    files = {}
    for relative, limit in TRUST_FILES.items():
        with regular_file(media, relative) as stream:
            files[relative] = stream.read(limit + 1)
        require(0 < len(files[relative]) <= limit, "signed control file exceeds its limit")
    require(hashlib.sha256(files[MANIFEST]).hexdigest() == reviewed_sha, "manifest differs from reviewed SHA-256")
    with tempfile.TemporaryDirectory(prefix="bunker-amd-trust-") as temp:
        root = Path(temp).resolve()
        for relative, raw in files.items():
            (root / relative).write_bytes(raw)
        manifest = signed_json(root / MANIFEST, root / SIGNATURE, root / KEY, trusted_key=key_fingerprint)
    return validate(manifest), files


def protocolist_model_pins_sha(assets):
    pins = {name: {key: assets[role][key] for key in ("sha256", "size_bytes")}
            for role, name in PROTOCOLIST_MODEL_FILES.items()}
    return hashlib.sha256(json.dumps(pins, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def require_protocolist_model_roles(selected):
    missing = PROTOCOLIST_MODEL_FILES.keys() - selected
    require(not missing, "Full is missing locked Protocolist assets: " + ", ".join(sorted(missing)))


def require_protocolist_models(assets, selected):
    require_protocolist_model_roles(selected)
    require(protocolist_model_pins_sha(assets) == PROTOCOLIST_MODEL_PINS_SHA,
            "Protocolist model bytes differ from the signed Apple RC19 inventory")


def reject_unusable_n8n(asset):
    require(asset.get("sha256") != N8N_UNUSABLE_ARCHIVE and asset.get("oci_config_digest") != N8N_UNUSABLE_CONFIG,
            "n8n bridge is root-owned mode 0700 in this carrier; qualify and bind the repaired archive")


def validate(value):
    keys = {"schema", "release", "target", "host_class", "core_revision", "source_lock_sha256", "assets", "models", "profiles"}
    require(type(value) is dict, "invalid AMD kit envelope")
    activatable = value.get("schema") == ACTIVATION_SCHEMA
    require(set(value) == keys | ({"activation"} if activatable else set()),
            "invalid AMD kit envelope")
    require((value["schema"], value["release"], value["target"], value["host_class"], value["core_revision"],
             value["source_lock_sha256"]) == (ACTIVATION_SCHEMA if activatable else SCHEMA,
                                               RELEASE, TARGET, HOST_CLASS, CORE, SOURCE_LOCK),
            "not the frozen AMD RC19 source and target")
    assets, models, profiles = value["assets"], value["models"], value["profiles"]
    require(type(assets) is dict and type(models) is dict and set(models) == MODELS
            and type(profiles) is dict and set(profiles) == {"basic", "full"}, "invalid AMD profiles or model catalog")
    paths = []
    for row in assets.values():
        require(type(row) is dict and set(row) == {"path", "sha256", "size_bytes"} and type(row["sha256"]) is str
                and HASH.fullmatch(row["sha256"]) and type(row["size_bytes"]) is int and row["size_bytes"] > 0,
                "invalid signed asset")
        relative = path_name(row["path"])
        require(relative.startswith("payload/"), "asset must be inside payload/")
        paths.append(PurePosixPath(relative))
    path_set = set(paths)
    require(len(path_set) == len(paths) and not any(p in path_set for x in paths for p in x.parents),
            "duplicate or conflicting payload destination")

    def asset_set(items):
        require(type(items) is list and all(type(item) is str and item in assets for item in items)
                and len(set(items)) == len(items), "invalid, missing or duplicate asset ID")
        return set(items)

    per_model = [asset_set(models[name]) for name in sorted(models)]
    model_assets = set().union(*per_model)
    require(all(per_model) and len(model_assets) == sum(map(len, per_model)), "model asset selections overlap or are empty")
    baseline = BASE_REQUIRED | ((BASE_ACTIVATION_DATA | {DRIVER_ROLE, PLAN_ROLE}) if activatable else set())
    if activatable:
        reject_unusable_n8n(assets.get("module-n8n", {}))
        activation = value["activation"]
        require(type(activation) is dict and set(activation) == {"protocol", "profiles"}
                and activation["protocol"] == DRIVER_PROTOCOL and type(activation["profiles"]) is dict
                and set(activation["profiles"]) == {"basic", "full"}, "unsupported activation contract")
        require(assets.get(DRIVER_ROLE, {}).get("path") == DRIVER_PATH, "missing fixed AMD activation driver")
        require(assets.get(PLAN_ROLE, {}).get("path") == PLAN_PATH, "missing fixed AMD service plan")
        policy_fields = {"gateway_port", "console_port", "timeout_seconds"}
        for policy in activation["profiles"].values():
            require(type(policy) is dict and set(policy) - {"peak_bytes"} == policy_fields
                    and all(type(policy[name]) is int and 1024 <= policy[name] <= 65535
                            for name in ("gateway_port", "console_port"))
                    and policy["gateway_port"] != policy["console_port"]
                    and type(policy["timeout_seconds"]) is int and 1 <= policy["timeout_seconds"] <= 7200,
                    "invalid signed activation policy")
    selected = {}
    for scope, row in profiles.items():
        # Older descriptors can retain historical capacity metadata, but it does not gate writes.
        require(type(row) is dict and set(row) - {"prepare_peak_bytes", "min_free_after_bytes"} == {"assets"},
                "invalid signed profile selection")
        ids = asset_set(row["assets"])
        require(baseline <= ids and not ids & model_assets, "missing baseline asset or undeclared model selection")
        require(scope != "basic" or ids == baseline, "Full or undeclared component in Basic")
        require(scope != "full" or FULL_REQUIRED <= ids, "Full is incomplete")
        if activatable and scope == "full":
            require_protocolist_models(assets, ids)
            require(FULL_ACTIVATION_DATA <= ids,
                    "Full is missing signed Wiki/Media Library inputs, Geo trust or the stock module registry")
        selected[scope] = ids
    require(set(assets) == selected["full"] | model_assets, "unaccounted payload asset")
    return value


def selection(manifest, scope, model):
    ids = set(manifest["profiles"][scope]["assets"])
    if scope == "full":
        for files in manifest["models"].values():
            ids.update(files)
    else:
        ids.update(manifest["models"][model])
    return [manifest["assets"][item] for item in sorted(ids)]


def verify_asset(media, row, destination=None):
    digest = hashlib.sha256()
    remaining = row["size_bytes"]
    with regular_file(media, row["path"]) as source:
        before = os.fstat(source.fileno())
        require(before.st_size == remaining, f"payload size differs: {row['path']}")
        while remaining:
            block = source.read(min(BLOCK, remaining))
            require(block, f"payload truncated: {row['path']}")
            remaining -= len(block)
            digest.update(block)
            if destination is not None:
                destination.write(block)
        require(not source.read(1) and digest.hexdigest() == row["sha256"], f"payload SHA-256 differs: {row['path']}")
        after = os.fstat(source.fileno())
        require((before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                f"payload changed while verifying: {row['path']}")


def link_verified_payload(source, source_path, destination, destination_path, pin):
    """Share an owned, verified input inode without changing its permissions."""
    with regular_file(source, source_path) as stream:
        original = os.fstat(stream.fileno())
        require(original.st_uid == os.geteuid(), f"hardlink source has a different owner: {source_path}")
        require(original.st_dev == destination.stat().st_dev, f"hardlink needs the same filesystem: {source_path}")
        target = destination / destination_path
        os.link(source / source_path, target, follow_symlinks=False)
        linked = target.lstat()
        require(stat.S_ISREG(linked.st_mode) and os.path.samestat(original, linked),
                f"hardlink source changed during staging: {source_path}")
        verify_asset(destination, dict(pin, path=destination_path))
        with regular_file(source, source_path) as current:
            require(os.path.samestat(original, os.fstat(current.fileno()))
                    and os.path.samestat(original, target.lstat()),
                    f"hardlink source or target changed during staging: {source_path}")
    sync_directory(target.parent)


def check_host():
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "prepare requires Linux AMD64")
    require(any("AMD RYZEN AI MAX+ 395" in line.upper() for line in Path("/proc/cpuinfo").read_text().splitlines()
                if line.startswith("model name")), "prepare requires Ryzen AI Max+ 395")


def checked_replay(state, files, receipt, rows):
    canonical_dir(state)
    info = state.stat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "prepared state must be private")
    expected = {**files, RECEIPT: receipt}
    selected = {row["path"] for row in rows}
    observed = set()
    for path in state.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path.is_file()), "unexpected prepared state entry")
        if path.is_file():
            observed.add(path.relative_to(state).as_posix())
    require(observed == selected | set(expected), "prepared state is incomplete or contains unselected files")
    for name, raw in expected.items():
        with regular_file(state, name) as stream:
            require(stream.read(len(raw) + 1) == raw, "prepared selection differs")
    for row in rows:
        verify_asset(state, row)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def prepare(media, state, files, verify, rows, *, copy_from_media=False):
    check_host()
    state = state.absolute()
    parent = canonical_dir(state.parent)
    info = parent.stat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o022, "state parent must be owned and protected")
    require(not state.is_relative_to(media) and not state.is_symlink(), "state must be outside signed media")
    if state.exists():
        checked_replay(state, files, verify, rows)
        return
    cross_device = set()
    for row in rows:
        with regular_file(media, row["path"]) as stream:
            original = os.fstat(stream.fileno())
            if original.st_dev != info.st_dev:
                require(copy_from_media, "cross-filesystem preparation requires --copy-from-media")
                cross_device.add(row["path"])
            else:
                media_info = media.stat()
                require(original.st_uid == os.geteuid() and media_info.st_uid == os.geteuid()
                        and not media_info.st_mode & 0o022,
                        f"same-filesystem input must be owner-controlled: {row['path']}")
    state.mkdir(mode=0o700)
    for row in rows:
        target = state / row["path"]
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if row["path"] not in cross_device:
            link_verified_payload(media, row["path"], state, row["path"], row)
        else:
            with target.open("xb") as output:
                verify_asset(media, row, output)
                output.flush()
                os.fsync(output.fileno())
    for name, raw in files.items():
        with (state / name).open("xb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
    for directory, _, _ in os.walk(state, topdown=False):
        sync_directory(directory)
    fd, pending = tempfile.mkstemp(prefix=".prepared-", dir=state)
    with os.fdopen(fd, "wb") as output:
        output.write(verify)
        output.flush()
        os.fsync(output.fileno())
    os.replace(pending, state / RECEIPT)
    sync_directory(state)
    sync_directory(parent)


def preparation_result(reviewed_sha, scope, model, rows, prepared):
    return {"release": RELEASE, "target": TARGET, "scope": scope, "model": model,
            "manifest_sha256": reviewed_sha, "source_lock_sha256": SOURCE_LOCK,
            "verified_asset_count": len(rows), "verified_bytes": sum(row["size_bytes"] for row in rows),
            "prepared": prepared, "activated": False}


def run(action, media, reviewed_sha, scope, model, state=None, *, key_fingerprint=PRODUCT_KEY,
        copy_from_media=False):
    media = canonical_dir(media)
    manifest, files = read_trust(media, reviewed_sha, key_fingerprint=key_fingerprint)
    rows = selection(manifest, scope, model)
    for row in rows:
        verify_asset(media, row)
    result = preparation_result(reviewed_sha, scope, model, rows, action == "prepare")
    if action == "prepare":
        require(state is not None, "prepare requires a new state directory")
        prepare(media, state, files, TRUST["canonical"](result), rows, copy_from_media=copy_from_media)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("verify", "prepare"))
    parser.add_argument("--media-root", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--scope", required=True, choices=("basic", "full"))
    parser.add_argument("--model", required=True, choices=sorted(MODELS))
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument("--copy-from-media", action="store_true",
                        help="Explicitly allow copying from a different filesystem; local inputs are always linked")
    args = parser.parse_args()
    if (args.action == "prepare") != (args.state_dir is not None):
        parser.error("--state-dir is required only for prepare")
    if args.copy_from_media and args.action != "prepare":
        parser.error("--copy-from-media is only valid for prepare")
    try:
        print(json.dumps(run(args.action, args.media_root, args.manifest_sha256, args.scope, args.model,
                             args.state_dir, copy_from_media=args.copy_from_media), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        parser.exit(2, f"AMD RC19 installation refused: {err}\n")


if __name__ == "__main__":
    main()
