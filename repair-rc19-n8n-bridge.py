#!/usr/bin/env python3
"""Derive and qualify the exact RC19 AMD n8n mode repair offline."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "check-rc19-n8n-pair-wiring.py"))
ARCHIVE = runpy.run_path(str(HERE / "inspect-amd-rc19-activation-inputs.py"))
D, I = P["D"], P["I"]
require = D["require"]
RECIPE = HERE / "packaging" / "go-sidecar-amd64-mode-repair.Containerfile"
RECIPE_SHA = "ad3062f9549df10feb6046a9b323471cbb653a39b3c373ac2828df5210ebf4b0"
PARENT_BYTES = 12_972_032
PARENT_TAG = "localhost/bunker-rc19-n8n-parent:offline"
REPAIR_TAG = "localhost/bunker-rc19-n8n-repaired:offline"
BRIDGE_ENTRY = "/usr/local/bin/n8n-bridge"
BRIDGE_SOURCE = "e419f5baa641be2e7f4abb6bb3e1267bbee1084a"
BRIDGE_BINARY_SHA = "7776cce11628e651dd3eab931c8b018920bee122a2ae921490038f338c3dc269"
ENGINE_PIN = {"sha256": "f51c225ccd1f02fe5c07c2a4386fe5ca04d9ee66ecbf5ccfc6b99d2e5b5af81e",
              "oci_config_digest": "sha256:a2e51a9b96070acec18d378c04fa1a6711213b77f2b9e1f62fa0253e63c04462"}


def archive_config(path):
    with tarfile.open(path, "r:") as archive:
        config, _ = ARCHIVE["image_layout"](archive)
        raw = ARCHIVE["small"](archive, config)
    return "sha256:" + hashlib.sha256(raw).hexdigest(), json.loads(raw)


def verify_config(config):
    require((config["os"], config["architecture"]) == ("linux", "amd64"), "not the Linux AMD64 n8n bridge")
    runtime = config["config"]
    require(runtime.get("User") == "module" and runtime.get("Entrypoint") == [BRIDGE_ENTRY]
            and not runtime.get("Cmd") and runtime.get("WorkingDir") == "/"
            and runtime["Labels"].get("org.opencontainers.image.revision") == BRIDGE_SOURCE,
            "n8n bridge package command, user or source revision changed")


def verify_derivative(parent, child):
    verify_config(child)
    for key in ("Env", "Labels", "ExposedPorts", "Volumes", "Healthcheck", "StopSignal"):
        old, new = parent["config"].get(key), child["config"].get(key)
        if key == "Labels":
            # Buildah may add producer metadata; the original labels cannot change.
            require(all(new.get(label) == value for label, value in old.items()), "n8n source labels changed")
        else:
            require(old == new, f"n8n bridge image config changed: {key}")
    old, new = parent["rootfs"]["diff_ids"], child["rootfs"]["diff_ids"]
    require(len(new) == len(old) + 1 and new[:-1] == old, "repair did not retain the exact parent layers")


def write_receipt(path, receipt):
    with path.open("x", encoding="ascii") as output:
        json.dump(receipt, output, sort_keys=True, indent=2)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def repair(driver, parent, parent_config):
    for folder in ("logs", "context"):
        (driver.root / folder).mkdir(mode=0o700)
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip()
    require(rootless == "true", "expected the private rootless build store")
    context = driver.root / "context"
    recipe = RECIPE.read_bytes()
    require(hashlib.sha256(recipe).hexdigest() == RECIPE_SHA, "mode repair recipe differs from the reviewed version")
    (context / "Containerfile").write_bytes(recipe)
    driver.load_service_image("n8n-original", parent, I["N8N_UNUSABLE_CONFIG"])
    driver.engine("tag", I["N8N_UNUSABLE_CONFIG"], PARENT_TAG)
    with (driver.root / "logs/build.log").open("xb") as log:
        driver.engine("build", "--pull=never", "--network=none", "--http-proxy=false", "--no-cache",
                      "--build-arg", "RC19_MODULE_PARENT=" + PARENT_TAG, "--build-arg", "RC19_MODULE=n8n",
                      "--tag", REPAIR_TAG, "--file", str(context / "Containerfile"), str(context), log=log)
    # Do not run the bridge as part of this check; only inspect its mode and bytes under the installed UID.
    verified = driver.engine("run", "--rm", "--pull=never", "--network=none", "--read-only",
                             "--cap-drop=ALL", "--security-opt=no-new-privileges",
                             "--userns=keep-id:uid=10001,gid=10001", "--user=10001:10001",
                             "--entrypoint", "/bin/sh", REPAIR_TAG, "-ec",
                             'test "$(id -u):$(id -g)" = 10001:10001; '
                             'test "$(stat -c %u:%g:%a "$1")" = 0:0:555; test -x "$1"; sha256sum "$1"',
                             "probe", BRIDGE_ENTRY).stdout.split()
    require(verified == [BRIDGE_BINARY_SHA, BRIDGE_ENTRY], "repaired bridge executable bytes differ")
    archive = driver.root / "n8n-bridge-rc19-linux-amd64-repaired.oci.tar"
    with (driver.root / "logs/save.log").open("xb") as log:
        driver.engine("save", "--format", "oci-archive", "--output", str(archive), REPAIR_TAG, log=log)
    digest, config = archive_config(archive)
    verify_derivative(parent_config, config)
    local_image = driver.engine("image", "inspect", "--format", "{{.Id}}", REPAIR_TAG).stdout.strip()
    require(local_image.removeprefix("sha256:") == digest.removeprefix("sha256:"), "exported bridge config differs from the built image")
    hasher = hashlib.sha256()
    with archive.open("rb") as source:
        for block in iter(lambda: source.read(I["BLOCK"]), b""):
            hasher.update(block)
    pin = {"sha256": hasher.hexdigest(), "oci_config_digest": digest}
    I["reject_unusable_n8n"](pin)
    write_receipt(driver.root / "repair-receipt.json", pin | {"archive": str(archive), "size_bytes": archive.stat().st_size,
                  "parent_sha256": I["N8N_UNUSABLE_ARCHIVE"], "parent_config": I["N8N_UNUSABLE_CONFIG"],
                  "source_revision": BRIDGE_SOURCE, "binary_sha256": BRIDGE_BINARY_SHA, "installed": False})
    return archive, pin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("parent", "media", "input-readback", "work-parent"):
        parser.add_argument("--" + flag, required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        I["check_host"]()
        network = D["namespace"]()
        home, media, work_parent = Path.home().resolve(), I["canonical_dir"](args.media), I["canonical_dir"](args.work_parent)
        state = work_parent.stat()
        require(state.st_uid == os.geteuid() and not state.st_mode & 0o022 and work_parent.is_relative_to(home)
                and not work_parent.is_relative_to(media), "expected a separate private build parent under AMD home")
        parent = args.parent
        require(parent.is_absolute() and parent.resolve(strict=True) == parent and parent.stat().st_uid == os.geteuid(),
                "expected an owned, canonical parent archive")
        I["verify_asset"](parent.parent, {"path": parent.name, "sha256": I["N8N_UNUSABLE_ARCHIVE"], "size_bytes": PARENT_BYTES})
        parent_sha, parent_config = archive_config(parent)
        require(parent_sha == I["N8N_UNUSABLE_CONFIG"], "wrong original bridge OCI config")
        verify_config(parent_config)
        readback = D["read_json"](args.input_readback)
        require(readback.get("schema") == "bunker.amd395-rc19-input-readback/v1" and readback.get("release") == D["RELEASE"]
                and readback.get("target") == "linux/amd64", "expected the exact AMD RC19 intake readback")
        engine, pin = P["V"]["artifact"](media, readback["rows"], D["N8N_ENGINE"])
        require(all(pin[k] == value for k, value in ENGINE_PIN.items()), "n8n engine differs from the pinned RC19 carrier")
        for port in P["PORTS"].values():
            D["free_port"](port)
        work = Path(tempfile.mkdtemp(prefix="rc19-n8n-repair.", dir=work_parent))
        print(f"evidence_dir={work}", file=sys.stderr, flush=True)
        manifest = {"activation": {"profiles": {"full": {"timeout_seconds": 360}}}}
        identity = {"scope": "full", "component": "n8n-repair"}
        archive, bridge_pin = repair(D["Driver"](work, media, manifest, identity, network), parent, parent_config)
        runtime = work / "pair"
        runtime.mkdir(mode=0o700)
        verified = P["bridge_candidate"](archive, media, runtime, bridge_pin["sha256"], bridge_pin["oci_config_digest"])
        pair = D["Driver"](runtime, media, manifest, identity | {"component": "n8n-pair"}, network)
        result = P["qualify"](pair, engine, ENGINE_PIN, archive, verified)
        P["bridge_candidate"](archive, media, runtime, bridge_pin["sha256"], bridge_pin["oci_config_digest"])
        write_receipt(work / "pair-receipt.json", result)
        with (work / "module-n8n-binding.tsv").open("x", encoding="ascii") as out:
            out.write(f"module-n8n\t{archive.relative_to(home)}\t{archive.stat().st_size}\t{bridge_pin['sha256']}"
                      f"\t{bridge_pin['oci_config_digest']}\n")
        print(json.dumps(bridge_pin | {"result": "pass", "proof": "component_only", "work": str(work)}))
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
        parser.exit(2, f"RC19 n8n repair refused: {error}\n")


if __name__ == "__main__":
    main()
