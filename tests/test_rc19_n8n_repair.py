from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

import pytest


R = runpy.run_path(str(Path(__file__).resolve().parents[1] / "repair-rc19-n8n-bridge.py"))
CHILD = "sha256:" + "4" * 64


def stock_config():
    return {"os": "linux", "architecture": "amd64", "rootfs": {"diff_ids": ["sha256:" + "1" * 64]},
            "config": {"User": "module", "WorkingDir": "/", "Entrypoint": [R["BRIDGE_ENTRY"]], "Cmd": None,
                       "Env": ["PATH=/usr/bin"], "Labels": {"org.opencontainers.image.revision": R["BRIDGE_SOURCE"]}}}


def derivative(parent):
    child = deepcopy(parent)
    child["rootfs"]["diff_ids"].append("sha256:" + "2" * 64)
    return child


def test_derivative_requires_original_layers_source_and_runtime_contract():
    parent = stock_config()
    child = derivative(parent)
    R["verify_config"](parent)
    R["verify_derivative"](parent, child)
    for field, value in (("architecture", "arm64"), ("os", "darwin")):
        with pytest.raises(ValueError, match="not the Linux AMD64"):
            R["verify_derivative"](parent, child | {field: value})
    for key, value in (("User", "root"), ("Cmd", ["external"]), ("Labels", {"org.opencontainers.image.revision": "other"})):
        with pytest.raises(ValueError, match="package command, user or source revision changed"):
            R["verify_derivative"](parent, child | {"config": child["config"] | {key: value}})
    with pytest.raises(ValueError, match="exact parent layers"):
        R["verify_derivative"](parent, child | {"rootfs": {"diff_ids": list(reversed(child["rootfs"]["diff_ids"]))}})


def test_build_is_offline_hashes_archive_and_checks_binary_as_runtime_uid(tmp_path, monkeypatch):
    calls = []
    raw = b"synthetic exported OCI archive"

    class Driver:
        root = tmp_path
        env = {key: tmp_path / key for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR")}

        def engine(self, *args, **kwargs):
            calls.append(args)
            output = ""
            if args[0] == "info":
                output = "true"
            elif args[0] == "run":
                output = f"{R['BRIDGE_BINARY_SHA']} {R['BRIDGE_ENTRY']}"
            elif args[0] == "save":
                Path(args[args.index("--output") + 1]).write_bytes(raw)
            elif args[0] == "image":
                output = CHILD
            return SimpleNamespace(stdout=output)

        def load_service_image(self, name, path, image):
            calls.append(("load", name, path, image))

    parent = stock_config()
    monkeypatch.setitem(R["repair"].__globals__, "archive_config", lambda _: (CHILD, derivative(parent)))
    archive, pin = R["repair"](Driver(), Path("original.tar"), parent)
    build = next(call for call in calls if call[0] == "build")
    assert {"--pull=never", "--network=none", "--http-proxy=false", "RC19_MODULE=n8n"}.issubset(build)
    probe = next(call for call in calls if call[0] == "run")
    assert {"--user=10001:10001", "--read-only", "--network=none"}.issubset(probe)
    assert archive.read_bytes() == raw
    assert pin == {"sha256": hashlib.sha256(raw).hexdigest(), "oci_config_digest": CHILD}
    receipt = json.loads((tmp_path / "repair-receipt.json").read_bytes())
    assert receipt["sha256"] == pin["sha256"] and not receipt["installed"]
    assert not (tmp_path / "module-n8n-binding.tsv").exists()
