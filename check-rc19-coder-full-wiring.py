#!/usr/bin/env python3
"""Verify the RC19 Coder pair in an empty loopback namespace, not a Full acceptance."""

import argparse
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import socket
import subprocess
import tarfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for path in ("workspace", "package", "job"):
        parser.add_argument("--" + path, type=Path, required=True)
    for value in ("package-sha256", "job-sha256", "job-config"):
        parser.add_argument("--" + value, required=True)
    args = parser.parse_args()
    d = runpy.run_path(str(Path(__file__).with_name("amd395-rc19-activation-driver.py")))
    require = d["require"]
    netns = d["namespace"]()
    root = args.workspace
    require(root.resolve(strict=True) == root and root.is_dir() and not any(root.iterdir()),
            "expected an empty private component workspace")
    for path, digest in ((args.package, args.package_sha256), (args.job, args.job_sha256)):
        require(path.resolve(strict=True) == path and path.is_file(), "expected a canonical component archive")
        with path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "component SHA-256 mismatch")
    require(d["DIGEST"].fullmatch(args.job_config), "expected the pinned job image config digest")
    with tarfile.open(args.package, "r:*") as archive:
        expansion_bytes = sum(member.size for member in archive if member.isfile())
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        api_port = listener.getsockname()[1]
    require(api_port != 8080, "test API port collided with the inactive model port")
    name = d["CODER"]
    identity = {"scope": "full", "model": "gemma-4-e4b-it-q6-k"}
    manifest = {"activation": {"profiles": {"full": {"timeout_seconds": 180}}}}
    driver = d["Driver"](root, root, manifest, identity, netns)
    driver.asset = {name: args.package, "coder-job": args.job}.__getitem__
    row = {"id": name, "port": api_port, "probe": "/health/ready", "expand_bytes": expansion_bytes,
           "workspace_user": "@installed-owner", "coder_job_manifest": d["CODER_JOB_MANIFEST"],
           "coder_job_config": args.job_config}
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    for path in ("logs", "native", "state/module-coder", "state/gateway"):
        (root / path).mkdir(mode=0o700, parents=True, exist_ok=True)
    driver.prepare_coder(row)
    entry = {"id": name, "kind": "native"}
    driver.state["entries"].append(entry)
    driver.module_secret = d["secrets"].token_hex(32)
    d["write_journal"](root, driver.state)
    try:
        with (root / "logs/module-coder.log").open("xb") as log:
            alive = driver.start_coder(row, entry, {"vulkan": 8080}, log)
        d["probe"](row, min(driver.deadline, time.monotonic() + 30), alive, None)
        client = http.client.HTTPConnection("127.0.0.1", api_port, timeout=3)
        try:
            client.request("GET", row["probe"])
            response = client.getresponse()
            payload = json.loads(response.read(16384))
            require(response.status == 200 and payload["sandbox_backend"] == "oci"
                    and payload["workspace_count"] == 1 and payload["worker"]["age_seconds"] <= 15,
                    "Coder readiness did not prove the live worker and OCI backend")
        finally:
            client.close()
        target = root / "native" / name
        job_workspace = root / "state" / name / "job-probe"
        job_workspace.mkdir(mode=0o700)
        with (root / "logs/job-probe.log").open("xb") as log:
            result = subprocess.run(
                [str(target / "venv/bin/python"), "-Bs", "-", str(job_workspace),
                 d["CODER_JOB_PREFIX"] + row["coder_job_manifest"]],
                env=driver.coder_podman_env() | {"PATH": str(target / "bin") + ":" + driver.env["PATH"],
                                                 "PYTHONPATH": str(target / d["CODER_PACKAGE"] / "src")},
                cwd=root, input=JOB_PROBE, text=True, stdout=log, stderr=log, timeout=45, check=False,
            )
        require(result.returncode == 0, "offline Coder job failed; inspect job-probe.log")
    finally:
        driver.stop([row])
    print(json.dumps({"result": "pass", "kind": "coder-api-worker-component", "full_acceptance": False,
                      "model_inference_exercised": False, "port_freed": True, "worker_present": True,
                      "rootless_job_passed": True,
                      "namespace": "loopback-only", "runtime": str(root)}, sort_keys=True))


JOB_PROBE = r"""
import sys
from pathlib import Path
from types import SimpleNamespace
from bunker_coder.runner import ExecutionRequest, OCIRunner

workspace = Path(sys.argv[1])
(workspace / "main.py").write_text(
    "import os\n"
    "assert os.geteuid() == 65532\n"
    "assert set(os.listdir('/sys/class/net')) == {'lo'}\n"
    "assert open('/sys/fs/cgroup/memory.max').read().strip() == '536870912'\n"
    "assert open('/sys/fs/cgroup/pids.max').read().strip() == '64'\n"
    "quota, period = map(int, open('/sys/fs/cgroup/cpu.max').read().split())\n"
    "assert quota == period\n"
    "print('RC19_CODER_JOB', 41 + 1)\n"
)
profile = {"image": sys.argv[2], "argv": ["python3", "-I", "-B", "main.py"],
           "timeout_seconds": 30, "cpu": 1, "memory_mb": 512, "pids": 64,
           "tmp_mb": 64, "output_limit_bytes": 262144}
runner = OCIRunner(SimpleNamespace(sandbox_runtime="podman", runtime_profiles={"python-run": profile}))
result = runner.run(ExecutionRequest(profile="python-run", workspace=workspace))
print(result.output, end="")
assert result.passed and "RC19_CODER_JOB 42" in result.output, result.exit_code
"""


if __name__ == "__main__":
    main()
