#!/usr/bin/env python3
"""Run the signed AMD RC19 activation driver in a dedicated local runtime root."""

import argparse
from contextlib import contextmanager
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import socket
import stat
import subprocess
import sys
import tempfile


I = runpy.run_path(str(Path(__file__).with_name("install-amd-rc19.py")))
require = I["require"]
RUN_ID = re.compile(r"amd-rc19-[a-z0-9][a-z0-9-]{0,40}")
SLOT = "active-run.json"
MAX_REPLY = 64 << 10
BASE_SERVICES = {"gateway", "console", "vulkan", "kiwix", "qdrant", "embeddings", "wiki-indexer", "whisper", "piper"}
FULL_SERVICES = {role for role in I["FULL_REQUIRED"] if role.startswith("module-")} | {
    "memory-runtime", "memory-runtime-worker", "aura-home-console", "n8n-engine", "pgvector",
    "protocolist-worker", "valhalla", "wiki-multilingual",
}


def private_dir(path):
    root = I["canonical_dir"](path)
    info = root.stat()
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "runtime directory must be owned and private")
    return root


def create_run_directory(run_dir, scope):
    if scope == "full":
        root = private_dir(run_dir)
        expected = root / "xdg-run"
        memory = root / "memory-xdg-run"
        require(set(root.iterdir()) in ({expected}, {expected, memory}),
                "expected only the preprovisioned Full runtime; preserve prior attempts")
        private_dir(expected)
        if memory.exists():
            private_dir(memory)
    else:
        require(not os.path.lexists(run_dir), "run ID already used; preserve the first result")
        run_dir.mkdir(mode=0o700)


@contextmanager
def locked(root):
    descriptor = os.open(root / ".activation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600, "unsafe activation lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def write_record(root, name, value):
    descriptor, temporary = tempfile.mkstemp(prefix=".activation-", dir=root)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(I["TRUST"]["canonical"](value))
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, root / name)
    I["sync_directory"](root)


def read_record(root, name):
    with I["regular_file"](root, name) as stream:
        raw = stream.read(MAX_REPLY + 1)
    require(0 < len(raw) <= MAX_REPLY, "invalid activation record size")
    value = json.loads(raw, object_pairs_hook=I["TRUST"]["unique"])
    require(type(value) is dict, "invalid activation record")
    return value


def invoke(action, state, run_dir, driver, identity, timeout):
    attempt = Path(tempfile.mkdtemp(prefix=action + "-", dir=run_dir))
    executable = attempt / "driver.py"
    with executable.open("xb") as stream:
        I["verify_asset"](state, driver, stream)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(run_dir), "LC_ALL": "C.UTF-8"}
    command = [sys.executable, "-I", "-B", str(executable), action, "--prepared", str(state),
               "--runtime", str(run_dir), "--run-id", identity["run_id"], "--scope", identity["scope"],
               "--model", identity["model"], "--manifest-sha256", identity["manifest_sha256"]]
    with (attempt / "reply.json").open("xb") as reply, (attempt / "stderr.log").open("xb") as diagnostics:
        completed = subprocess.run(command, cwd=run_dir, env=env, stdin=subprocess.DEVNULL, stdout=reply,
                                   stderr=diagnostics, timeout=timeout + 30, check=False)
    require(completed.returncode == 0, f"signed driver {action} failed (exit {completed.returncode})")
    return read_record(attempt, "reply.json")


def assert_ports_free(policy):
    for role in ("gateway", "console"):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            try:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", policy[role + "_port"]))
                listener.listen(1)
            except OSError as err:
                raise ValueError(f"owned {role} port is occupied") from err


def probe(policy):
    gateway = http.client.HTTPConnection("127.0.0.1", policy["gateway_port"], timeout=15)
    try:
        for path, key, expected in (("/version", "commit", I["CORE"]), ("/health/ready", "status", "ready")):
            gateway.request("GET", path)
            response = gateway.getresponse()
            require(response.status == 200, f"AMD Gateway {path} returned HTTP {response.status}")
            raw = response.read(MAX_REPLY + 1)
            require(len(raw) <= MAX_REPLY, "Gateway verification reply too large")
            value = json.loads(raw)
            require(type(value) is dict and value.get(key) == expected, f"AMD Gateway {path} did not match {key}")
    finally:
        gateway.close()
    console = http.client.HTTPConnection("127.0.0.1", policy["console_port"], timeout=15)
    try:
        console.request("GET", "/")
        response = console.getresponse()
        require(response.status == 200 and response.getheader("Content-Type", "").lower().startswith("text/html")
                and response.read(1), "AMD Console did not serve an HTML page on the owned port")
    finally:
        console.close()


def check_reply(reply, identity, action):
    expect = "stopped" if action == "stop" else "ready"
    require(type(reply) is dict and set(reply) == {"schema", "identity", "result", "healthy_services"}
            and reply["schema"] == I["DRIVER_PROTOCOL"] and reply["identity"] == identity and reply["result"] == expect,
            f"signed driver did not prove the same {expect} run")
    services = BASE_SERVICES | (FULL_SERVICES if identity["scope"] == "full" else set()) if action != "stop" else set()
    reported = reply["healthy_services"]
    require(type(reported) is list and all(type(name) is str for name in reported)
            and set(reported) == services and len(reported) == len(services), "driver reported wrong service coverage")


def resume_source(root, identity, previous):
    source = private_dir(root / previous)
    record = read_record(source, "activation.json")
    require(record.get("identity") == identity | {"run_id": previous}
            and record.get("phase") == "stopped" and record.get("first_failure") is None,
            "resume requires a cleanly stopped Basic with the same installation, model and manifest")
    require(not os.path.lexists(source / "resume-child.json"), "the previous Basic generation already has a successor")
    origin = record.get("state_run_id", previous)
    require(isinstance(origin, str) and RUN_ID.fullmatch(origin), "invalid Basic state generation")
    private_dir(private_dir(root / origin) / "state")
    return source, origin


def control(action, state, root, run_id, reviewed_sha, scope, model, *,
            key_fingerprint=I["PRODUCT_KEY"], resume_from=None):
    require(action in {"start", "resume", "stop"} and RUN_ID.fullmatch(run_id), "expected a dedicated AMD RC19 run ID")
    require((resume_from is None and action != "resume") or (
        action == "resume" and scope == "basic" and isinstance(resume_from, str)
        and RUN_ID.fullmatch(resume_from) and resume_from != run_id
    ), "resume requires an explicit stopped Basic run and a new run ID")
    I["check_host"]()
    state, root = private_dir(state), private_dir(root)
    require(not state.is_relative_to(root) and not root.is_relative_to(state)
            and state.stat().st_dev == root.stat().st_dev, "use disjoint state and runtime directories on the same filesystem")
    with locked(root):
        slot = root / SLOT
        record = read_record(root, SLOT) if os.path.lexists(slot) else {"run": None}
        require(set(record) == {"run"} and (record["run"] is None or type(record["run"]) is dict), "invalid active-run record")
        active = record["run"]
        manifest, trust = I["read_trust"](state, reviewed_sha, key_fingerprint=key_fingerprint)
        require(manifest["schema"] == I["ACTIVATION_SCHEMA"], "this kit is verified for preparation only")
        rows = I["selection"](manifest, scope, model)
        payload_mode = I["receipt_payload_mode"](state, scope)
        prepared = I["preparation_result"](reviewed_sha, scope, model, rows, True, payload_mode=payload_mode)
        I["checked_replay"](state, trust, I["TRUST"]["canonical"](prepared), rows, payload_mode=payload_mode)
        identity = {"release": I["RELEASE"], "run_id": run_id, "scope": scope, "model": model,
                    "manifest_sha256": reviewed_sha, "prepared": str(state)}
        policy = manifest["activation"]["profiles"][scope]
        driver = manifest["assets"][I["DRIVER_ROLE"]]
        run_dir = root / run_id
        if action != "stop":
            require(active is None, "another run owns this runtime root; stop or recover it first")
            assert_ports_free(policy)
            source, origin = resume_source(root, identity, resume_from) if action == "resume" else (None, None)
            create_run_directory(run_dir, scope)
            journal = {"identity": identity, "phase": "resuming" if source else "starting", "first_failure": None}
            if source:
                journal.update(resumed_from=resume_from, state_run_id=origin)
                write_record(source, "resume-child.json", {"identity": identity})
            write_record(run_dir, "activation.json", journal)
            write_record(root, SLOT, {"run": identity})
        else:
            require(active == identity, "stop requires the exact recorded owner and selection")
            run_dir = private_dir(run_dir)
            journal = read_record(run_dir, "activation.json")
            require(journal.get("identity") == identity, "activation journal belongs to another run")
            journal["phase"] = "stopping"
            write_record(run_dir, "activation.json", journal)

        try:
            reply = invoke(action, state, run_dir, driver, identity, policy["timeout_seconds"])
            check_reply(reply, identity, action)
            if action != "stop":
                probe(policy)
            else:
                assert_ports_free(policy)
        except Exception as err:
            journal["phase"] = "recovery_required"
            journal["first_failure"] = journal.get("first_failure") or f"{action}: {err}"
            try:
                write_record(run_dir, "activation.json", journal)
            except OSError as write_error:
                raise RuntimeError(f"AMD {action} not confirmed: {journal['first_failure']}; "
                                   f"could not write recovery receipt: {write_error}") from err
            raise RuntimeError(f"AMD {action} not confirmed; see {run_dir / 'activation.json'}") from err

        journal["phase"] = "active" if action != "stop" else "stopped"
        write_record(run_dir, "activation.json", journal)
        if action == "stop":
            write_record(root, SLOT, {"run": None})
        return journal


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "resume", "stop"))
    parser.add_argument("--prepared", required=True, type=Path)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--scope", required=True, choices=("basic", "full"))
    parser.add_argument("--model", required=True, choices=sorted(I["MODELS"]))
    parser.add_argument("--resume-from")
    args = parser.parse_args()
    try:
        print(json.dumps(control(args.action, args.prepared, args.runtime_root, args.run_id,
                                 args.manifest_sha256, args.scope, args.model, resume_from=args.resume_from), sort_keys=True))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        parser.exit(2, f"AMD RC19 activation refused: {err}\n")


if __name__ == "__main__":
    main()
