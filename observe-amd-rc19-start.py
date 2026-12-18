#!/usr/bin/env python3
"""Read-only RC19 Full startup diagnostics; never invoke or stop Podman."""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import time


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    require(not path.is_symlink() and path.is_file(), "expected a regular owned runtime record")
    return json.loads(path.read_bytes())


def timestamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def file_metadata(path):
    try:
        value = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(value.st_mode), "unexpected diagnostic file type")
    return {"bytes": value.st_size, "modified_utc": timestamp(value.st_mtime)}


def known_pid(path):
    try:
        raw = path.read_text().strip()
    except (OSError, UnicodeError):
        return None
    return int(raw) if re.fullmatch(r"[1-9][0-9]{0,9}", raw) else None


def process_metadata(pid, proc, *, owner_id=None, parent_pid=None):
    if pid is None:
        return None
    root = proc / str(pid)
    try:
        details = (root / "status").read_text()
        # Container names, arguments, credentials and environment are never emitted.
        parent = re.search(r"^PPid:\s+(\d+)$", details, re.MULTILINE)
        identified = parent_pid is not None and parent and int(parent[1]) == parent_pid
        if owner_id is not None:
            identified = identified or owner_id.encode() in (root / "cmdline").read_bytes()
        if not identified:
            return {"pid": pid, "owner_confirmed": False}
        return {"pid": pid, "owner_confirmed": True, "comm": (root / "comm").read_text().strip(),
                "wchan": (root / "wchan").read_text().strip()}
    except (OSError, UnicodeError):
        return {"pid": pid, "owner_confirmed": False}


def container_metadata(runtime, entry, proc, live):
    store = entry.get("store", "oci")
    require(store in {"oci", "wiki-oci", "coder-oci", "openclaw-oci", "memory-oci"}, "unexpected OCI store")
    backend = "overlay" if store == "openclaw-oci" else "vfs"
    containers = runtime / store / (backend + "-containers")
    try:
        rows = load(containers / "containers.json")
    except (OSError, ValueError):
        return {"store": store, "container_recorded": False}
    matches = [row for row in rows if entry["container"] in row.get("names", [])]
    require(len(matches) <= 1, "ambiguous owned container record")
    if not matches:
        return {"store": store, "container_recorded": False}
    identifier = matches[0]["id"]
    require(re.fullmatch(r"[a-f0-9]{64}", identifier), "invalid container identifier")
    userdata = runtime / (store + "-run") / (backend + "-containers") / identifier / "userdata"
    result = {"store": store, "container_recorded": True,
              "application_log": file_metadata(containers / identifier / "userdata/ctr.log"),
              "conmon_pidfile": file_metadata(userdata / "conmon.pid"),
              "init_pidfile": file_metadata(userdata / "pidfile")}
    if live and not entry.get("stopped"):
        conmon = known_pid(userdata / "conmon.pid")
        init = known_pid(userdata / "pidfile")
        monitor = process_metadata(conmon, proc, owner_id=identifier)
        result["conmon"] = monitor
        result["init"] = process_metadata(init, proc, owner_id=identifier,
                                          parent_pid=conmon if monitor and monitor.get("owner_confirmed") else None)
    return result


def snapshot(runtime, manifest_sha, keeper_pid=None, proc=Path("/proc")):
    runtime = runtime.absolute()
    require(runtime.resolve() == runtime and runtime.is_dir() and runtime.stat().st_uid == os.geteuid()
            and stat.S_IMODE(runtime.stat().st_mode) == 0o700, "expected an owned private Full runtime")
    activation = load(runtime / "activation.json")
    journal = load(runtime / "driver-state.json")
    identity = activation["identity"]
    require(identity == journal["identity"] and identity["scope"] == "full"
            and identity["manifest_sha256"] == manifest_sha and identity["run_id"] == runtime.name,
            "wrong activation identity")
    phase = activation["phase"]
    live = phase in {"starting", "active", "stopping", "recovery_required"}
    if live:
        require(keeper_pid is not None, "live diagnostics require the exact namespace keeper")
        require((proc / "sys/kernel/random/boot_id").read_text().strip() == journal["namespace"][0]
                and (proc / str(keeper_pid)).stat().st_uid == os.geteuid(), "wrong Full keeper owner or boot")
        net = (proc / str(keeper_pid) / "ns/net").stat()
        mount = (proc / str(keeper_pid) / "ns/mnt").stat()
        require([net.st_dev, net.st_ino] == journal["namespace"][1:]
                and [mount.st_dev, mount.st_ino] == journal["mount_namespace"], "Full keeper namespace changed")
    entries = []
    for entry in journal["entries"]:
        require(re.fullmatch(r"[a-z0-9-]+", entry["id"]), "invalid service identity")
        row = {"id": entry["id"], "kind": entry["kind"], "stopped": entry.get("stopped", False),
               "launch_log": file_metadata(runtime / "logs" / (entry["id"] + ".log"))}
        if entry["kind"] == "oci":
            row.update(container_metadata(runtime, entry, proc, live))
        entries.append(row)
    attempts = []
    for directory in sorted(runtime.glob("start-*")):
        require(directory.is_dir() and not directory.is_symlink(), "unexpected start attempt")
        driver = file_metadata(directory / "driver.py")
        error = file_metadata(directory / "stderr.log")
        attempts.append({"driver": driver, "stderr": error})
    return {"observed_utc": datetime.now(timezone.utc).isoformat(), "manifest_sha256": manifest_sha,
            "run_id": identity["run_id"], "phase": phase, "entries": entries, "start_attempts": attempts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--keeper-pid", type=int)
    parser.add_argument("--watch", action="store_true", help="sample while the owned start is in progress")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"[a-f0-9]{64}", args.manifest_sha256), "invalid manifest digest")
        while True:
            report = snapshot(args.runtime, args.manifest_sha256, args.keeper_pid)
            print(json.dumps(report, sort_keys=True), flush=True)
            if not args.watch or report["phase"] != "starting":
                return
            time.sleep(2)
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f"AMD start observation refused: {error}\n")


if __name__ == "__main__":
    main()
