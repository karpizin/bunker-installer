#!/usr/bin/env python3
"""Project the signed Apple RC19 Protocolist inventory onto AMD intake roles."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy


ROOT = Path(__file__).parent
INSTALL = runpy.run_path(str(ROOT / "install-amd-rc19.py"))
INTAKE = runpy.run_path(str(ROOT / "verify-rc19-amd64-intake.py"))
require = INSTALL["require"]
GRAPH_SHA = "e90a0436810406b933e0064c48ffcfdba326520e7721db3c7e34e260b906afb2"
PREFIX = "full/protocolist/models/"
AMD_PROTOCOLIST_IMAGE = "sha256:30e30166c6dcf86f2ea4b855f0039ec290fd0e7c66771fbf66fe3b2a1a3a884f"
AMD_PROTOCOLIST_CARRIER = "5065b1718ec7b2b0e765407d91f122060b0f3e29c7eb4f3bc1b781e4b113cdb0"


def project(graph_path, index_path, bindings):
    unique = INSTALL["TRUST"]["unique"]
    graph_bytes, index_bytes = graph_path.read_bytes(), index_path.read_bytes()
    require(hashlib.sha256(graph_bytes).hexdigest() == GRAPH_SHA, "not the signed RC19 Gemma E4B Full graph")
    graph = json.loads(graph_bytes, object_pairs_hook=unique)
    index_sha = hashlib.sha256(index_bytes).hexdigest()
    require(index_sha == graph["media_index_sha256"], "Apple media index does not match the signed graph")
    index = json.loads(index_bytes, object_pairs_hook=unique)["files"]
    services = graph["installed_routes"]["services"]
    api, worker = services["protocolist-api"], services["protocolist-worker"]
    files = INSTALL["PROTOCOLIST_MODEL_FILES"]
    model_roles = {role: index[PREFIX + path] for role, path in files.items()}
    expected_binds = [{"kind": "state", "source": "protocolist-data", "target": "/var/lib/protocolist"}]
    expected_binds += [{"kind": "media", "source": PREFIX + path, "target": "/models/" + path}
                       for path in files.values()]
    for service in (api, worker):
        require(service["binds"] == expected_binds, "Protocolist state or model mounts differ from Apple")
    require(not api["depends"] and worker["depends"] == ["protocolist-api"], "Protocolist role order differs from Apple")
    INSTALL["require_protocolist_models"](model_roles, model_roles.keys())
    paths = {row["role"]: row for row in bindings}
    for role, pin in model_roles.items():
        if role in paths:
            row = paths[role]
            require(row["oci_config_digest"] is None and all(row.get(key) == value for key, value in pin.items()),
                    f"AMD Protocolist binding differs from the signed Apple bytes: {role}")
    env = worker["env"]
    context, output, reserve = (int(env["PROTOCOLIST_LLM_" + key])
                                for key in ("CONTEXT_TOKENS", "MAX_TOKENS", "INPUT_RESERVE_TOKENS"))
    require(graph["metal"]["model"].split("/")[1] == "gemma-4-e4b-it-q6-k",
            "expected the signed Gemma E4B model selection")
    return {
        "result": "intake-projection-only", "release": INSTALL["RELEASE"], "target": INSTALL["TARGET"],
        "apple_graph_sha256": GRAPH_SHA, "apple_media_index_sha256": index_sha,
        "missing_roles": sorted(model_roles.keys() - paths.keys()),
        "missing_bytes": sum(pin["size_bytes"] for role, pin in model_roles.items() if role not in paths),
        "expected_files": [{"role": role, "apple_source": PREFIX + path, "mount_target": "/models/" + path,
                            **model_roles[role]} for role, path in files.items()],
        "worker_contract": {"model": "gemma-4-e4b-it-q6-k", "model_binding": "selected-at-activation",
                            "auth_mode": env["PROTOCOLIST_LLM_AUTH_MODE"], "context_tokens": context,
                            "max_input_tokens": context - output - reserve, "max_output_tokens": output,
                            "input_reserve_tokens": reserve, "asr_engine": env["PROTOCOLIST_ASR_ENGINE"]},
    }


def pending_bindings(report, prefix):
    INSTALL["path_name"](prefix)
    pending = set(report["missing_roles"])
    lines = ["\t".join((row["role"], prefix + "/" + row["apple_source"], str(row["size_bytes"]), row["sha256"], "-"))
             for row in report["expected_files"] if row["role"] in pending]
    list(INTAKE["parse_bindings"](lines))
    return lines


def reviewed_addendum(report, base_lines, prefix, receipt):
    require((receipt.get("schema"), receipt.get("release"), receipt.get("target"))
            == ("bunker.amd395-rc19-input-readback/v1", report["release"], report["target"])
            and all(receipt.get(key) is False for key in ("installed", "signed", "services_started")),
            "expected an unsigned AMD RC19 input readback, not installation evidence")
    rows = receipt.get("rows")
    require(type(rows) is list and all(type(row) is dict and type(row.get("role")) is str for row in rows),
            "invalid AMD Protocolist receipt rows")
    observed = {row["role"]: row for row in rows}
    expected = {row["role"]: row for row in report["expected_files"]}
    require(observed.keys() == expected.keys() and len(observed) == len(rows),
            "AMD Protocolist receipt must cover each model role exactly once")
    for role, pin in expected.items():
        row = observed[role]
        require(row.get("source") == pin["apple_source"]
                and row.get("size_bytes") == pin["size_bytes"]
                and row.get("sha256") == row.get("observed_sha256") == pin["sha256"]
                and row.get("status") == "matched"
                and "oci_config_digest" in row and row["oci_config_digest"] is None,
                f"AMD Protocolist readback differs from the signed Apple inventory: {role}")
    for row in INTAKE["parse_bindings"](base_lines):
        if row["role"] in expected:
            require(row["source"] == prefix + "/" + expected[row["role"]]["apple_source"],
                    f"existing Protocolist binding is outside the reviewed intake root: {row['role']}")
    lines = pending_bindings(report, prefix)
    list(INTAKE["parse_bindings"]([*base_lines, *lines]))
    return lines


def wiring_draft(report, image_readback, selected):
    models = report["expected_files"]
    expected_roles = INSTALL["PROTOCOLIST_MODEL_FILES"].keys()
    require(not report["missing_roles"] and len(models) == len(expected_roles)
            and {row["role"] for row in models} == expected_roles,
            "Protocolist needs all eleven projected model roles in the Full draft")
    require(selected == "gemma-4-e4b-it-q6-k" == report["worker_contract"]["model"],
            "Protocolist must use the selected RC19 Gemma E4B")
    contract = report["worker_contract"]
    require(tuple(contract[key] for key in ("context_tokens", "max_input_tokens", "max_output_tokens",
                                            "input_reserve_tokens", "auth_mode", "asr_engine"))
            == (20992, 16384, 4096, 512, "worker-grant", "whisper-gigaam"),
            "Protocolist worker settings differ from the signed Apple Full contract")
    require(type(image_readback) is dict
            and (image_readback.get("schema"), image_readback.get("release"), image_readback.get("target"))
            == ("bunker.amd395-rc19-input-readback/v1", report["release"], report["target"]),
            "expected the pinned AMD RC19 image readback")
    image, = (row for row in image_readback["rows"] if row["role"] == "module-protocolist")
    require(image.get("status") == "matched" and image.get("oci_config_digest") == AMD_PROTOCOLIST_IMAGE
            and image.get("sha256") == image.get("observed_sha256") == AMD_PROTOCOLIST_CARRIER,
            "Protocolist AMD image must match the reviewed RC19 readback")
    mounts = [{"source": "state:protocolist-data", "target": "/var/lib/protocolist", "access": "rw"}]
    mounts += [{"source": "asset:" + row["role"], "target": row["mount_target"], "access": "ro"}
               for row in models]
    common = {"image": AMD_PROTOCOLIST_IMAGE, "user": "protocolist", "mounts": mounts,
              "offline": True, "module_signing_key": "runtime:protocolist"}
    api = common | {"entrypoint": "/app/.venv/bin/protocolist-api", "listen": "loopback",
                    "readiness": "/health/ready", "readiness_fields": {"pipeline_mode": "audio",
                                                                      "asr_engine": contract["asr_engine"]},
                    "generative_model_access": False}
    worker = common | {"entrypoint": "/app/.venv/bin/protocolist-worker", "after": ["protocolist-api", "gateway"],
                       "readiness": ["/app/.venv/bin/python", "-m", "bunker_protocolist.worker_health"],
                       "model": "@selected-model", "completion_route": "/v1/chat/completions",
                       "grant": {"client": "protocolist-worker", "storage": "worker-private",
                                 "lifetime": "owned-generation", "fallback": False},
                       "context_tokens": 20992, "input_tokens": 16384, "output_tokens": 4096,
                       "input_reserve_tokens": 512}
    return report | {"result": "protocolist-wiring-draft", "services": {"protocolist-api": api,
                      "protocolist-worker": worker}, "asr_engine": contract["asr_engine"],
                      "runtime_verified": False, "installed_acceptance": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("apple-graph", "apple-media-index", "bindings"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--amd-source-prefix", help="emit pending TSV rows for a path relative to the AMD intake root")
    parser.add_argument("--amd-readback", type=Path, help="verify the transferred files' readback before emitting TSV")
    parser.add_argument("--amd-image-readback", type=Path, help="emit a local wiring draft for this pinned AMD image")
    args = parser.parse_args()
    if args.amd_readback is not None and args.amd_source_prefix is None:
        parser.error("--amd-readback requires --amd-source-prefix")
    if args.amd_image_readback is not None and args.amd_source_prefix is not None:
        parser.error("--amd-image-readback emits JSON, not intake TSV")
    try:
        with args.bindings.open(encoding="utf-8") as source:
            base_lines = source.readlines()
        report = project(args.apple_graph, args.apple_media_index, list(INTAKE["parse_bindings"](base_lines)))
        if args.amd_source_prefix is not None:
            if args.amd_readback is not None:
                receipt = json.loads(args.amd_readback.read_bytes(), object_pairs_hook=INSTALL["TRUST"]["unique"])
                require(type(receipt) is dict, "invalid AMD Protocolist readback")
                lines = reviewed_addendum(report, base_lines, args.amd_source_prefix, receipt)
            else:
                lines = pending_bindings(report, args.amd_source_prefix)
            for line in lines:
                print(line)
        else:
            if args.amd_image_readback is not None:
                images = json.loads(args.amd_image_readback.read_bytes(), object_pairs_hook=INSTALL["TRUST"]["unique"])
                report = wiring_draft(report, images, "gemma-4-e4b-it-q6-k")
            print(json.dumps(report, indent=2, sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError) as err:
        parser.exit(2, f"Protocolist intake projection refused: {err}\n")


if __name__ == "__main__":
    main()
