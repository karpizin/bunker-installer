#!/usr/bin/env python3
"""Generate and validate the RC19 AMD Basic/Full topology without a signing layout."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import runpy


ROOT = Path(__file__).resolve().parent
I = runpy.run_path(str(ROOT / "install-amd-rc19.py"))
D = runpy.run_path(str(ROOT / "amd395-rc19-activation-driver.py"))
parse_bindings = runpy.run_path(str(ROOT / "verify-rc19-amd64-intake.py"))["parse_bindings"]
MODEL = D["OPENCLAW_MODEL"]
EXPANSION = {"console": 77_396_570, "vulkan": 58_592_088, "module-coder": 15_734_077}
PORT = {
    "gateway": 18080, "kiwix": 18081, "vulkan": 18082, "console": 18083, "qdrant": 18084,
    "embeddings": 18085, "whisper": 18086, "piper": 18087, "wiki-multilingual": 18088,
    "valhalla": D["VALHALLA_PORT"], "module-geo": 18089, "module-coder": 18090,
    "module-archivarius": 18091, "module-dataclerk": 18092, "module-aura-home": 18093,
    "module-mcp-adapter": 18094, "module-media-library": 18095, "n8n-engine": 18096, "module-n8n": 18097,
    "aura-home-console": 18098, "module-memory": 18099, "module-protocolist": 18100, "module-openclaw": 18789,
}
NEW_TRANSFER = {D["MEDIA_TRANSPORT"], D["OPENCLAW_TRANSPORT"], D["REGISTRY_ROLE"]}
BAD_N8N = I["N8N_UNUSABLE_CONFIG"]


def load(directory, name):
    with (directory / name).open(encoding="ascii") as stream:
        return {row["role"]: row for row in parse_bindings(stream)}


def inputs(n8n_binding=None, *, bindings_dir=ROOT / "docs"):
    rows = load(bindings_dir, "rc19-amd64-input-bindings.tsv")
    corrections = load(bindings_dir, "rc19-amd64-activation-replacements.tsv")
    D["require"](corrections.keys() <= rows.keys(), "unknown AMD replacement role")
    rows.update(corrections)
    for name in ("rc19-amd64-protocolist-addendum.tsv", "rc19-amd64-activation-additions.tsv"):
        more = load(bindings_dir, name)
        D["require"](rows.keys().isdisjoint(more), "activation additions overlap existing inputs")
        rows.update(more)
    if n8n_binding is not None:
        with n8n_binding.open(encoding="ascii") as stream:
            row, = parse_bindings(stream)
        D["require"](row["role"] == D["N8N_BRIDGE"] and row["oci_config_digest"] not in (None, BAD_N8N)
                     and row["sha256"] != rows[D["N8N_BRIDGE"]]["sha256"], "expected a replacement n8n carrier pin")
        rows[row["role"]] = row
    D["require"](len({row["source"] for row in rows.values()}) == len(rows), "duplicate activation source path")
    return rows


def row(name, probe, *, after=(), argv=(), env=None):
    return {"id": name, "after": list(after), "argv": list(argv), "env": env or {},
            "port": PORT.get(name), "probe": probe}


def profiles(inputs, assets, ids):
    def image(name):
        return inputs[name]["oci_config_digest"]

    def oci(name, probe, *, entry, uid=10001, gid=None, mounts=(), **kwargs):
        return row(name, probe, **kwargs) | {"image": image(name), "entrypoint": entry, "uid": uid,
                                            "gid": uid if gid is None else gid, "mounts": list(mounts)}

    def mounts(name):
        return [{"source": "asset:" + role, "target": path} for role, path in D["COMPONENT_MOUNTS"][name].items()]

    plan = {}
    for scope in ("basic", "full"):
        full = scope == "full"
        wiki = D["wiki_bindings"](assets, ids[scope], scope)
        rows = [
            row("vulkan", "/health", argv=["--model", "@model:0", "--offline", "--alias", "@selected-model",
                "--host", "@vulkan-host" if full else "127.0.0.1", "--port", "@port", "--device", "Vulkan0", "--gpu-layers", "999",
                "--ctx-size", str(D["PROTOCOLIST_CONTEXT"]) if full else "4096", "--parallel", "1",
                "--threads", "4", "--batch-size", "256", "--ubatch-size", "256", "--no-webui"]) |
            {"expand_bytes": EXPANSION["vulkan"]},
            oci("kiwix", D["WIKI_PROBE"], entry=D["WIKI_ENTRY"], uid=65532, mounts=wiki,
                argv=["--port", "@port", *(m["target"] for m in wiki)]),
            D["qdrant_service"](PORT["qdrant"], image("qdrant")),
            D["minilm_service"](PORT["embeddings"], image("embeddings")),
            oci("whisper", "/", entry="/usr/local/bin/whisper-server", mounts=mounts("whisper"),
                argv=["-m", "/models/ggml-small.bin", "-l", "auto", "--host", "127.0.0.1", "--port", "@port",
                      "--convert", "--threads", "2"]),
            oci("piper", "/health", entry="/usr/local/bin/gunicorn", mounts=mounts("piper"),
                argv=["--bind", "@listen", "--workers", "1", "--threads", "2", "--timeout", "90", "server:app"]),
        ]
        upstream = {name: "@url:" + name for name in ("vulkan", "qdrant", "embeddings", "kiwix", "whisper", "piper")}
        gateway_env = {"PORT": "@port", "BUNKER_PROFILE": "airgap-core", "BUNKER_MCP_ENABLED": "false",
                       "BUNKER_AUTH_ALLOW_REGISTRATION": "false", "BUNKER_AUTH_DB_PATH": "@state:auth-db",
                       "CHANNELS_DB_PATH": "@state:channels-db", "BUNKER_BOOTSTRAP_TOKEN_FILE": "@state:bootstrap",
                       "BUNKER_AUTH_ALLOWED_ORIGINS": f"http://127.0.0.1:{PORT['console']}",
                       "DEFAULT_AGENT_MODEL": "@selected-model", "QDRANT_COLLECTION": D["WIKI_EN_COLLECTION"],
                       "BUNKER_MODULE_RUNTIME_ENABLED": "true" if full else "false",
                       "BUNKER_INFERENCE_ON_DEMAND": "false", "LLM_URL": upstream["vulkan"],
                       "EMBEDDING_MODEL": "all-minilm", "EMBEDDING_URL": upstream["embeddings"],
                       **{name.upper() + "_URL": upstream[name] for name in ("qdrant", "kiwix", "whisper", "piper")}}
        gateway_after = list(upstream)
        if not full:
            # Basic restores the already built EN snapshot; verify its packaged indexer CLI without mutating that index.
            rows.append(oci("wiki-indexer", "exit-zero", after=["qdrant"], entry="/usr/local/bin/python",
                            argv=["-I", "-u", "/app/index_zim.py", "--help"]))
            gateway_after.append("wiki-indexer")
        else:
            rows += [
                D["wiki_e5_service"](PORT["wiki-multilingual"], image("embeddings")),
                D["wiki_full_worker"](image("wiki-indexer")),
                oci("valhalla", "/status", entry="/usr/local/bin/valhalla_service", argv=D["VALHALLA_COMMAND"]) |
                {"expand_bytes": sum(D["ROUTE_MEMBERS"].values())},
                D["geo_service"](PORT["module-geo"], image("module-geo"), D["GEO_EXPANDED_BYTES"]),
                row("module-coder", "/health/ready", after=["vulkan"]) |
                {"workspace_user": "@installed-owner", "expand_bytes": EXPANSION["module-coder"],
                 "coder_job_manifest": D["CODER_JOB_MANIFEST"], "coder_job_config": image("coder-job")},
                D["archivarius_service"](PORT["module-archivarius"], 18101, image("module-archivarius")),
                D["dataclerk_service"](PORT["module-dataclerk"], 18102, image("module-dataclerk")),
                D["unenrolled_service"](D["AURA"], PORT[D["AURA"]], image(D["AURA"])),
                D["unenrolled_service"](D["MCP_ADAPTER"], PORT[D["MCP_ADAPTER"]], image(D["MCP_ADAPTER"])),
                D["media_library_service"](PORT[D["MEDIA_LIBRARY"]]),
                D["n8n_engine_service"](PORT[D["N8N_ENGINE"]], image(D["N8N_ENGINE"])),
                D["unenrolled_service"](D["N8N_BRIDGE"], PORT[D["N8N_BRIDGE"]], image(D["N8N_BRIDGE"])),
                *(D["memory_service"](n, PORT.get(n)) for n in (D["MEMORY_DB"], D["MEMORY_RUNTIME"],
                                                               D["MEMORY_WORKER"], D["MEMORY"])),
                D["openclaw_service"](PORT[D["OPENCLAW"]]),
                D["protocolist_service"](D["PROTOCOLIST_API"], PORT[D["PROTOCOLIST_API"]]),
            ]
            gateway_env |= D["WIKI_E5_ENV"] | {"BUNKER_CODER_URL": "@url:module-coder",
                        "BUNKER_INSTALLED_CODER_TOOL_ENABLED": "true", "BUNKER_MODULES_DIR": "@state:modules",
                        "LLM_URL": "http://127.0.0.1:1", "BUNKER_LOCAL_LLM_SOCKET": "@vulkan-socket",
                        "BUNKER_BOOTSTRAP_USER_ID": "@installed-owner"}
            gateway_after += [D["WIKI_E5_ROLE"], D["WIKI_WORKER"], D["CODER"], D["MEMORY"], D["MEMORY_WORKER"],
                              D["OPENCLAW"], *(svc for svc, _, _ in D["STOCK_GATEWAY_ROUTES"].values())]
        rows += [row("gateway", "/health/ready", after=gateway_after, env=gateway_env),
                 row("console", "/", after=["gateway"], env={"PORT": "@port", "HOSTNAME": "127.0.0.1",
                     "NODE_ENV": "production", "NEXT_TELEMETRY_DISABLED": "1", "BUNKER_GATEWAY_URL": "@url:gateway"}) |
                 {"expand_bytes": EXPANSION["console"]}]
        if full:
            rows += [D["protocolist_service"](D["PROTOCOLIST_WORKER"]),
                     oci("aura-home-console", "/api/healthz", after=["gateway"], uid=100, gid=101, entry=None,
                         env={"PORT": "@port", "HOSTNAME": "127.0.0.1", "AURA_CONSOLE_VERSION": "0.4.2",
                              "NEXT_TELEMETRY_DISABLED": "1",
                              "AURA_UPSTREAM_URL": f"http://127.0.0.1:{PORT['gateway']}/v1/modules/aura-home"})]
        plan[scope] = rows
    return {"schema": D["PLAN_SCHEMA"], "profiles": plan}


def build(inputs):
    models = {name: ["model-" + name] for name in sorted(I["MODELS"])}
    model_roles = {items[0] for items in models.values()}
    assets = {role: {"path": f"payload/{role}/{PurePosixPath(pin['source']).name}",
                     "sha256": pin["sha256"], "size_bytes": pin["size_bytes"]} for role, pin in inputs.items()}
    ids = {"basic": I["BASE_REQUIRED"] | I["BASE_ACTIVATION_DATA"], "full": assets.keys() - model_roles}
    D["require"]((ids["basic"] | I["FULL_REQUIRED"] | I["FULL_ACTIVATION_DATA"]) <= ids["full"], "missing profile input")
    I["require_protocolist_models"](assets, ids["full"])
    plan = profiles(inputs, assets, ids)
    expansion = {scope: sum(row.get("expand_bytes", 0) for row in rows) for scope, rows in plan["profiles"].items()}
    # This projection exercises the real plan validator without running the plan.
    manifest = {"assets": assets, "models": models, "profiles": {scope: {"assets": sorted(items)} for scope, items in ids.items()},
                "activation": {"profiles": {scope: {"gateway_port": PORT["gateway"], "console_port": PORT["console"]}
                                            for scope in ids}}}
    for name in models:
        D["validate_plan"](plan, manifest, "full", name)
    for scope, rows in plan["profiles"].items():
        for svc in rows:
            carrier = {"wiki-multilingual": "embeddings", "protocolist-worker": "module-protocolist",
                       "memory-runtime-worker": "memory-runtime"}.get(svc["id"], svc["id"])
            D["require"]("image" not in svc or svc["image"] == inputs[carrier]["oci_config_digest"],
                         f"projected image differs from intake: {scope}/{carrier}")
    selected = {"basic": ids["basic"] | set(models[MODEL]), "full": assets.keys()}
    report = {"release": I["RELEASE"], "target": I["TARGET"], "model": MODEL, "source_lock_sha256": I["SOURCE_LOCK"],
              "status": "unsigned_draft", "signable": False, "pending_amd_transfers": sorted(NEW_TRANSFER),
              "n8n_bridge_requires_replacement": inputs[D["N8N_BRIDGE"]]["oci_config_digest"] == BAD_N8N,
              "profile_inventory": {scope: {"service_count": len(plan["profiles"][scope]),
                 "selected_payload_bytes": sum(assets[role]["size_bytes"] for role in chosen),
                 "native_and_geo_expansion_bytes": expansion[scope]} for scope, chosen in selected.items()},
              "profile_selections": {scope: sorted(chosen) for scope, chosen in selected.items()}}
    return plan, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bindings-dir", type=Path, default=ROOT / "docs", help="private operator intake directory")
    parser.add_argument("--n8n-binding", type=Path)
    args = parser.parse_args()
    try:
        pins = inputs(args.n8n_binding, bindings_dir=args.bindings_dir)
        plan, report = build(pins)
        raw = json.dumps(plan, indent=2, sort_keys=True) + "\n"
        report["draft_plan_sha256"] = hashlib.sha256(raw.encode("ascii")).hexdigest()
        report["draft_plan_bytes"] = len(raw)
        with (args.output_dir / "amd395-rc19-services.draft.json").open("x", encoding="ascii") as out:
            out.write(raw)
        with (args.output_dir / "activation-inventory.draft.json").open("x", encoding="ascii") as out:
            json.dump(report, out, sort_keys=True, indent=2)
            out.write("\n")
        with (args.output_dir / "input-bindings.draft.tsv").open("x", encoding="ascii") as out:
            out.write("# Draft; proposed transfers and original n8n carrier are not validated staging inputs.\n")
            for role, pin in sorted(pins.items()):
                out.write(f"{role}\t{pin['source']}\t{pin['size_bytes']}\t{pin['sha256']}\t{pin['oci_config_digest'] or '-'}\n")
    except (OSError, ValueError, KeyError) as err:
        parser.exit(2, f"AMD activation draft refused: {err}\n")


if __name__ == "__main__":
    main()
