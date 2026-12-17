#!/usr/bin/env python3
"""Compare the RC19 AMD Full projection with stock Apple Full and AMD Compose."""

import argparse
import ast
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess


ROOT = Path(__file__).parent
D = runpy.run_path(str(ROOT / "amd395-rc19-activation-driver.py"))
REQUIRE = D["require"]
APPLE_E4B_GRAPH_SHA = "e90a0436810406b933e0064c48ffcfdba326520e7721db3c7e34e260b906afb2"
COMPOSE_NODES = """
def plain(node)
  abort("tagged Compose field") if node.tag
  case node
  when Psych::Nodes::Scalar then node.value
  when Psych::Nodes::Sequence then node.children.map { |item| plain(item) }
  when Psych::Nodes::Mapping
    result = {}
    node.children.each_slice(2) do |key, value|
      abort("invalid or duplicate Compose key") unless key.is_a?(Psych::Nodes::Scalar) && !key.tag && !result.key?(key.value)
      result[key.value] = plain(value)
    end
    result
  else abort("unsupported Compose node")
  end
end
docs = YAML.parse_stream(File.read(ARGV.fetch(0))).children
abort("expected one Compose document") unless docs.length == 1
services = docs.first.root.children.each_slice(2).select { |key, _| key.value == "services" }
abort("expected one services mapping") unless services.length == 1
audited = %w[archivarius archivarius-api dataclerk dataclerk-api n8n n8n-bridge
             memory mem0plus-runtime-db mem0plus-runtime mem0plus-runtime-worker media-library]
result = {}
services.first.last.children.each_slice(2) do |key, value|
  name = plain(key)
  abort("duplicate Compose service") if result.key?(name)
  result[name] = audited.include?(name) ? plain(value) : {}
end
networks = docs.first.root.children.each_slice(2).find { |key, _| key.value == "networks" }
memory_network = networks.last.children.each_slice(2).find { |key, _| key.value == "memory-runtime" }
puts JSON.generate({services: result, memory_network: plain(memory_network.last)})
"""


def literal_assignment(tree, name):
    value, = (node.value for node in tree.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == name for target in node.targets))
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset":
        return frozenset(ast.literal_eval(value.args[0]))
    return ast.literal_eval(value)


def compare_n8n(path, compose):
    raw = path.read_bytes()
    REQUIRE(sha256(raw).hexdigest() == APPLE_E4B_GRAPH_SHA, "not the signed RC19 Gemma E4B Full graph")
    stock_services = json.loads(raw)["installed_routes"]["services"]
    engine, bridge = stock_services["n8n"], stock_services["n8n-bridge"]
    engine_plan = D["n8n_engine_service"](18204, "sha256:" + "0" * 64)
    bridge_plan = D["unenrolled_service"](D["N8N_BRIDGE"], 18205, "sha256:" + "0" * 64)
    for stock, plan in ((engine, engine_plan), (bridge, bridge_plan)):
        REQUIRE(stock["entry"] == plan["entrypoint"] and stock["argv"] == plan["argv"] and plan["probe"] in stock["health"],
                f"{plan['id']} entry, arguments or health differs from Apple")
    engine_env = dict(engine_plan["env"])
    REQUIRE(engine_env.pop("N8N_LISTEN_ADDRESS") == "127.0.0.1" and engine_env["N8N_PORT"] == "@port"
            and engine["env"] == engine_env | {"N8N_PORT": "5678", "N8N_ENCRYPTION_KEY": "${secret:n8n-encryption}"}
            and not engine["depends"], "n8n engine environment differs from Apple")
    bind, = engine["binds"]
    REQUIRE(bind["kind"] == "state" and engine_plan["mounts"] ==
            [{"source": "state:" + bind["source"], "target": bind["target"]}]
            and f"{bind['source']}:{bind['target']}" in compose["n8n"]["volumes"],
            "n8n state paths differ from stock")
    REQUIRE(not bridge["binds"] and bridge["depends"] == ["n8n"] and bridge_plan["after"] == [D["N8N_ENGINE"]]
            and bridge["env"] == {"BUNKER_MODULE_SIGNING_KEY": "${module:n8n}", "LISTEN_ADDR": ":8096",
                                  "N8N_BASE_URL": "http://n8n:5678", "N8N_WORKFLOW_MODE": "unenrolled"}
            and bridge_plan["env"] == {"LISTEN_ADDR": "@listen", "N8N_BASE_URL": "@url:" + D["N8N_ENGINE"],
                                       "N8N_WORKFLOW_MODE": bridge["env"]["N8N_WORKFLOW_MODE"]},
            "n8n bridge must project the unenrolled Apple graph, not the enrolled Compose defaults")
    compose_bridge = compose["n8n-bridge"]
    REQUIRE(compose_bridge["depends_on"]["n8n"]["condition"] == "service_healthy"
            and compose_bridge["environment"]["N8N_BASE_URL"] == bridge["env"]["N8N_BASE_URL"]
            and compose_bridge["environment"]["N8N_WORKFLOWS_FILE"] == D["N8N_CATALOG_TARGET"],
            "n8n AMD Compose topology or workflow catalog target changed")
    return {"graph_sha256": APPLE_E4B_GRAPH_SHA, "engine_health": engine_plan["probe"],
            "engine_state_target": bind["target"], "bridge_health": bridge_plan["probe"],
            "bridge_mode": bridge_plan["env"]["N8N_WORKFLOW_MODE"], "f10_workflow_executed": False}


def compare_memory(path, compose, network):
    raw = path.read_bytes()
    REQUIRE(sha256(raw).hexdigest() == APPLE_E4B_GRAPH_SHA, "not the signed RC19 Gemma E4B Full graph")
    stock = json.loads(raw)["installed_routes"]["services"]
    roles = {"memory": D["MEMORY"], D["MEMORY_DB_ALIAS"]: D["MEMORY_DB"],
             D["MEMORY_RUNTIME_ALIAS"]: D["MEMORY_RUNTIME"], "mem0plus-runtime-worker": D["MEMORY_WORKER"]}
    plans = {name: D["memory_service"](role, 18206) for name, role in roles.items()}
    dsn = "postgresql+psycopg://memory:${secret:mem0plus-runtime-db}@mem0plus-runtime-db:5432/memory_runtime"
    REQUIRE(network["internal"] == "true", "AMD Compose no longer declares a private Memory network")
    for name, plan in plans.items():
        service = stock[name]
        uid = {"node": "1000", "999:999": "999", "10001": "10001"}[service["user"]]
        REQUIRE(service["entry"] == plan["entrypoint"] and service["argv"] == plan["argv"]
                and [roles[dep] for dep in service["depends"]] == plan["after"]
                and int(uid) == plan["uid"] == plan["gid"], f"{name} command, dependencies or user differ from Apple")
        mounts = [{"source": "state:" + mount["source"], "target": mount["target"]} for mount in service["binds"]]
        REQUIRE(mounts == plan["mounts"] and all(mount["kind"] == "state" for mount in service["binds"]),
                f"{name} state differs from Apple")
        env = dict(plan["env"])
        if name == "memory":
            REQUIRE(env.pop("BUNKER_MEMORY_HOST") == "0.0.0.0"
                    and env.pop("BUNKER_MEMORY_PORT") == "8092" and plan["port"] == 18206
                    and "Authorization" in service["health"] and "mem0plus-runtime-v1" in service["health"],
                    "Memory provider no longer projects the authenticated Apple probe")
            env["BUNKER_MEMORY_TOKEN"] = "${memory_token}"
        else:
            REQUIRE(plan["port"] is None and compose[name]["networks"] == ["memory-runtime"]
                    and not compose[name].get("ports"), f"{name} must not be published")
            if name == D["MEMORY_DB_ALIAS"]:
                env["POSTGRES_PASSWORD"] = "${secret:mem0plus-runtime-db}"
                REQUIRE(service["socket_tmpfs"] == {"gid": 999, "mode": "0775", "size_bytes": 8 << 20,
                                                    "target": "/var/run/postgresql", "uid": 999}
                        and compose[name]["user"] == "999:999"
                        and any(bind.endswith(":" + D["MEMORY_DB_DATA"]) for bind in compose[name]["volumes"]),
                        "Memory PostgreSQL mount or socket differs")
            else:
                env["MEMORY_RUNTIME_POSTGRES_DSN"] = dsn
                REQUIRE(compose[name]["environment"]["MEMORY_RUNTIME_ENV"] == plan["env"]["MEMORY_RUNTIME_ENV"],
                        f"{name} must use production in AMD Compose")
        REQUIRE(service["env"] == env, f"{name} portable environment differs from Apple")
    REQUIRE(compose["memory"]["depends_on"][D["MEMORY_RUNTIME_ALIAS"]]["condition"] == "service_healthy"
            and compose["mem0plus-runtime-worker"]["command"] == plans["mem0plus-runtime-worker"]["argv"],
            "AMD Compose Memory readiness order or worker command changed")
    return {"graph_sha256": APPLE_E4B_GRAPH_SHA, "roles": {name: {"amd_id": row["id"], "health": row["probe"],
             "published": row["port"] is not None, "image": row["image"]} for name, row in plans.items()},
            "private_runtime_network": True, "backend": D["MEMORY_READY"]["backend"], "installed_f07": False}


def compare_media_library(path, compose, install):
    raw = path.read_bytes()
    REQUIRE(sha256(raw).hexdigest() == APPLE_E4B_GRAPH_SHA, "not the signed RC19 Gemma E4B Full graph")
    apple = json.loads(raw)["installed_routes"]["services"]["media-library"]
    exporter = runpy.run_path(str(ROOT / "build-rc19-apple-mediaman-transport.py"))
    transport = exporter["export"](install)
    stock = {}
    exec(compile(transport, exporter["SOURCE"], "exec"), stock)
    stock["validate"](apple)
    compose_role = compose["media-library"]
    REQUIRE(compose_role["read_only"] == "true"
            and all(any(bind.endswith(suffix) for bind in compose_role["volumes"])
                    for suffix in (":/media:ro", "mediaman-data:/data", "mediaman-backups:/backups"))
            and not compose_role.get("ports"), "AMD Compose Media Library media and state boundary differs")
    for key in ("MEDIA_PATH", "MEDIAMAN_DB_PATH", "MEDIAMAN_BACKUP_DIR", "QDRANT_URL", "MEDIAMAN_HEALTH_REQUIRE_QDRANT"):
        REQUIRE(compose_role["environment"][key] == apple["env"][key], f"Media Library {key} differs from Apple")
    return {"graph_sha256": APPLE_E4B_GRAPH_SHA, "source_sha256": exporter["SOURCE_SHA"],
            "transport_sha256": sha256(transport.encode("utf-8")).hexdigest(), "embedding_model": stock["MODEL"],
            "state": apple["binds"], "container_port": 8002, "relay_port": stock["PORT"],
            "amd_runtime_wiring": "pending", "installed_f09": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ops-root", type=Path, required=True,
                        help="approved Ops checkout containing both Apple Full and AMD Compose")
    parser.add_argument("--apple-graph", type=Path, help="signed RC19 Gemma E4B Full graph for parity checks")
    args = parser.parse_args()
    routes = args.ops_root / "scripts/install/bunker_macos_full_routes.py"
    stock = args.ops_root / "scripts/install/product-11-modules.py"
    compose = args.ops_root / "deployments/appliances/amd395-full/modules.compose.yml"
    tree = ast.parse(routes.read_bytes())
    apple = literal_assignment(tree, "CONTAINERS")
    gateway = literal_assignment(tree, "GATEWAY")
    compose_defs = json.loads(subprocess.check_output(
        ["/usr/bin/ruby", "-ryaml", "-rjson", "-e", COMPOSE_NODES, str(compose)]))
    services = compose_defs["services"]
    checked = {}
    source_only = {}
    for role, (bridge, _, _) in gateway.items():
        REQUIRE(bridge in apple, f"Apple Gateway role {role} has no declared bridge")
        if role not in {"archivarius", "dataclerk"}:
            source_only[role] = {"apple_role": bridge, "amd_compose_bridge": bridge in services}
            continue
        store = role + "-api"
        REQUIRE(store in apple and store in services and bridge not in services[store].get("depends_on", []),
                f"{role} stock store is missing or depends on its own bridge")
        REQUIRE(store in services[bridge]["depends_on"]
                and services[bridge]["depends_on"][store]["condition"] == "service_healthy",
                f"{role} stock bridge no longer follows healthy storage")
        row = D["store_bridge_service"](role, 18203, 18202, "sha256:" + "0" * 64)
        expected = row["store"]
        REQUIRE(services[store]["entrypoint"] == [expected["entrypoint"]],
                f"{role} store entry differs from AMD Compose")
        env = services[store]["environment"]
        for key in (role.upper() + "_DATA_DIR", role.upper() + "_BACKUP_DIR"):
            REQUIRE(env[key] == expected["env"][key]
                    and any(bind.endswith(":" + env[key]) for bind in services[store]["volumes"])
                    and any(mount["target"] == env[key] for mount in expected["mounts"]),
                    f"{role} state paths differ from stock")
        REQUIRE(services[bridge]["environment"][role.upper() + "_URL"] == f"http://{store}:8000",
                f"{role} upstream differs from stock")
        checked[role] = {"store_entrypoint": expected["entrypoint"], "store_health": expected["probe"],
                         "bridge_health": row["probe"], "state_targets": [item["target"] for item in expected["mounts"]]}
        if role == "dataclerk":
            stock_model = {item.arg: ast.unparse(item.value) for item in ast.walk(ast.parse(stock.read_bytes()))
                           if isinstance(item, ast.keyword) and item.arg in {"DATACLERK_SUMMARY_URL", "DATACLERK_SUMMARY_MODEL"}}
            REQUIRE(stock_model == {"DATACLERK_SUMMARY_URL": "gateway_url + '/v1'", "DATACLERK_SUMMARY_MODEL": "model"}
                    and env["DATACLERK_REQUIRE_HYBRID"] == expected["env"]["DATACLERK_REQUIRE_HYBRID"],
                    "stock model or hybrid policy changed")
            REQUIRE(expected["env"]["DATACLERK_SUMMARY_URL"] == "@openai:vulkan"
                    and expected["env"]["DATACLERK_SUMMARY_MODEL"] == "@selected-model",
                    "DataClerk must use the private selected RC19 inference service")
            checked[role]["summary_linux_adapter"] = "selected Vulkan OpenAI endpoint"
    REQUIRE(checked.keys() == {"archivarius", "dataclerk"}, "stock store/bridge role set changed")
    if args.apple_graph:
        checked["n8n"] = compare_n8n(args.apple_graph, services)
        checked["memory"] = compare_memory(args.apple_graph, services, compose_defs["memory_network"])
        checked["media-library"] = compare_media_library(args.apple_graph, services, routes.parent)
        for role in ("n8n", "memory"):
            source_only.pop(role, None)
    print(json.dumps({"result": "draft-parity", "acceptance": False,
                      "sources": {path.name: sha256(path.read_bytes()).hexdigest() for path in (routes, stock, compose)},
                      "verified_contracts": checked, "other_gateway_roles": source_only,
                      "apple_roles": sorted(apple), "amd_compose_roles": sorted(services)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
