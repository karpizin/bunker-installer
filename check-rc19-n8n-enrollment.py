#!/usr/bin/env python3
"""Qualify the AMD enrollment projection with the exact Apple F10 fixture.

Run inside an owned private loopback namespace. This is a component proof,
not an installed Full acceptance receipt.
"""

import argparse
import ast
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import subprocess
import time


HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))
require = D["require"]
MODEL = "gemma-4-e4b-it-q6-k"
APPLE_ENROLL_SHA = "a1defde48f245a38f8af1aaf5091efed3567f97f45992caed77ecb2e4d999bf3"
APPLE_LANE_SHA = "d46e64b34d377f78bf6e4887bb4d2e0ab00ff724155ded3ba1f66a11535af860"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    with path.open("x", encoding="utf-8") as out:
        json.dump(value, out, sort_keys=True)
        out.write("\n")


def driver_dirs(driver):
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        path = Path(driver.env[key])
        if key == "XDG_RUNTIME_DIR":
            D["owned_state_dir"](path)
        else:
            path.mkdir(mode=0o700)
    (driver.root / "logs").mkdir(mode=0o700)


def pair_start(driver, rows, key):
    alive, entries = {}, {}
    ports = {row["id"]: row["port"] for row in rows}
    for row in rows:
        name = row["id"]
        entry = {"id": name, "kind": "oci", "container": "rc19-" + driver.state["token"] + "-" + name}
        entries[name] = entry
        driver.state["entries"].append(entry)
        D["write_journal"](driver.root, driver.state)
        env = {k: driver.expand(value, row, ports) for k, value in row["env"].items()}
        with (driver.root / "logs" / (name + ".log")).open("xb") as log:
            alive[name] = driver.container(row, entry, [], env, log,
                                           secrets_env={"N8N_ENCRYPTION_KEY": key} if name == D["N8N_ENGINE"] else None)
        deadline = min(driver.deadline, time.monotonic() + 90)
        if driver.n8n_mode == "enrolled":
            driver.n8n_ready(row, entry, deadline, alive[name])
        elif name == D["N8N_ENGINE"]:
            driver.n8n_admin_ready(row, deadline, alive[name])
        else:
            D["probe"](row, deadline, alive[name], None, status=204,
                       headers={D["UNENROLLED_HEADERS"][name]: "unenrolled"})
    return entries


def pair_owner(driver, rows, entries):
    require(D["namespace"]() == driver.netns and all(driver.container_status(entries[r["id"]])[0] == "running" for r in rows),
            "n8n component owner or namespace changed")
    for row in rows:
        inspect, = json.loads(driver.engine("container", "inspect", entries[row["id"]]["container"]).stdout)
        require(inspect["Image"].removeprefix("sha256:") == row["image"].removeprefix("sha256:")
                and inspect["Config"]["Labels"][D["OWNER"]] == driver.state["token"], "n8n container identity changed")


def gateway_request(port, method, path, statuses, body=None, headers=None, token=None):
    headers = {"Content-Type": "application/json", "Connection": "close", **(headers or {})}
    if token:
        headers["Authorization"] = "Bearer " + token
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=180)
    try:
        client.request(method, path, json.dumps(body).encode() if body is not None else None, headers)
        response = client.getresponse()
        require(response.status in statuses, f"Gateway {method} {path}: HTTP {response.status}")
        raw = response.read((1 << 20) + 1)
        require(len(raw) <= 1 << 20, "Gateway reply exceeds fixture bound")
        return response.status, json.loads(raw) if raw else {}
    finally:
        client.close()


def stop_process(process):
    if process is not None and process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=45)


def wait_http(process, port, path, *, field=None):
    end = time.monotonic() + 120
    while time.monotonic() < end:
        require(process.poll() is None, "owned native process exited before readiness")
        try:
            _, body = gateway_request(port, "GET", path, {200})
            if field is None or field(body):
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise ValueError("owned native listener readiness timed out")


def stock_helpers(enroll_path, lane_path):
    require(sha(enroll_path) == APPLE_ENROLL_SHA and sha(lane_path) == APPLE_LANE_SHA,
            "Apple F10 fixture or rubric changed")
    enrollment = runpy.run_path(str(enroll_path))
    tree = ast.parse(lane_path.read_text())
    names = {"CHAT_TOOLS", "WORKFLOW_READ_TOOLS", "AVAILABILITY", "EXECUTIONS"}
    functions = {"chat_tool_availability", "workflow_status_observation"}
    nodes = [node for node in tree.body if
             isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets)
             or isinstance(node, ast.FunctionDef) and node.name in functions]
    scope = {"require": require}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(lane_path), "exec"), scope)
    return enrollment, scope


def main(args):
    os.umask(0o077)
    media, work = args.media.resolve(strict=True), args.work.resolve(strict=True)
    require(work == args.work and not work.is_relative_to(media), "expected owned component outside signed media")
    D["owned_state_dir"](work)
    net = D["namespace"]()
    manifest, _ = I["read_trust"](media, args.manifest_sha256)
    assets = manifest["assets"]
    roles = (D["N8N_ENGINE"], D["N8N_BRIDGE"], "gateway", "vulkan-runtime", "amd-service-plan", manifest["models"][MODEL][0])
    for role in roles:
        I["verify_asset"](media, assets[role])
    plan = D["read_json"](media / assets["amd-service-plan"]["path"], digest=assets["amd-service-plan"]["sha256"])
    rows = {r["id"]: r for r in D["validate_plan"](plan, manifest, "full", MODEL)}
    pair = [rows[name] for name in (D["N8N_ENGINE"], D["N8N_BRIDGE"])]
    ports = {r["id"]: r["port"] for r in rows.values()}
    for port in (ports[D["N8N_ENGINE"]], ports[D["N8N_BRIDGE"]], ports["gateway"], ports["vulkan"]):
        D["free_port"](port)
    stock, lane = stock_helpers(args.apple_enroll, args.apple_lane)
    report = {"result": "fail", "component_only": True, "installed_full": False, "manifest_sha256": args.manifest_sha256,
              "model": MODEL, "candidate_driver_sha256": sha(HERE / "amd395-rc19-activation-driver.py"), "requests": []}
    identity = {"scope": "full", "model": MODEL, "component": "n8n-enrollment"}
    module_secret = secrets.token_hex(32)
    a = None
    key = secrets.token_hex(32)
    b = model_process = gateway_process = None
    phase = "admin_setup"
    try:
        if args.retained_component is None:
            a = D["Driver"](work / "a", media, manifest, identity, net)
            a.n8n_mode = "admin"
            a.module_secret = module_secret
            driver_dirs(a)
            for row in pair:
                (a.state_root / row["id"]).mkdir(mode=0o700, parents=True)
            a.prepare_unenrolled_n8n()
            a.prepare_memory_network()
            for row in pair:
                a.load_service_image(row["id"], a.asset(row["id"]), row["image"])
            admin_entries = pair_start(a, pair, key)
            def verify_admin(*_):
                pair_owner(a, pair, admin_entries)
            ready = {"state_root": str(a.state_root), "medium": str(media), "admin_port": ports[D["N8N_ENGINE"]]}
            phase = "stock_enrollment"
            enrolled = stock["enroll"]({}, ready, {}, work / "private", "amd-rc19-f10", verify=verify_admin)
            write(work / "enrollment.json", enrolled)
            require(enrolled["result"] == "pass", "Apple stock enrollment did not pass; see enrollment.json")
            a.stop(pair)
            origin, config = a.state_root, work / "private/n8n-config.private.json"
        else:
            phase = "retained_component_preflight"
            retained = D["owned_state_dir"](args.retained_component)
            require(retained != work and sha(retained / "receipt.json") == args.retained_receipt_sha256,
                    "first component refusal changed")
            previous = json.loads((retained / "receipt.json").read_bytes())
            require(previous["result"] == "fail" and previous["failed_at"] == "enrolled_resume"
                    and previous["owned_stop_verified"] is True and previous["manifest_sha256"] == args.manifest_sha256
                    and not previous.get("workflow_executed"), "only a cleanly stopped pre-execution component may be resumed")
            for name in ("a", "b"):
                journal = D["read_json"](retained / name / "driver-state.json")
                require(journal["identity"] == identity and len(journal["entries"]) == 2 and
                        all(entry["stopped"] for entry in journal["entries"]), "retained component was not stopped")
            origin, config = retained / "a/state", retained / "private/n8n-config.private.json"
            enrolled = D["read_json"](retained / "enrollment.json", digest=args.retained_enrollment_sha256)
            require(enrolled["result"] == "pass", "retained stock enrollment did not pass")
            engine_config = origin / "n8n-engine/n8n-data/config"
            info = engine_config.lstat()
            require(engine_config.resolve(strict=True) == engine_config and info.st_uid == os.geteuid()
                    and info.st_mode & 0o777 == 0o600, "retained n8n engine key is not private")
            key = D["read_json"](engine_config)["encryptionKey"]
            require(isinstance(key, str) and len(key) >= 32, "retained n8n encryption key is missing")
            report["retained_enrollment_sha256"] = args.retained_enrollment_sha256
            report["previous_refusal_sha256"] = args.retained_receipt_sha256
        report["admin_stopped"] = True
        phase = "enrolled_resume"
        b = D["Driver"](work / "b", media, manifest, identity, net, resume_state=origin)
        b.module_secret = module_secret
        b.n8n_mode = "enrolled"
        b.n8n_enrollment = D["read_n8n_config"](config)
        driver_dirs(b)
        b.prepare_resume_podman_runtime()
        b.prepare_enrolled_n8n(pair)
        entries = pair_start(b, pair, key)
        pair_owner(b, pair, entries)
        D["free_port"](ports[D["N8N_ENGINE"]])
        report["editor_not_published"] = True
        phase = "native_core_and_model"
        native = b.root / "native"
        D["unpack"](b.asset("vulkan-runtime"), native, "vulkan", rows["vulkan"]["expand_bytes"], b.deadline)
        model_path = native / "vulkan/llama-server"
        core = b.root / "gateway"
        with core.open("xb") as output:
            I["verify_asset"](media, assets["gateway"], output)
        core.chmod(0o700)
        registry = b.root / "registry/n8n"
        registry.mkdir(mode=0o700, parents=True)
        raw = args.enrolled_definition.read_bytes()
        document = {"n8n_enrolled": {"sha256": hashlib.sha256(raw).hexdigest(), "text": raw.decode()}}
        (registry / "module.yaml").write_bytes(D["enrolled_n8n_definition"](document, ports[D["N8N_BRIDGE"]]))
        model_argv = [str(model_path), *(b.expand(v, rows["vulkan"], ports) for v in rows["vulkan"]["argv"])]
        with (b.root / "logs/vulkan.log").open("xb") as log:
            model_process = subprocess.Popen(model_argv, cwd=b.root, env=b.env | {"LD_LIBRARY_PATH": str(model_path.parent)},
                                             stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        wait_http(model_process, ports["vulkan"], "/v1/models", field=lambda body: [x["id"] for x in body["data"]] == [MODEL])
        auth = b.root / "auth"
        auth.mkdir(mode=0o700)
        env = b.env | {k: b.expand(v, rows["gateway"], ports) for k, v in rows["gateway"]["env"].items()}
        env.update(BUNKER_MODULES_DIR=str(registry.parent), BUNKER_AUTH_DB_PATH=str(auth / "auth-db"),
                   BUNKER_BOOTSTRAP_TOKEN_FILE=str(auth / "bootstrap"), CHANNELS_DB_PATH=str(auth / "channels-db"),
                   BUNKER_MODULE_TOKEN_SECRET=b.module_secret, BUNKER_INSTALLED_N8N_TOOLS_ENABLED="true",
                   BUNKER_INSTALLED_CODER_TOOL_ENABLED="false")
        with (b.root / "logs/gateway.log").open("xb") as log:
            gateway_process = subprocess.Popen([str(core)], cwd=b.root, env=env, stdin=subprocess.DEVNULL,
                                               stdout=log, stderr=log, start_new_session=True)
        wait_http(gateway_process, ports["gateway"], "/v1/auth/bootstrap", field=lambda body: body.get("bootstrap_user_reserved") is True)
        _, owner = gateway_request(ports["gateway"], "POST", "/v1/auth/register", {200, 201},
                                   {"username": "rc19_n8n_qa_owner", "display_name": "RC19 synthetic owner", "password": secrets.token_urlsafe(24) + "aC9!",
                                    "client_type": "web", "bootstrap_token": (auth / "bootstrap").read_text().strip()})
        token = owner["token"]
        require(owner["user"]["user_id"] == b.installed_owner, "Gateway did not register the reserved owner")

        def call(method, path, statuses, body=None, headers=None):
            pair_owner(b, pair, entries)
            status, data = gateway_request(ports["gateway"], method, path, statuses, body, headers, token)
            report["requests"].append({"method": method, "path": path, "http": status})
            return status, data

        def history():
            pair_owner(b, pair, entries)
            script = lane["EXECUTIONS"].replace("port:5678", "port:" + str(ports[D["N8N_ENGINE"]]))
            payload = {"key": json.loads(config.read_bytes())["api_key"], "workflow": enrolled["workflow_id"]}
            result = subprocess.run([*b.engine_prefix("oci"), "exec", "-i", entries[D["N8N_ENGINE"]]["container"], "node", "-e", script],
                                    input=json.dumps(payload).encode(), env=b.engine_env("oci"), capture_output=True, timeout=10)
            require(result.returncode == 0 and len(result.stdout) <= 4096, "owned n8n history not readable")
            return json.loads(result.stdout)

        phase = "stock_workflow_execution"
        verdict = stock["execute_local_fixture"](call, enrolled, observe_execution=history)
        write(work / "execution.json", verdict)
        report.update({k: v for k, v in verdict.items() if k != "result"})
        phase = "n8n_chat_tools"
        _, capabilities = call("GET", "/capabilities", {200})
        report["chat_tools"] = lane["chat_tool_availability"](capabilities)
        require(all(value == "available" for value in report["chat_tools"].values()), "not all five installed n8n tools are available")
        phase = "workflow_status_tool"
        _, reply = call("POST", "/api/chat", {200}, {"message": "Use n8n.get_workflow_status to check whether bunker-macos-qa-receipt is active. Do not propose or execute a workflow.", "max_steps": 4})
        proof = lane["workflow_status_observation"](reply)
        report["workflow_status_chat"] = proof
        require(proof["completed"] and proof["status_tool_used"] and proof["only_workflow_reads"], "stock chat did not perform the read-only status check")
        executions = history()
        require(len(executions) == 1 and executions[0]["id"] == verdict["execution_id"] and executions[0]["status"] == "success"
                and executions[0]["finished"] is True, "status chat changed the execution history")
        report["result"] = "pass"
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, http.client.HTTPException, subprocess.SubprocessError) as error:
        report.update(failed_at=phase, first_refusal=str(error) if type(error) is ValueError else type(error).__name__)
    finally:
        stop_process(gateway_process)
        stop_process(model_process)
        try:
            if b is not None:
                b.stop(pair)
            if a is not None:
                a.stop(pair)
            report["owned_stop_verified"] = True
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            report.update(result="fail", stop_refusal=type(error).__name__)
        write(work / "receipt.json", report)
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["result"] == "pass" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("media", "work", "apple-enroll", "apple-lane", "enrolled-definition"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--retained-component", type=Path)
    parser.add_argument("--retained-receipt-sha256")
    parser.add_argument("--retained-enrollment-sha256")
    raise SystemExit(main(parser.parse_args()))
