#!/usr/bin/env python3
"""Run the stock F10 fixture against the owned signed AMD Full generations."""

import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE / "check-rc19-n8n-enrollment.py"))
D, I, require, sha = (H[name] for name in ("D", "I", "require", "sha"))
MODEL = H["MODEL"]


def main(args):
    os.umask(0o077)
    stage = D["owned_state_dir"](args.stage)
    prepared = stage / "full-prepared"
    runtime = stage / "r" / args.run_id
    manifest, _ = I["read_trust"](prepared, args.manifest_sha256)
    assets = manifest["assets"]
    require(sha(HERE / "amd395-rc19-activation-driver.py") == assets["amd-activation-driver"]["sha256"] and
            os.statvfs(prepared / "payload").f_flag & os.ST_RDONLY, "wrong signed Full driver or payload binding")
    plan = D["read_json"](prepared / assets["amd-service-plan"]["path"], digest=assets["amd-service-plan"]["sha256"])
    rows = {r["id"]: r for r in D["validate_plan"](plan, manifest, "full", MODEL)}
    pair = [rows[name] for name in (D["N8N_ENGINE"], D["N8N_BRIDGE"])]
    ports = {r["id"]: r["port"] for r in rows.values()}
    activation = D["read_json"](runtime / "activation.json")
    journal = D["read_json"](runtime / D["JOURNAL"])
    identity = {"release": "v1.2.0-rc19", "prepared": str(prepared), "scope": "full", "model": MODEL,
                "manifest_sha256": args.manifest_sha256, "run_id": args.run_id}
    origin = stage / "r" / activation.get("state_run_id", args.run_id) / "state"
    namespace = D["namespace"]()
    driver = D["Driver"](runtime, prepared, manifest, identity, namespace,
                         resume_state=origin if "resumed_from" in activation else None)
    driver.state = journal
    entries = {row["id"]: row for row in journal["entries"]}
    mode = "admin" if args.action == "enroll" else "enrolled"
    stock, lane = H["stock_helpers"](args.apple_enroll, args.apple_lane)
    report = {"result": "fail", "manifest_sha256": args.manifest_sha256, "model": MODEL, "run_id": args.run_id,
              "state_root": str(origin), "mode": mode, "requests": []}

    def verify(*_):
        current = D["read_json"](runtime / "activation.json")
        require(current == activation and current["phase"] == "active" and current["first_failure"] is None
                and current.get("n8n_mode") == mode and current["identity"] == journal["identity"] == identity
                and D["read_json"](runtime.parent / "active-run.json")["run"] == identity
                and journal["namespace"] == namespace == D["namespace"](), "wrong owned Full n8n generation")
        require(len(entries) == 34 and all(not row.get("stopped") for row in entries.values()), "Full is not fully active")
        for name in ("gateway", "console", "vulkan"):
            row = entries[name]
            require(D["owned_proc"](row["pid"], journal["token"] + "-" + name)
                    and D["proc_fields"](row["pid"])[2] == row["ticks"], "wrong native Full owner")
        H["pair_owner"](driver, pair, entries)

    phase = "owned_full"
    try:
        verify()
        _, health = H["gateway_request"](ports["gateway"], "GET", "/health/ready", {200})
        require(health["status"] == "ready", "installed Full is not ready")
        _, version = H["gateway_request"](ports["gateway"], "GET", "/version", {200})
        require(version["commit"] == manifest["core_revision"], "installed Core differs from signed candidate")
        owner = D["read_json"](stage / "owner.json")
        require(owner["username"] == "amd_full_qa_owner", "wrong synthetic Full owner")
        _, auth = H["gateway_request"](ports["gateway"], "POST", "/v1/auth/login", {200}, owner | {"client_type": "web"})
        token = auth["token"]

        def call(method, path, statuses, body=None, headers=None):
            verify()
            status, data = H["gateway_request"](ports["gateway"], method, path, statuses, body, headers, token)
            report["requests"].append({"method": method, "path": path, "http": status})
            return status, data

        private = stage / "n8n-private"
        if args.action == "enroll":
            phase = "unenrolled_catalog"
            _, listing = call("GET", "/v1/modules/n8n/workflows", {200})
            require(not listing.get("workflows", listing.get("result", {}).get("workflows")), "unexpected workflows before enrollment")
            phase = "stock_enrollment"
            ready = {"state_root": str(origin), "medium": str(prepared), "admin_port": ports[D["N8N_ENGINE"]]}
            enrolled = stock["enroll"]({}, ready, {}, private, args.run_id, verify=verify)
            H["write"](stage / "n8n-enrollment.json", enrolled)
            require(enrolled["result"] == "pass", "stock enrollment did not pass; see n8n-enrollment.json")
            report.update(result="pass", default_catalog_empty=True, enrollment_sha256=sha(stage / "n8n-enrollment.json"))
        else:
            phase = "enrolled_resume"
            require("resumed_from" in activation and activation.get("state_run_id"), "enrolled Full is not a resume")
            predecessor = D["read_json"](stage / "r" / activation["resumed_from"] / "activation.json")
            require(predecessor["phase"] == "stopped" and predecessor["first_failure"] is None and predecessor.get("n8n_mode") == "admin"
                    and predecessor["identity"]["manifest_sha256"] == args.manifest_sha256, "previous editor generation not cleanly stopped")
            D["free_port"](ports[D["N8N_ENGINE"]])
            report["editor_not_published"] = True
            enrollment = D["read_json"](stage / "n8n-enrollment.json")
            config = private / "n8n-config.private.json"
            require(sha(config) == sha(runtime / "n8n-config.private.json"), "enrollment config differs from actual resumed generation")

            def history():
                verify()
                script = lane["EXECUTIONS"].replace("port:5678", "port:" + str(ports[D["N8N_ENGINE"]]))
                data = {"key": json.loads(config.read_bytes())["api_key"], "workflow": enrollment["workflow_id"]}
                result = subprocess.run([*driver.engine_prefix("oci"), "exec", "-i", entries[D["N8N_ENGINE"]]["container"], "node", "-e", script],
                                        input=json.dumps(data).encode(), env=driver.engine_env("oci"), capture_output=True, timeout=10)
                require(result.returncode == 0 and len(result.stdout) <= 4096, "installed n8n execution history not readable")
                return json.loads(result.stdout)

            phase = "workflow_execution"
            execution = stock["execute_local_fixture"](call, enrollment, observe_execution=history)
            report.update({k: v for k, v in execution.items() if k != "result"})
            H["write"](stage / "n8n-execution.json", execution)
            phase = "n8n_chat_tools"
            _, capabilities = call("GET", "/capabilities", {200})
            report["chat_tools"] = lane["chat_tool_availability"](capabilities)
            require(all(val == "available" for val in report["chat_tools"].values()), "not all five installed n8n tools are available")
            phase = "workflow_status_tool"
            _, reply = call("POST", "/api/chat", {200}, {"message": "Use n8n.get_workflow_status to check whether bunker-macos-qa-receipt is active. Do not propose or execute a workflow.", "max_steps": 4})
            proof = lane["workflow_status_observation"](reply)
            report["workflow_status_chat"] = proof
            require(proof["completed"] and proof["status_tool_used"] and proof["only_workflow_reads"], "stock chat did not perform read-only workflow status")
            final = history()
            require(len(final) == 1 and final[0]["id"] == execution["execution_id"] and final[0]["status"] == "success"
                    and final[0]["finished"] is True, "status chat changed the execution history")
            report["result"] = "pass"
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        report.update(failed_at=phase, first_refusal=str(error) if type(error) is ValueError else type(error).__name__)
    H["write"](stage / ("F10-" + args.action + ".json"), report)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["result"] == "pass" else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("enroll", "execute"))
    parser.add_argument("--stage", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--apple-enroll", type=Path, required=True)
    parser.add_argument("--apple-lane", type=Path, required=True)
    raise SystemExit(main(parser.parse_args()))
