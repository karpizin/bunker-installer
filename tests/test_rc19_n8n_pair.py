import hashlib
from pathlib import Path
import runpy
import time
from types import SimpleNamespace

import pytest


P = runpy.run_path(str(Path(__file__).resolve().parents[1] / "check-rc19-n8n-pair-wiring.py"))
ENGINE, BRIDGE = P["D"]["N8N_ENGINE"], P["D"]["N8N_BRIDGE"]
ENGINE_PIN = {"sha256": "1" * 64, "oci_config_digest": "sha256:" + "2" * 64}
BRIDGE_PIN = {"sha256": "3" * 64, "oci_config_digest": "sha256:" + "4" * 64}


@pytest.fixture
def harness(tmp_path, monkeypatch):
    calls = []

    class Driver:
        root = tmp_path
        env = {key: tmp_path / key for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR")}
        state = {"token": "0" * 32, "entries": []}
        deadline = time.monotonic() + 360

        def prepare_unenrolled_n8n(self):
            calls.append(("catalog",))

        def engine(self, *args):
            return SimpleNamespace(stdout="true" if args[0] == "info" else f"{args[-1]} linux amd64")

        def load_service_image(self, name, path, digest):
            calls.append(("load", name, path.name, digest))

        def expand(self, value, row, ports):
            return (f"http://127.0.0.1:{ports[value[5:]]}" if value.startswith("@url:") else value)

        def container(self, row, entry, argv, env, log, *, secrets_env):
            assert self.state["entries"][-1] is entry
            calls.append(("start", row["id"], row["uid"], env, secrets_env))
            return lambda: True

        def stop(self, rows):
            calls.append(("stop", [entry["id"] for entry in self.state["entries"]]))

    def probe(row, deadline, alive, special, **options):
        calls.append(("probe", row["id"], row["probe"], options))

    monkeypatch.setitem(P["D"], "free_port", lambda port: calls.append(("port", port)))
    monkeypatch.setitem(P["D"], "write_journal", lambda *_: None)
    monkeypatch.setitem(P["D"], "probe", probe)
    return Driver(), calls


def test_qualifies_pair_in_order_without_claiming_workflow_or_install(harness):
    driver, calls = harness
    result = P["qualify"](driver, Path("engine.tar"), ENGINE_PIN, Path("bridge.tar"), BRIDGE_PIN)
    steps = [event for event in calls if event[0] in {"start", "probe", "stop"}]
    assert steps[0][1:3] == (ENGINE, 1000)
    assert set(steps[0][4]) == {"N8N_ENCRYPTION_KEY"}
    assert steps[1] == ("probe", ENGINE, "/healthz/readiness", {})
    assert steps[2][1:3] == (BRIDGE, 10001)
    assert steps[2][3]["N8N_BASE_URL"] == "http://127.0.0.1:18096"
    assert steps[2][4] is None
    assert steps[3] == ("probe", BRIDGE, "/health/unenrolled", {"status": 204, "headers": {"X-Bunker-N8N-State": "unenrolled"}})
    assert steps[4] == ("stop", [ENGINE, BRIDGE])
    assert result["result"] == "pass" and result["owned_stop_verified"]
    assert result["proof"] == "component_only" and not result["installed"] and not result["workflow_executed"]


def test_failed_engine_never_starts_bridge_and_preserves_first_failure(harness, monkeypatch):
    driver, calls = harness

    def fail(*_args, **_kwargs):
        raise ValueError("first engine refusal")

    monkeypatch.setitem(P["D"], "probe", fail)
    with pytest.raises(ValueError, match="first engine refusal"):
        P["qualify"](driver, Path("engine.tar"), ENGINE_PIN, Path("bridge.tar"), BRIDGE_PIN)
    assert not any(event[0:2] == ("start", BRIDGE) for event in calls)
    assert calls[-1] == ("stop", [ENGINE])


def test_bridge_rejects_bad_original_pin_and_rehashes_replacement(tmp_path):
    root = tmp_path.resolve()
    bridge = root / "bridge.tar"
    raw = b"synthetic corrected carrier"
    bridge.write_bytes(raw)
    config = BRIDGE_PIN["oci_config_digest"]
    args = (bridge, root / "media", root / "runtime")
    with pytest.raises(ValueError, match="root-owned mode 0700"):
        P["bridge_candidate"](*args, P["I"]["N8N_UNUSABLE_ARCHIVE"], config)
    with pytest.raises(ValueError, match="payload SHA-256 differs"):
        P["bridge_candidate"](*args, BRIDGE_PIN["sha256"], config)
    digest = hashlib.sha256(raw).hexdigest()
    assert P["bridge_candidate"](*args, digest, config) == {"sha256": digest, "oci_config_digest": config}
