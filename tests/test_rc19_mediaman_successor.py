from copy import deepcopy
from pathlib import Path
import runpy

import pytest


ROOT = Path(__file__).resolve().parents[1]
S = runpy.run_path(str(ROOT / "prepare-rc19-amd64-mediaman-successor.py"))
D, PACK, ROLE = (S[name] for name in ("D", "PACK", "ROLE"))


def qualified():
    return {"result": "pass", "owned_stop_verified": True, "component_only": True, "installed": False,
            "manifest_sha256": S["BASE_MANIFEST"], "tested_media_carrier_sha256": D["MEDIA_CARRIER_SHA"],
            "tested_media_oci_config": D["MEDIA_IMAGE"], "fixture_sha256": S["FIXTURE"],
            "ready_roles": ["qdrant", "embeddings", ROLE], "anonymous_qdrant_http": 401, "anonymous_scan_http": 401,
            "scan": {"status": "completed", "added": 1, "errors": 0},
            "synthetic_enrichment": {"examined": 1, "matched": 1, "errors": 0, "no_match": 0},
            "point_count": 1, "dimensions": 384, "vector_sha256": "b" * 64,
            "inputs": {ROLE: PACK["PARENT_SHA"], D["MEDIA_TRANSPORT"]: D["MEDIA_TRANSPORT_SHA"]},
            "catalog": {"match": True, "id": 1, "stable_id": "media:1", "vector_id": "media_1",
                        "synthetic_provider_record_id": "rc19-synthetic-juniper"}}


@pytest.mark.parametrize("changes", [
    {"result": "refused"}, {"installed": True}, {"point_count": 0},
    {"tested_media_carrier_sha256": PACK["PARENT_SHA"]}, {"manifest_sha256": "0" * 64},
])
def test_qualification_rejects_stale_or_incomplete_component(changes):
    S["check_component"](qualified())
    with pytest.raises(ValueError, match="qualified Media Library component differs"):
        S["check_component"](qualified() | changes)


def test_pinned_receipt_rejects_same_length_substitution(tmp_path):
    receipt = tmp_path / "receipt.json"
    receipt.write_bytes(b'{"pass":true}')
    original = S["digest"](receipt.read_bytes())
    assert S["pinned"](tmp_path, receipt.name, original) == {"pass": True}
    receipt.write_bytes(b'{"fail":true}')
    with pytest.raises(ValueError, match="reviewed SHA-256"):
        S["pinned"](tmp_path, receipt.name, original)


def test_projection_allows_one_full_binding_only(monkeypatch):
    transport = D["MEDIA_TRANSPORT"]
    baseline = {str(n): {"source": str(n)} for n in range(68)}
    baseline[transport] = {"source": "relay", "sha256": D["MEDIA_TRANSPORT_SHA"]}
    baseline[ROLE] = {"source": "old", "sha256": PACK["PARENT_SHA"],
                      "oci_config_digest": "sha256:" + PACK["PARENT_CONFIG"]}
    old = {"profiles": {"basic": [{"id": "qdrant", "image": "baseline"}],
                        "full": [{"id": ROLE, "image": baseline[ROLE]["oci_config_digest"]}]}}
    new = deepcopy(old)
    new["profiles"]["full"][0]["image"] = D["MEDIA_IMAGE"]
    inventory = {"profile_inventory": {"basic": {"service_count": 1}}, "profile_selections": {"basic": ["qdrant"]}}
    monkeypatch.setitem(S["P"]["A"], "build", lambda pins: (new, inventory))
    repaired = {"source": "new", "sha256": D["MEDIA_CARRIER_SHA"], "oci_config_digest": D["MEDIA_IMAGE"]}
    pins, plan, _ = S["successor_plan"](baseline, repaired, old, inventory["profile_inventory"])
    assert pins == baseline | {ROLE: repaired}
    assert plan["profiles"]["basic"] == old["profiles"]["basic"]
    new["profiles"]["basic"][0]["image"] = "substituted"
    with pytest.raises(ValueError, match="Basic or unrelated Full plan changed"):
        S["successor_plan"](baseline, repaired, old, inventory["profile_inventory"])
