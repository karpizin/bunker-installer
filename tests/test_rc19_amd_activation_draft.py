from pathlib import Path
import runpy

import pytest


ROOT = Path(__file__).resolve().parents[1]
A = runpy.run_path(str(ROOT / "build-rc19-amd64-activation-draft.py"))
C = runpy.run_path(str(ROOT / "activate-amd-rc19.py"))
I, D = A["I"], A["D"]


@pytest.fixture
def bindings(monkeypatch, tmp_path):
    additions = A["NEW_TRANSFER"] | {D["WIKI_TRANSPORT"]}
    roles = I["BASE_REQUIRED"] | I["BASE_ACTIVATION_DATA"] | I["FULL_REQUIRED"] | D["WIKI_ROLES"]
    roles |= (I["FULL_ACTIVATION_DATA"] - additions) | {f"model-{name}" for name in I["MODELS"]}
    protocolist = set(I["PROTOCOLIST_MODEL_FILES"])
    roles -= protocolist
    digests = {D["WIKI_EN_SNAPSHOT"]: D["WIKI_EN_SNAPSHOT_SHA"], D["WIKI_E5_WEIGHTS"]: D["WIKI_E5_SHA"],
               D["WIKI_TRANSPORT"]: D["WIKI_TRANSPORT_SHA"], "embedding-model": D["MINILM_SHA"],
               "geo-public-trust": D["GEO_TRUST_SHA"], D["MEDIA_LIBRARY"]: D["MEDIA_CARRIER_SHA"],
               D["MEDIA_TRANSPORT"]: D["MEDIA_TRANSPORT_SHA"], D["OPENCLAW"]: D["OPENCLAW_CARRIER_SHA"],
               D["OPENCLAW_TRANSPORT"]: D["OPENCLAW_TRANSPORT_SHA"],
               D["PROTOCOLIST_API"]: D["PROTOCOLIST_CARRIER_SHA"]}
    configs = {**D["MEMORY_IMAGES"], D["OPENCLAW"]: D["OPENCLAW_IMAGE"], D["MEDIA_LIBRARY"]: D["MEDIA_IMAGE"],
               D["PROTOCOLIST_API"]: D["PROTOCOLIST_IMAGE"], D["N8N_BRIDGE"]: A["BAD_N8N"]}

    def write(filename, names, prefix="fixture"):
        records = []
        for role in sorted(names):
            suffix = ".zim" if role in D["WIKI_ROLES"] else ".bin"
            records.append(f"{role}\t{prefix}/{role}{suffix}\t100\t{digests.get(role, '1' * 64)}"
                           f"\t{configs.get(role, 'sha256:' + '2' * 64)}\n")
        (tmp_path / filename).write_text("".join(records), encoding="ascii")

    write("rc19-amd64-input-bindings.tsv", roles)
    write("rc19-amd64-activation-replacements.tsv", {"wiki-indexer"}, "fixture/wiki-mode-repair")
    write("rc19-amd64-protocolist-addendum.tsv", protocolist)
    write("rc19-amd64-activation-additions.tsv", additions)
    result = A["inputs"](bindings_dir=tmp_path)
    monkeypatch.setitem(I["require_protocolist_models"].__globals__, "PROTOCOLIST_MODEL_PINS_SHA",
                        I["protocolist_model_pins_sha"](result))
    return result


def test_draft_matches_exact_coordinator_coverage_without_approving_a_budget(bindings):
    plan, receipt = A["build"](bindings)
    assert {row["id"] for row in plan["profiles"]["basic"]} == C["BASE_SERVICES"]
    assert {row["id"] for row in plan["profiles"]["full"]} == C["BASE_SERVICES"] | C["FULL_SERVICES"]
    assert receipt["model"] == "gemma-4-e4b-it-q6-k"
    assert receipt["n8n_bridge_requires_replacement"] is True
    assert receipt["signable"] is False
    for scope in ("basic", "full"):
        assert set(receipt["profile_inventory"][scope]) == {
            "service_count", "selected_payload_bytes", "native_and_geo_expansion_bytes"}
    assert receipt["pending_amd_transfers"] == ["full-module-registry", "mediaman-apple-transport", "openclaw-apple-transport"]
    for role in receipt["pending_amd_transfers"]:
        assert role in receipt["profile_selections"]["full"]
        assert role not in receipt["profile_selections"]["basic"]
    assert len(bindings) == 70
    assert "wiki-mode-repair" in bindings["wiki-indexer"]["source"]
    assert receipt["profile_selections"]["basic"].count("wiki-en") == 1
    assert not any(role.startswith("protocolist-") for role in receipt["profile_selections"]["basic"])


def test_draft_cannot_use_an_old_or_substituted_pinned_image(bindings):
    bindings["module-openclaw"]["oci_config_digest"] = "sha256:" + "1" * 64
    with pytest.raises(ValueError, match="projected image differs from intake: full/module-openclaw"):
        A["build"](bindings)
