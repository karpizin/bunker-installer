from copy import deepcopy
from pathlib import Path
import runpy

import pytest


ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / "build-rc19-protocolist-intake.py"))
ROLE = "protocolist-whisper-vad"
SOURCE = "full/protocolist/models/whisper/vad.bin"
SHA = "a" * 64


@pytest.fixture
def intake():
    pin = {"role": ROLE, "size_bytes": 17, "sha256": SHA}
    report = {"release": "v1.2.0-rc19", "target": "linux/amd64", "missing_roles": [ROLE],
              "expected_files": [pin | {"apple_source": SOURCE}]}
    receipt = {"schema": "bunker.amd395-rc19-input-readback/v1", "release": report["release"],
               "target": report["target"], "signed": False, "installed": False, "services_started": False,
               "rows": [pin | {"source": SOURCE, "status": "matched",
                               "observed_sha256": SHA, "oci_config_digest": None}]}
    return report, receipt


def test_addendum_agrees_with_amd_readback(intake):
    report, receipt = intake
    result = P["reviewed_addendum"](report, [], "rc19-intake", receipt)
    assert result == [f"{ROLE}\trc19-intake/{SOURCE}\t17\t{SHA}\t-"]


@pytest.mark.parametrize("changes", [
    {"size_bytes": 18}, {"observed_sha256": "b" * 64}, {"source": "other/vad.bin"},
    {"status": "size_mismatch"}, {"oci_config_digest": "sha256:" + SHA},
])
def test_readback_cannot_substitute_a_file(intake, changes):
    report, receipt = intake
    receipt["rows"][0].update(changes)
    with pytest.raises(ValueError, match="readback differs"):
        P["reviewed_addendum"](report, [], "rc19-intake", receipt)


def test_missing_duplicate_and_wrong_release_rows_refused(intake):
    report, receipt = intake
    for rows in ([], receipt["rows"] * 2):
        with pytest.raises(ValueError, match="exactly once"):
            P["reviewed_addendum"](report, [], "rc19-intake", receipt | {"rows": rows})
    with pytest.raises(ValueError, match="expected an unsigned AMD RC19 input readback"):
        P["reviewed_addendum"](report, [], "rc19-intake", receipt | {"release": "v1.3.0"})


def test_existing_paths_are_not_silently_overwritten(intake):
    report, receipt = intake
    other_role = f"other\trc19-intake/{SOURCE}\t17\t{SHA}\t-"
    with pytest.raises(ValueError, match="invalid or ambiguous binding"):
        P["reviewed_addendum"](report, [other_role], "rc19-intake", receipt)
    bound_report = deepcopy(report)
    bound_report["missing_roles"] = []
    wrong_root = f"{ROLE}\tother/{SOURCE}\t17\t{SHA}\t-"
    with pytest.raises(ValueError, match="outside the reviewed intake root"):
        P["reviewed_addendum"](bound_report, [wrong_root], "rc19-intake", receipt)


@pytest.fixture
def worker_inputs():
    model = "gemma-4-e4b-it-q6-k"
    report = {"release": "v1.2.0-rc19", "target": "linux/amd64", "missing_roles": [],
              "expected_files": [{"role": role, "mount_target": "/models/" + path}
                                 for role, path in P["INSTALL"]["PROTOCOLIST_MODEL_FILES"].items()],
              "worker_contract": {"model": model, "context_tokens": 20992, "max_input_tokens": 16384,
                                  "max_output_tokens": 4096, "input_reserve_tokens": 512,
                                  "auth_mode": "worker-grant", "asr_engine": "whisper-gigaam"}}
    carrier = P["AMD_PROTOCOLIST_CARRIER"]
    image = {"schema": "bunker.amd395-rc19-input-readback/v1", "release": report["release"], "target": report["target"],
             "rows": [{"role": "module-protocolist", "status": "matched", "sha256": carrier,
                       "observed_sha256": carrier, "oci_config_digest": P["AMD_PROTOCOLIST_IMAGE"]}]}
    return report, image, model


def test_wiring_draft_scopes_model_access_to_the_worker(worker_inputs):
    draft = P["wiring_draft"](*worker_inputs)
    api, worker = (draft["services"][role] for role in ("protocolist-api", "protocolist-worker"))
    assert not draft["runtime_verified"] and not draft["installed_acceptance"]
    assert api["generative_model_access"] is False and "grant" not in api
    assert api["mounts"] == worker["mounts"]
    assert len(api["mounts"]) == 12 and all(row["access"] == "ro" for row in api["mounts"][1:])
    assert worker["model"] == "@selected-model" and not worker["grant"]["fallback"]


def test_wiring_rejects_wrong_image_model_or_budget(worker_inputs):
    report, image, model = worker_inputs
    with pytest.raises(ValueError, match="selected RC19 Gemma"):
        P["wiring_draft"](report, image, "qwen")
    wrong_image = deepcopy(image)
    wrong_image["rows"][0]["oci_config_digest"] = "sha256:" + SHA
    with pytest.raises(ValueError, match="reviewed RC19 readback"):
        P["wiring_draft"](report, wrong_image, model)
    wrong_budget = deepcopy(report)
    wrong_budget["worker_contract"]["max_output_tokens"] = 512
    with pytest.raises(ValueError, match="worker settings differ"):
        P["wiring_draft"](wrong_budget, image, model)
    absent_file = report | {"expected_files": report["expected_files"][:-1]}
    with pytest.raises(ValueError, match="all eleven"):
        P["wiring_draft"](absent_file, image, model)
