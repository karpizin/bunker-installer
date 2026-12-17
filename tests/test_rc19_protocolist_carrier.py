import hashlib
import io
from pathlib import Path
import runpy
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "repair-rc19-protocolist-carrier.py"))
B = runpy.run_path(str(ROOT / "reassemble-rc19-amd64-protocolist.py"))


def entry(path, data=None):
    item = tarfile.TarInfo(path)
    item.mode = 0o700 if data is None else 0o600
    item.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
    item.size = len(data or b"")
    return item, data


def test_permissions_overlay_preserves_bytes_and_limits_scope():
    paths = {
        **{root: entry(root) for root in R["ROOTS"]},
        "app/src/bunker_protocolist/api.py": entry("app/src/bunker_protocolist/api.py", b"api fixture"),
        "app/src/bunker_protocolist/worker.py": entry("app/src/bunker_protocolist/worker.py", b"worker fixture"),
    }
    layer, changed = R["permissions_layer"](paths)
    with tarfile.open(fileobj=io.BytesIO(layer)) as archive:
        assert set(archive.getnames()) == set(changed) == set(paths)
        for path, (original, body) in paths.items():
            member = archive.getmember(path)
            assert member.uid == original.uid == 0 and member.gid == 999
            assert member.mode == (0o750 if body is None else 0o640)
            if body is not None:
                assert archive.extractfile(member).read() == body
                assert changed[path]["sha256"] == hashlib.sha256(body).hexdigest()


def test_overlay_does_not_skip_missing_component_entry():
    with pytest.raises(ValueError, match="expected frozen permissions failure"):
        R["permissions_layer"]({root: entry(root) for root in R["ROOTS"]})


@pytest.mark.parametrize("bad", [None, "gemma_inference", "deadline_attached_to_report", "owned_stop_verified",
                                 "component_only", "worker_observed_input_budget", "output_tokens",
                                 "carrier_source", "requested_output_language"])
def test_reassembly_demands_real_gemma_qualification(bad):
    driver = B["D"]
    receipt = {"result": "pass", "owned_stop_verified": True, "component_only": True, "installed": False,
               "module-protocolist_ready": True, "protocolist-worker_ready": True, "gateway_started": True,
               "gemma_inference": True, "selected_model_config_only": driver["OPENCLAW_MODEL"],
               "carrier_sha256": driver["PROTOCOLIST_CARRIER_SHA"], "carrier_config": driver["PROTOCOLIST_IMAGE"],
               "carrier_source": B["SUMMARY"]["SOURCE"], "requested_output_language": "en",
               "worker_observed_input_budget": 16_384, "output_tokens": 4_096, "deadline_attached_to_report": True,
               "grant_mount_worker_only": True, "models_read_only": True, "gateway_worker_calls": 1,
               "summary_sha256": "a" * 64}
    if bad is None:
        B["qualified_repair"](receipt)
    else:
        receipt[bad] = False
        with pytest.raises(ValueError, match=bad):
            B["qualified_repair"](receipt)
