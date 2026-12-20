from copy import deepcopy
import hashlib
import os
from pathlib import Path
import runpy

import pytest


ROOT = Path(__file__).resolve().parents[1]
V = runpy.run_path(str(ROOT / "verify-rc19-amd64-qualified-successor.py"))
D, I = V["D"], V["I"]


@pytest.mark.parametrize("damage", (None, "copy", "changed-bytes", "signature"))
def test_read_back_seventy_unique_hardlinks(tmp_path, damage):
    source = tmp_path / "source"
    media = tmp_path / "media"
    source.mkdir(mode=0o700)
    media.mkdir(mode=0o700)
    pins, assets = {}, {}
    for index in range(70):
        role = f"fixture-{index}"
        data = role.encode("ascii")
        original = source / role
        original.write_bytes(data)
        relative = f"payload/{role}/{role}"
        target = media / relative
        target.parent.mkdir(parents=True)
        if index == 30 and damage == "copy":
            target.write_bytes(data)
        else:
            os.link(original, target)
        if index == 51 and damage == "changed-bytes":
            target.write_bytes(b"X" + data[1:])
        pin = {"sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}
        pins[role] = pin | {"source": role}
        assets[role] = pin | {"path": relative}
    for index, role in enumerate((I["DRIVER_ROLE"], I["PLAN_ROLE"])):
        relative = f"payload/control-{index}"
        (media / relative).write_bytes(b"control")
        assets[role] = {"path": relative}
    expected = {r["path"] for r in assets.values()}
    if damage == "signature":
        (media / I["SIGNATURE"]).write_bytes(b"unexpected")
        with pytest.raises(ValueError, match="extra or missing files"):
            V["check_media_tree"](media, expected)
    else:
        V["check_media_tree"](media, expected)
        if damage:
            with pytest.raises(ValueError, match="unique owned hardlink" if damage == "copy" else "SHA-256 differs"):
                V["verify_inputs"](source, media, assets, pins)
        else:
            snapshot = {p: p.stat().st_mtime_ns for p in media.rglob("*")}
            assert V["verify_inputs"](source, media, assets, pins) == 70
            assert {p: p.stat().st_mtime_ns for p in media.rglob("*")} == snapshot


def test_profile_comparison_allows_only_the_expected_assets():
    assets = {f"role-{i}": {"path": f"payload/{i}"} for i in range(69)}
    for role in (D["MEDIA_LIBRARY"], I["PLAN_ROLE"], I["DRIVER_ROLE"]):
        assets[role] = {"path": f"payload/{role}", "sha256": "1" * 64}
    old = {"assets": assets, "profiles": {"basic": {"assets": [f"role-{i}" for i in range(20)]},
                                        "full": {"assets": list(assets)}},
           "models": {D["OPENCLAW_MODEL"]: ["role-20"]}}
    new = deepcopy(old)
    for role in (D["MEDIA_LIBRARY"], I["PLAN_ROLE"], I["DRIVER_ROLE"]):
        new["assets"][role]["sha256"] = "2" * 64
    assert V["compare_manifests"](old, new) == (21, 72)
    new["assets"]["role-40"]["path"] = "payload/extra"
    with pytest.raises(ValueError, match="unexpected asset change"):
        V["compare_manifests"](old, new)
