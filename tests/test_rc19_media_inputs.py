import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / "prepare-rc19-amd64-media-inputs.py"))
A, D, I, R = (P[key] for key in ("A", "D", "I", "R"))
BRIDGE, ENGINE = P["BRIDGE"], P["ENGINE"]
STAGE = runpy.run_path(str(ROOT / "stage-amd-rc19-payload.py"))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def json_file(path, doc):
    path.write_text(json.dumps(doc), encoding="ascii")


def image(path, config):
    raw = json.dumps(config).encode("ascii")
    with tarfile.open(path, "w") as archive:
        for name, body in (("config.json", raw), ("manifest.json", b'[{"Config":"config.json","Layers":[]}]')):
            member = tarfile.TarInfo(name)
            member.size = len(body)
            archive.addfile(member, io.BytesIO(body))
    return "sha256:" + sha(raw)


def row_line(row):
    return "\t".join(str(row[key]) for key in ("role", "source", "size_bytes", "sha256")) + (
        "\t" + (row["oci_config_digest"] or "-") + "\n")


@pytest.fixture
def intake(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    source, bindings, work, output = (root / "incoming", root / "bindings", root / "incoming" / "repair", root / "output")
    for path in (source, bindings, work, output):
        path.mkdir(mode=0o700)

    def make_row(role, rel, settings=None):
        path = source / rel
        path.parent.mkdir(exist_ok=True)
        if settings is not None:
            config = image(path, {"os": "linux", "architecture": "amd64", "config": settings})
        else:
            path.write_bytes(role.encode("ascii"))
            config = None
        return {"role": role, "source": rel, "size_bytes": path.stat().st_size, "sha256": sha(path.read_bytes()),
                "oci_config_digest": config}

    additions = A["NEW_TRANSFER"] | {D["WIKI_TRANSPORT"]}
    protocolist = set(I["PROTOCOLIST_MODEL_FILES"])
    roles = (I["BASE_REQUIRED"] | I["BASE_ACTIVATION_DATA"] | I["FULL_REQUIRED"] | I["FULL_ACTIVATION_DATA"]
             | D["WIKI_ROLES"] | {f"model-{name}" for name in I["MODELS"]})
    oci = set(D["MEMORY_IMAGES"]) | {
        "aura-home-console", "coder-job", "embeddings", "kiwix", "module-archivarius", "module-aura-home",
        "module-dataclerk", "module-geo", "module-mcp-adapter", "module-media-library", "module-openclaw",
        "module-protocolist", ENGINE, "piper", "qdrant", "valhalla", "whisper", "wiki-indexer",
    }
    pins = {}
    for role in sorted(roles - {BRIDGE}):
        suffix = ".zim" if role in D["WIKI_ROLES"] else ".tar" if role in oci else ".bin"
        pins[role] = make_row(role, "payload/" + role + suffix, {"fixture": role} if role in oci else None)
    pins[BRIDGE] = {"role": BRIDGE, "source": "payload/original-n8n.tar", "size_bytes": R["PARENT_BYTES"],
                    "sha256": I["N8N_UNUSABLE_ARCHIVE"], "oci_config_digest": I["N8N_UNUSABLE_CONFIG"]}

    def write(filename, rows):
        (bindings / filename).write_text("".join(row_line(row) for row in rows), encoding="ascii")

    write("rc19-amd64-input-bindings.tsv", [pins[r] for r in sorted(roles - additions - protocolist)])
    write("rc19-amd64-activation-replacements.tsv", [pins["wiki-indexer"]])
    write("rc19-amd64-protocolist-addendum.tsv", [pins[r] for r in sorted(protocolist)])
    write("rc19-amd64-activation-additions.tsv", [pins[r] for r in sorted(additions)])

    digest_roles = {"WIKI_EN_SNAPSHOT_SHA": D["WIKI_EN_SNAPSHOT"], "WIKI_E5_SHA": D["WIKI_E5_WEIGHTS"],
                    "WIKI_TRANSPORT_SHA": D["WIKI_TRANSPORT"], "MINILM_SHA": "embedding-model",
                    "GEO_TRUST_SHA": "geo-public-trust", "MEDIA_CARRIER_SHA": D["MEDIA_LIBRARY"],
                    "MEDIA_TRANSPORT_SHA": D["MEDIA_TRANSPORT"], "OPENCLAW_CARRIER_SHA": D["OPENCLAW"],
                    "OPENCLAW_TRANSPORT_SHA": D["OPENCLAW_TRANSPORT"], "PROTOCOLIST_CARRIER_SHA": D["PROTOCOLIST_API"]}
    config_roles = {"MEDIA_IMAGE": D["MEDIA_LIBRARY"], "OPENCLAW_IMAGE": D["OPENCLAW"],
                    "PROTOCOLIST_IMAGE": D["PROTOCOLIST_API"]}
    test_pins = {name: pins[role]["sha256"] for name, role in digest_roles.items()}
    test_pins.update({name: pins[role]["oci_config_digest"] for name, role in config_roles.items()})
    test_pins["MEMORY_IMAGES"] = {role: pins[role]["oci_config_digest"] for role in D["MEMORY_IMAGES"]}
    for name, value in test_pins.items():
        monkeypatch.setitem(D, name, value)
        monkeypatch.setitem(D["validate_plan"].__globals__, name, value)
    for installer in (I, STAGE["INSTALL"]):
        monkeypatch.setitem(installer["require_protocolist_models"].__globals__, "PROTOCOLIST_MODEL_PINS_SHA",
                            I["protocolist_model_pins_sha"](pins))
    pair_engine = {key: pins[ENGINE][key] for key in ("sha256", "oci_config_digest")}
    monkeypatch.setitem(R, "ENGINE_PIN", pair_engine)
    bridge_row = make_row(BRIDGE, "repair/n8n.tar", {"User": "module", "Entrypoint": [R["BRIDGE_ENTRY"]],
                          "WorkingDir": "/", "Labels": {"org.opencontainers.image.revision": R["BRIDGE_SOURCE"]}})
    bridge = {key: bridge_row[key] for key in ("sha256", "oci_config_digest")}
    (work / "module-n8n-binding.tsv").write_text(row_line(bridge_row), encoding="ascii")
    json_file(work / "repair-receipt.json", bridge | {
        "archive": str(source / bridge_row["source"]), "size_bytes": bridge_row["size_bytes"],
        "parent_sha256": pins[BRIDGE]["sha256"], "parent_config": pins[BRIDGE]["oci_config_digest"],
        "source_revision": R["BRIDGE_SOURCE"], "binary_sha256": R["BRIDGE_BINARY_SHA"], "installed": False,
    })
    json_file(work / "pair-receipt.json", {"proof": "component_only", "installed": False, "workflow_executed": False,
              "engine": pair_engine, "bridge": bridge, "ports": R["P"]["PORTS"], "engine_ready": True,
              "bridge_ready": True, "mode": "unenrolled", "result": "pass", "owned_stop_verified": True})
    return (source, bindings, work, output), pins, bridge_row


def test_qualified_pair_updates_only_bridge_and_feeds_staging(intake):
    args, original, bridge = intake
    source, bindings, _, output = args
    controls = {path: path.read_bytes() for path in bindings.iterdir()}
    handoff = P["prepare"](*args)
    assert handoff["status"] == "ready_for_staging"
    assert handoff["verified_input_count"] == 70
    assert handoff["model"] == D["OPENCLAW_MODEL"]
    assert not handoff["signed"] and not handoff["installed"] and not handoff["services_started"]
    assert handoff == json.loads((output / "handoff.json").read_bytes())
    assert all(sha((output / name).read_bytes()) == digest for name, digest in handoff["files_sha256"].items())
    observed = list(P["V"]["parse_bindings"]((output / "input-bindings.tsv").read_text().splitlines()))
    assert {row["role"]: row for row in observed} == original | {BRIDGE: bridge}
    old, _ = A["build"](original)
    plan = json.loads((output / "amd395-rc19-services.json").read_bytes())
    assert plan["profiles"]["basic"] == old["profiles"]["basic"]
    assert [(before["id"], after["id"]) for before, after in zip(old["profiles"]["full"], plan["profiles"]["full"])
            if before != after] == [(BRIDGE, BRIDGE)]
    assert all(path.read_bytes() == raw for path, raw in controls.items())
    media = output.parent / "media"
    media.mkdir(mode=0o700)
    staged = STAGE["stage"](source, media, observed, json.loads((output / "input-readback.json").read_bytes()))
    assert len(staged["assets"]) == 70 and not staged["signed"]


@pytest.mark.parametrize(("filename", "key", "value", "error"), [
    ("pair-receipt.json", "result", "fail", "pair receipt differs: result"),
    ("pair-receipt.json", "workflow_executed", 0, "pair receipt differs: workflow_executed"),
    ("pair-receipt.json", "owned_stop_verified", False, "pair receipt differs: owned_stop_verified"),
    ("pair-receipt.json", "engine", {}, "pair receipt differs: engine"),
    ("pair-receipt.json", "bridge", {}, "pair receipt differs: bridge"),
    ("repair-receipt.json", "source_revision", "different", "repair receipt differs: source_revision"),
])
def test_refuse_unqualified_or_unbound_receipts(intake, filename, key, value, error):
    args, _, _ = intake
    path = args[2] / filename
    json_file(path, json.loads(path.read_bytes()) | {key: value})
    with pytest.raises(ValueError, match=error):
        P["prepare"](*args)
    assert not list(args[3].iterdir())


@pytest.mark.parametrize(("role", "damage", "error"), [
    (BRIDGE, "bytes", "module-n8n: sha256_mismatch"),
    ("wiki-zh", "missing", "wiki-zh: missing_at_bound_path"),
    ("kiwix", "symlink", "kiwix: refused_path"),
    ("kiwix", "pin", "kiwix: config SHA-256 differs"),
])
def test_refuse_missing_or_changed_payload(intake, role, damage, error):
    args, original, bridge = intake
    row = (original | {BRIDGE: bridge})[role]
    path = args[0] / row["source"]
    if damage == "bytes":
        raw = path.read_bytes()
        path.write_bytes(raw[:-1] + b"X")
    elif damage == "missing":
        path.unlink()
    elif damage == "symlink":
        renamed = path.with_suffix(".original")
        path.rename(renamed)
        path.symlink_to(renamed)
    else:
        binding = args[1] / "rc19-amd64-input-bindings.tsv"
        binding.write_text(binding.read_text().replace(row_line(row), row_line(row | {"oci_config_digest": "sha256:" + "0" * 64})))
    with pytest.raises(ValueError, match=error):
        P["prepare"](*args)
    assert not list(args[3].iterdir())
