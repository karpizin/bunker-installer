import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import tarfile
from subprocess import CalledProcessError
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / "prepare-rc19-amd64-media-inputs.py"))
A, D, I, R = (P[key] for key in ("A", "D", "I", "R"))
BRIDGE, ENGINE = P["BRIDGE"], P["ENGINE"]
STAGE = runpy.run_path(str(ROOT / "stage-amd-rc19-payload.py"))
LAYOUT = runpy.run_path(str(ROOT / "assemble-amd-rc19-layout.py"))
PIPE = runpy.run_path(str(ROOT / "build-rc19-amd64-after-wiki.py"))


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
        path.parent.mkdir(mode=0o700, exist_ok=True)
        if settings is not None:
            config = image(path, {"os": "linux", "architecture": "amd64", "config": settings})
        else:
            if role == D["REGISTRY_ROLE"]:
                modules = {}
                for name, (_, alias, port) in D["STOCK_GATEWAY_ROUTES"].items():
                    endpoint = (f"  endpoint: http://{alias}:{port}\n" if alias is not None
                                else "  endpoint_env: BUNKER_PROTOCOLIST_URL\n")
                    text = f"id: {name}\nsettings:\n{endpoint}"
                    modules[name] = {"sha256": sha(text.encode("ascii")), "text": text}
                monkeypatch.setitem(D["render_module_registry"].__globals__, "STOCK_MODULE_PINS",
                                    {name: row["sha256"] for name, row in modules.items()})
                json_file(path, {"schema": D["REGISTRY_SCHEMA"], "modules": modules})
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
        rel = (f"{PIPE['CONTROL_DIR']}/{PIPE['CONTROLS'][role]}" if role in PIPE["CONTROLS"]
               else "payload/" + role + suffix)
        pins[role] = make_row(role, rel, {"fixture": role} if role in oci else None)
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
    for installer in (I, STAGE["INSTALL"], LAYOUT["STAGE"]["INSTALL"], LAYOUT["MANIFEST"]["INSTALL"]):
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


@pytest.fixture
def fixture_manifest_driver(monkeypatch):
    def load_fixture_driver(path):
        assert Path(path) == ROOT / "amd395-rc19-activation-driver.py"
        return D

    monkeypatch.setitem(LAYOUT["MANIFEST"]["build"].__globals__, "runpy", SimpleNamespace(run_path=load_fixture_driver))
    monkeypatch.setitem(LAYOUT["verified_controls"].__globals__, "PREPARE", P)


@pytest.fixture
def staged_intake(intake, fixture_manifest_driver):
    args, original, bridge = intake
    source, _, _, prepared = args
    P["prepare"](*args)
    media, review = prepared.parent / "media", prepared.parent / "review"
    for path in (media, review):
        path.mkdir(mode=0o700)
    readback = json.loads((prepared / "input-readback.json").read_bytes())
    bindings = list(P["V"]["parse_bindings"]((prepared / "input-bindings.tsv").read_text().splitlines()))
    staged = STAGE["stage"](source, media, bindings, readback)
    receipt = prepared.parent / "stage-receipt.json"
    json_file(receipt, staged)

    return (prepared, media, receipt, review, {"basic": 300, "full": 600}), original | {BRIDGE: bridge}, staged


@pytest.fixture
def pipeline_intake(intake, fixture_manifest_driver, monkeypatch):
    (source, operator, repaired, _), pins, _ = intake
    stage = source / "retained"
    wiki = stage / "wiki-completed"
    runtime = wiki / "run"
    work = source / "candidate"
    for path in (stage, wiki, runtime, work):
        path.mkdir(mode=0o700)
    (stage / PIPE["LOCK"]).touch()
    events = []
    for lang in ("ru", "zh"):
        checkpoint = runtime / "state" / "wiki-indexer" / lang / "checkpoint.json"
        checkpoint.parent.mkdir(parents=True)
        digest = pins["wiki-" + lang]["sha256"]
        json_file(checkpoint, {"language": lang, "complete": True, "initial_start_id": 0,
                               "index_generation": D["WIKI_E5_GENERATION"], "zim_sha256": digest,
                               "next_entry_id": 3, "total_entries": 3, "indexed": 2, "skipped": 1})
        events.append({"phase_result": {"language": lang, "complete": True, "archive_sha256": digest,
                                        "checkpoint_scanned": 3, "archive_entries": 3, "exact_points": 2}})
    events.extend(({"runtime": str(runtime)}, {"result": "full-selected-archives-measured",
                   "installed_acceptance": False, "languages_completed": ["ru", "zh"],
                   "collection": "wikipedia_gen_" + D["WIKI_E5_GENERATION"]}))
    (wiki / "receipt.log").write_text("".join(json.dumps(row) + "\n" for row in events), encoding="ascii")
    json_file(runtime / D["JOURNAL"], {"identity": {"scope": "full", "component": "wiki-index-capacity"},
              "entries": [{"id": name, "kind": "oci", "stopped": True}
                          for name in ("qdrant", D["WIKI_E5_ROLE"], "wiki-indexer", "wiki-indexer")]})
    for role in PIPE["CONTROLS"]:
        rel = pins[role]["source"]
        destination = operator / rel
        destination.parent.mkdir(mode=0o700, exist_ok=True)
        (source / rel).rename(destination)
    for key, value in (("LAYOUT", LAYOUT), ("PREP", P), ("STAGE", STAGE)):
        monkeypatch.setitem(PIPE["build"].__globals__, key, value)
    return (source, stage, wiki, operator, work, {"basic": 300, "full": 600}), repaired, pins


def test_one_command_builds_unsigned_media_and_keeps_each_receipt(pipeline_intake):
    args, repaired, _ = pipeline_intake
    source, stage, _, _, work, _ = args

    def repair(intake, parent, repair_parent, evidence, work_lock):
        assert intake == stage and parent == source / "payload/original-n8n.tar"
        assert repair_parent.parent == evidence == work
        with pytest.raises(PIPE["Busy"]), PIPE["shared_lock"](stage):
            pytest.fail("the shared lock was released before the repair")
        return repaired

    result = PIPE["build"](*args, repair=repair, check_host=lambda: None)
    assert result["result"] == "unsigned_ready_for_review"
    assert result["verified_inputs"] == 70 and not result["signed"] and not result["installed"]
    assert (work / "review" / I["MANIFEST"]).is_file()
    assert not (work / "media" / I["SIGNATURE"]).exists()
    for name in ("wiki-completion.json", "n8n-receipts.json", "prepared/handoff.json",
                 "staging-receipt.json", "build-receipt.json"):
        assert (work / name).is_file()
    with PIPE["shared_lock"](stage):
        pass


@pytest.mark.parametrize("damage", (None, "handoff", "payload"))
def test_resume_enospc_by_hardlink_without_repair(pipeline_intake, monkeypatch, damage):
    args, repaired, pins = pipeline_intake
    source, _, _, _, prior, timeouts = args
    retained_stage = STAGE["stage"]

    def repair(_intake, _parent, repair_parent, _evidence, _lock):
        fixed = repaired.rename(repair_parent / "fixed")
        binding = fixed / "module-n8n-binding.tsv"
        pin, = P["V"]["parse_bindings"](binding.read_text().splitlines())
        archive = fixed / "n8n.tar"
        binding.write_text(row_line(pin | {"source": archive.relative_to(source).as_posix()}), encoding="ascii")
        receipt = fixed / "repair-receipt.json"
        json_file(receipt, json.loads(receipt.read_bytes()) | {"archive": str(archive)})
        return fixed

    def no_space(*_args, **_kwargs):
        raise OSError(errno.ENOSPC, "No space left on device")

    with monkeypatch.context() as broken:
        broken.setitem(STAGE, "stage", no_space)
        with pytest.raises(OSError, match="No space left on device"):
            PIPE["build"](*args, repair=repair, check_host=lambda: None)
    assert STAGE["stage"] is retained_stage
    handoff = prior / "prepared/handoff.json"
    digest = sha(handoff.read_bytes())
    refusal = (prior / "first-refusal.json").read_bytes()
    work = source / "no-copy"
    work.mkdir(mode=0o700)
    if damage == "handoff":
        digest = "f" * 64
    if damage == "payload":
        pin = pins["wiki-zh"]
        (source / pin["source"]).write_bytes(b"x" * pin["size_bytes"])

    def resume():
        return PIPE["build"](*args[:4], work, timeouts, repair=lambda *_: pytest.fail("ran repair again"),
                             check_host=lambda: None, hardlink=True, resume_work=prior, handoff_sha256=digest)

    if damage:
        with pytest.raises(ValueError, match="reviewed SHA-256" if damage == "handoff" else "payload SHA-256"):
            resume()
        assert not (work / "build-receipt.json").exists()
    else:
        result = resume()
        assert result["verified_inputs"] == 70 and result["staging_mode"] == "hardlink"
        assert result["handoff_sha256"] == digest
        assets = json.loads((work / "staging-receipt.json").read_bytes())["assets"]
        bindings = P["V"]["parse_bindings"]((prior / "prepared/input-bindings.tsv").read_text().splitlines())
        for pin in bindings:
            assert (work / "media" / assets[pin["role"]]).samefile(source / pin["source"])
        assert not (work / "media" / I["SIGNATURE"]).exists()
    assert (prior / "first-refusal.json").read_bytes() == refusal


def test_busy_amd_does_not_touch_work_or_run_preflight(pipeline_intake):
    args, _, _ = pipeline_intake
    with (args[1] / PIPE["LOCK"]).open("rb") as running:
        fcntl.flock(running.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(PIPE["Busy"], match="shared run lock is busy"):
            PIPE["build"](*args, repair=lambda *_: pytest.fail("ran repair"),
                          check_host=lambda: pytest.fail("ran preflight"))
    assert not list(args[4].iterdir())


@pytest.mark.parametrize(("damage", "phase", "error", "reason"), [
    ("wiki", "wiki_completion", ValueError, "final RU/ZH Wiki completion receipt"),
    ("repair_exit", "n8n_pair", CalledProcessError, "non-zero exit status"),
    ("pair_receipt", "n8n_pair", ValueError, "n8n pair receipt differs: result"),
    ("sha", "readback", ValueError, "wiki-zh: sha256_mismatch"),
])
def test_one_command_preserves_first_refusal_without_assembling(pipeline_intake, damage, phase, error, reason):
    args, repaired, pins = pipeline_intake
    if damage == "wiki":
        (args[2] / "receipt.log").write_text("{}\n", encoding="ascii")
    elif damage == "pair_receipt":
        path = repaired / "pair-receipt.json"
        json_file(path, json.loads(path.read_bytes()) | {"result": "fail"})
    elif damage == "sha":
        path = args[0] / pins["wiki-zh"]["source"]
        path.write_bytes(b"X" + path.read_bytes()[1:])

    def repair(*_):
        assert damage != "wiki", "repair started before Wiki completed"
        if damage == "repair_exit":
            raise CalledProcessError(2, "mock n8n pair")
        return repaired

    with pytest.raises(error, match=reason):
        PIPE["build"](*args, repair=repair, check_host=lambda: None)
    work = args[4]
    refusal = json.loads((work / "first-refusal.json").read_bytes())
    assert refusal["phase"] == phase and reason in refusal["first_failure"]
    assert not (work / "build-receipt.json").exists()
    assert not (work / "media").exists()
    if phase == "n8n_pair":
        assert not (args[0] / PIPE["CONTROL_DIR"] / "full-module-registry.json").exists()


def test_assemble_both_profiles_into_unsigned_manifest(staged_intake):
    args, pins, staged = staged_intake
    prepared, media, _, review, timeouts = args
    result = LAYOUT["assemble"](*args)
    layout = json.loads((review / "layout.json").read_bytes())
    assert result == json.loads((review / I["MANIFEST"]).read_bytes())
    assert not (review / (I["MANIFEST"] + ".partial")).exists()
    assert result["schema"] == I["ACTIVATION_SCHEMA"]
    assert len(result["assets"]) == 72
    for role, pin in pins.items():
        assert result["assets"][role] == {"path": staged["assets"][role], "size_bytes": pin["size_bytes"],
                                          "sha256": pin["sha256"]}
    controls = {I["DRIVER_ROLE"], I["PLAN_ROLE"]}
    assert (media / I["DRIVER_PATH"]).read_bytes() == (ROOT / "amd395-rc19-activation-driver.py").read_bytes()
    assert (media / I["PLAN_PATH"]).read_bytes() == (prepared / "amd395-rc19-services.json").read_bytes()
    basic = set(layout["profiles"]["basic"]["assets"])
    full = set(layout["profiles"]["full"]["assets"])
    assert basic == I["BASE_REQUIRED"] | I["BASE_ACTIVATION_DATA"] | controls
    assert full == set(layout["assets"]) - {f"model-{model}" for model in I["MODELS"]}
    assert BRIDGE not in basic and BRIDGE in full
    assert len(I["selection"](result, "basic", D["OPENCLAW_MODEL"])) == len(basic) + 1
    assert len(I["selection"](result, "full", D["OPENCLAW_MODEL"])) == 72
    for scope, rows in json.loads((media / I["PLAN_PATH"]).read_bytes())["profiles"].items():
        port = {row["id"]: row["port"] for row in rows}
        assert layout["activation"]["profiles"][scope] == {"gateway_port": port["gateway"],
                                                           "console_port": port["console"], "timeout_seconds": timeouts[scope]}
    assert not (media / I["SIGNATURE"]).exists() and not (media / I["MANIFEST"]).exists()


@pytest.mark.parametrize("damage", (None, "enospc", "stale", "vfs", "shared_store", "running", "busy", "payload"))
def test_qualified_successor_only_stages_after_verified_openclaw(intake, fixture_manifest_driver, monkeypatch, damage):
    S = runpy.run_path(str(ROOT / "build-rc19-amd64-qualified-successor.py"))
    args, original, bridge = intake
    home, _, _, prepared = args
    P["prepare"](*args)
    prepared = prepared.rename(home / "verified-handoff")
    component, registry, work, lock_root = (home / role for role in ("component", "registry", "successor", "lock-root"))
    for path in (component, registry, work, lock_root):
        path.mkdir(mode=0o700)
    (lock_root / PIPE["LOCK"]).touch()
    handoff = sha((prepared / "handoff.json").read_bytes())
    plan = sha((prepared / "amd395-rc19-services.json").read_bytes())
    driver = sha((ROOT / "amd395-rc19-activation-driver.py").read_bytes())
    for name in ("LAYOUT", "PREP", "STAGE"):
        monkeypatch.setitem(PIPE["build"].__globals__, name, {"LAYOUT": LAYOUT, "PREP": P, "STAGE": STAGE}[name])
    monkeypatch.setitem(PIPE, "LAYOUT", LAYOUT)
    monkeypatch.setitem(PIPE, "preflight", lambda: None)
    monkeypatch.setitem(D, "free_port", lambda port: None)
    g = S["build"].__globals__
    for name, value in (("PIPE", PIPE), ("P", P), ("D", D), ("I", I), ("HANDOFF", handoff), ("PLAN", plan), ("DRIVER", driver)):
        monkeypatch.setitem(g, name, value)
    report = {"result": "pass", "component_only": True, "installed": False, "gateway_launched": False,
              "startup_http": 200, "network_none": True, "readonly_root": True, "published_ports": 0,
              "dedicated_overlay": True, "experimental_overlay": False, "storage_driver": "overlay",
              "owned_stop_verified": True, "base_manifest_sha256": S["BASE_MANIFEST"], "handoff_sha256": handoff,
              "plan_sha256": plan, "driver_sha256": driver, "openclaw_carrier_sha256": D["OPENCLAW_CARRIER_SHA"],
              "openclaw_config": D["OPENCLAW_IMAGE"], "transport_sha256": D["OPENCLAW_TRANSPORT_SHA"],
              "observed": {"uid": 1000, "gid": 1000, "model": D["OPENCLAW_MODEL"], "interfaces": ["lo"],
                           "cache_owned": True, "state_owned": True, "disable_flags": True,
                           "anonymous": 403, "wrong_credential": 403, "wrong_model": 403, "foreign_route": 404}}
    if damage == "enospc":
        report.update(result="refused", phase="rootless_image", first_failure="no space left on device")
    if damage == "stale":
        report["handoff_sha256"] = "0" * 64
    if damage == "vfs":
        report["storage_driver"] = "vfs"
    json_file(component / "component-receipt.json", report)
    json_file(component / D["JOURNAL"], {"identity": {"run_id": component.name, "scope": "full",
              "model": D["OPENCLAW_MODEL"], "prepared": str(component / "prepared")}, "entries": [
              {"id": D["OPENCLAW"], "stopped": True, "store": "oci" if damage == "shared_store" else D["OPENCLAW_STORE"]},
              {"id": D["OPENCLAW_RELAY"], "stopped": damage != "running"}]})
    registry_pin = original[D["REGISTRY_ROLE"]]
    registry_path = registry / "registry-readback.json"
    json_file(registry_path, {"result": "pass", "installed": False, "component_only": True, "gateway_launched": False,
                              "full_only": True, "original_asset_hardlink_verified": True, "manifest_sha256": S["BASE_MANIFEST"],
                              "handoff_sha256": handoff, "driver_sha256": S["REGISTRY_DRIVER"], "registry_sha256": registry_pin["sha256"],
                              "registry_size": registry_pin["size_bytes"], "routes": list(D["STOCK_GATEWAY_ROUTES"]),
                              "dedicated_bindings": ["coder", "memory", "openclaw"],
                              "negative_cases": {"altered_definition": "refused", "duplicate_port": "refused"}})
    monkeypatch.setitem(g, "REGISTRY", sha(registry_path.read_bytes()))

    def run():
        return S["build"](home, lock_root, prepared, component, registry, work,
                          sha((component / "component-receipt.json").read_bytes()))

    if damage == "busy":
        with PIPE["shared_lock"](lock_root), pytest.raises(PIPE["Busy"]):
            run()
        assert not any(work.iterdir())
    elif damage:
        if damage == "payload":
            path = home / original["wiki-zh"]["source"]
            path.write_bytes(b"X" + path.read_bytes()[1:])
        with pytest.raises(ValueError):
            run()
        assert (work / "first-refusal.json").is_file()
        assert not (work / "review" / I["MANIFEST"]).exists()
        if damage != "payload":
            assert not (work / "media").exists()
    else:
        result = run()
        assert result["result"] == "unsigned_ready_for_review" and result["verified_inputs"] == 70
        assert result["staging_mode"] == "hardlink" and not result["signed"] and not result["installed"]
        manifest = json.loads((work / "review" / I["MANIFEST"]).read_bytes())
        assert len(I["selection"](manifest, "basic", D["OPENCLAW_MODEL"])) == 21
        assert len(I["selection"](manifest, "full", D["OPENCLAW_MODEL"])) == 72
        for role, pin in (original | {BRIDGE: bridge}).items():
            assert (work / "media" / manifest["assets"][role]["path"]).samefile(home / pin["source"])
        assert not (work / "media" / I["SIGNATURE"]).exists()
        prior = home / "prior-readback"
        prior.mkdir(mode=0o700)
        (prior / "review").mkdir(mode=0o700)
        old_plan = json.loads((prepared / "amd395-rc19-services.json").read_bytes())
        old_row, = (r for r in old_plan["profiles"]["full"] if r["id"] == D["MEDIA_LIBRARY"])
        old_row["image"] = "sha256:" + "a" * 64
        old_plan_path = prior / "media" / I["PLAN_PATH"]
        old_plan_path.parent.mkdir(mode=0o700, parents=True)
        json_file(old_plan_path, old_plan)
        old_manifest = json.loads(json.dumps(manifest))
        old_manifest["assets"][I["PLAN_ROLE"]].update(sha256=sha(old_plan_path.read_bytes()),
                                                     size_bytes=old_plan_path.stat().st_size)
        old_manifest["assets"][D["MEDIA_LIBRARY"]]["sha256"] = "e" * 64
        old_manifest["assets"][I["DRIVER_ROLE"]]["sha256"] = "f" * 64
        old_path = prior / "review" / I["MANIFEST"]
        json_file(old_path, old_manifest)
        V = runpy.run_path(str(ROOT / "verify-rc19-amd64-qualified-successor.py"))
        for key, value in (("PIPE", PIPE), ("P", P), ("I", I), ("D", D), ("S", S)):
            monkeypatch.setitem(V["verify"].__globals__, key, value)
        for key, value in (("BASE_MANIFEST", sha(old_path.read_bytes())), ("HANDOFF", handoff),
                           ("PLAN", plan), ("DRIVER", driver), ("REGISTRY", sha(registry_path.read_bytes()))):
            monkeypatch.setitem(S, key, value)
        proof = V["verify"](home, lock_root, prior, prepared, work, result["manifest_sha256"],
                            sha((component / "component-receipt.json").read_bytes()))
        assert proof["result"] == "verified_unsigned_successor"
        assert proof["verified_hardlinks"] == 70 and proof["verified_assets"] == 72



def test_refuse_payload_replaced_after_staging(staged_intake):
    args, _, staged = staged_intake
    file = args[1] / staged["assets"]["wiki-zh"]
    raw = file.read_bytes()
    file.unlink()
    file.write_bytes(b"X" + raw[1:])
    with pytest.raises(ValueError, match="payload SHA-256 differs: payload/wiki-zh/wiki-zh.zim"):
        LAYOUT["assemble"](*args)
    assert not list(args[3].iterdir())
    assert file.read_bytes() == b"X" + raw[1:]


def test_refuse_shared_payload_mutated_in_place(staged_intake):
    args, _, staged = staged_intake
    file = args[1] / staged["assets"]["wiki-zh"]
    raw = file.read_bytes()
    file.write_bytes(b"X" + raw[1:])
    with pytest.raises(ValueError, match="payload SHA-256 differs"):
        LAYOUT["assemble"](*args)
    assert not list(args[3].iterdir())


def test_manifest_fsync_enospc_keeps_first_error_and_partial_only(staged_intake, monkeypatch):
    args, _, _ = staged_intake
    review = args[3]
    original = OSError(errno.ENOSPC, "first manifest sync failure")
    calls = 0

    def fail_manifest_sync(fd):
        nonlocal calls
        calls += 1
        if calls == 4:
            raise original
        os.fsync(fd)

    monkeypatch.setitem(LAYOUT["write_new"].__globals__, "os", SimpleNamespace(fsync=fail_manifest_sync))
    with pytest.raises(OSError) as caught:
        LAYOUT["assemble"](*args)
    assert caught.value is original
    assert (review / "layout.json").is_file()
    assert not (review / I["MANIFEST"]).exists()
    assert (review / (I["MANIFEST"] + ".partial")).stat().st_size > 0


def test_refuse_full_module_added_to_basic_layout(staged_intake, monkeypatch):
    args, _, _ = staged_intake

    def contaminated(*params):
        layout = LAYOUT["build_layout"](*params)
        layout["profiles"]["basic"]["assets"].append(BRIDGE)
        return layout

    monkeypatch.setitem(LAYOUT["assemble"].__globals__, "build_layout", contaminated)
    with pytest.raises(ValueError, match="Full or undeclared component in Basic"):
        LAYOUT["assemble"](*args)
    assert not list(args[3].iterdir())


def test_refuse_changed_handoff_control_before_copying_driver(staged_intake):
    args, _, _ = staged_intake
    with (args[0] / "amd395-rc19-services.json").open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError, match="prepared control SHA-256 differs"):
        LAYOUT["assemble"](*args)
    assert not list(args[3].iterdir())
    assert not (args[1] / I["DRIVER_PATH"]).exists()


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
