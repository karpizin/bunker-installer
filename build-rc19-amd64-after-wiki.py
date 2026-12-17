#!/usr/bin/env python3
"""Own the shared AMD run lock from completed Wiki through unsigned RC19 assembly."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile


HERE = Path(__file__).resolve().parent
LAYOUT = runpy.run_path(str(HERE / "assemble-amd-rc19-layout.py"))
PREP, STAGE, I, D = (LAYOUT[key] for key in ("PREPARE", "STAGE", "I", "D"))
require = I["require"]
LOCK = ".wiki-full-peak.lock"
CONTROLS = {
    D["MEDIA_TRANSPORT"]: "mediaman-apple-transport.py",
    D["OPENCLAW_TRANSPORT"]: "openclaw-apple-transport.py",
    D["REGISTRY_ROLE"]: "full-module-registry.json",
}
CONTROL_DIR = "rc19-full-control-20261217"
FAILURES = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError)


class Busy(ValueError):
    pass


@contextmanager
def shared_lock(intake):
    with I["regular_file"](intake, LOCK) as stream:
        fd = stream.fileno()
        require(os.fstat(fd).st_uid == os.geteuid(), "shared Wiki lock has a different owner")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in (errno.EAGAIN, errno.EACCES):
                raise Busy("AMD shared run lock is busy") from error
            raise
        yield fd


def decode(raw):
    return LAYOUT["decode"](raw)


def wiki_completion(run, pins):
    raw_log = PREP["control"](run, "receipt.log")
    log = [decode(line) for line in raw_log.splitlines() if line.strip()]
    final = log[-1] if log else {}
    runtime = I["canonical_dir"](run / "run")
    require(final.get("result") == "full-selected-archives-measured" and final.get("installed_acceptance") is False
            and final.get("languages_completed") == ["ru", "zh"]
            and final.get("collection") == "wikipedia_gen_" + D["WIKI_E5_GENERATION"],
            "expected the final RU/ZH Wiki completion receipt")
    samples = [row for row in log if "runtime" in row]
    require(len(samples) == 1 and samples[0]["runtime"] == str(runtime), "Wiki receipt belongs to a different runtime")
    raw_journal = PREP["control"](runtime, D["JOURNAL"])
    journal = decode(raw_journal)
    entries = journal["entries"]
    require(journal["identity"] == {"scope": "full", "component": "wiki-index-capacity"}
            and sorted(row["id"] for row in entries) == sorted(["qdrant", D["WIKI_E5_ROLE"]] + ["wiki-indexer"] * 2)
            and all(row.get("kind") == "oci" and row.get("stopped") is True for row in entries),
            "Wiki journal does not prove an owned stop")
    phases = [row["phase_result"] for row in log if "phase_result" in row]
    require([row["language"] for row in phases] == ["ru", "zh"], "expected both ordered Wiki phase receipts")
    for phase in phases:
        lang = phase["language"]
        checkpoint = decode(PREP["control"](runtime, f"state/wiki-indexer/{lang}/checkpoint.json"))
        digest = pins["wiki-" + lang]["sha256"]
        require(phase["complete"] is True and checkpoint["complete"] is True
                and checkpoint["language"] == lang and checkpoint["initial_start_id"] == 0
                and checkpoint["index_generation"] == D["WIKI_E5_GENERATION"]
                and phase["archive_sha256"] == checkpoint["zim_sha256"] == digest
                and phase["checkpoint_scanned"] == phase["archive_entries"] == checkpoint["total_entries"]
                == checkpoint["next_entry_id"] == checkpoint["indexed"] + checkpoint["skipped"]
                and phase["exact_points"] == checkpoint["indexed"] > 0, f"Wiki {lang} completion readback differs")
    return {"receipt_sha256": hashlib.sha256(raw_log).hexdigest(),
            "journal_sha256": hashlib.sha256(raw_journal).hexdigest(), "phases": phases}


def repair_on_amd(intake, parent, repair_parent, work, lock_fd):
    argv = [sys.executable, "-B", str(HERE / "repair-rc19-n8n-bridge.py"), "--parent", str(parent),
            "--media", str(intake / "media"), "--input-readback", str(intake / "amd-rc19-input-readback-parity.json"),
            "--work-parent", str(repair_parent)]
    with (work / "n8n.stdout.log").open("xb") as stdout, (work / "n8n.stderr.log").open("xb") as stderr:
        subprocess.run(argv, check=True, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, pass_fds=(lock_fd,))
    receipt = decode(PREP["control"](work, "n8n.stdout.log"))
    require(receipt.get("result") == "pass" and receipt.get("proof") == "component_only", "n8n repair did not pass")
    repaired = PREP["private_dir"](Path(receipt["work"]))
    require(repaired.parent == repair_parent, "n8n repair returned an unrelated work directory")
    return repaired


def import_controls(source, operator, pins):
    source_dir = source / CONTROL_DIR
    expected = {}
    for role, name in CONTROLS.items():
        pin = pins[role]
        require(pin["source"] == f"{CONTROL_DIR}/{name}" and pin["oci_config_digest"] is None,
                f"unexpected control input destination: {role}")
        expected[role] = PREP["check_pin"](operator, pin)
    source_dir.mkdir(mode=0o700, exist_ok=True)
    PREP["private_dir"](source_dir)
    for role, pin in expected.items():
        dest = source / pin["source"]
        if not dest.exists() and not dest.is_symlink():
            with dest.open("xb") as output:
                I["verify_asset"](operator, pin | {"path": pin["source"]}, output)
                output.flush()
                os.fsync(output.fileno())
        PREP["check_pin"](source, pin)


def write(path, value):
    LAYOUT["write_new"](path, PREP["json_bytes"](value))


def preflight():
    I["check_host"]()
    D["namespace"]()
    for port in PREP["R"]["P"]["PORTS"].values():
        D["free_port"](port)


def build(source, intake, wiki_run, operator, work, timeouts, *, repair=repair_on_amd, check_host=preflight):
    source = I["canonical_dir"](source)
    intake, wiki_run, operator, work = map(PREP["private_dir"], (intake, wiki_run, operator, work))
    require(wiki_run.parent == intake and source in intake.parents and source in work.parents
            and not any(a == b or a in b.parents or b in a.parents
                        for a, b in ((intake, work), (operator, work), (intake, operator))),
            "expected distinct AMD intake, operator inputs and owned build root")
    with shared_lock(intake) as fd:
        require(not any(work.iterdir()), "build root must be empty; retain previous attempts")
        require(set(timeouts) == {"basic", "full"} and all(type(value) is int and 1 <= value <= 7200
                                                           for value in timeouts.values()),
                "activation timeouts must satisfy the signed policy range")
        check_host()
        phase = "wiki_completion"
        report = {"release": I["RELEASE"], "target": I["TARGET"], "signed": False, "installed": False}
        try:
            pins = PREP["A"]["inputs"](bindings_dir=operator)
            write(work / "wiki-completion.json", wiki_completion(wiki_run, pins))
            phase = "n8n_pair"
            repair_parent = work / "repair"
            repair_parent.mkdir(mode=0o700)
            repaired = repair(intake, source / pins[D["N8N_BRIDGE"]]["source"], repair_parent, work, fd)
            bridge, receipts = PREP["qualified_binding"](source, repaired, pins)
            PREP["check_pin"](source, bridge)
            write(work / "n8n-receipts.json", {"repair_dir": str(repaired), "files_sha256": receipts})
            phase = "full_controls"
            import_controls(source, operator, pins)
            phase = "readback"
            prepared = work / "prepared"
            prepared.mkdir(mode=0o700)
            handoff = PREP["prepare"](source, operator, repaired, prepared)
            require(handoff["status"] == "ready_for_staging" and handoff["verified_input_count"] == 70,
                    "expected exactly 70 verified payload inputs")
            phase = "stage"
            media, review = work / "media", work / "review"
            for path in (media, review):
                path.mkdir(mode=0o700)
            bindings = list(STAGE["INTAKE"]["parse_bindings"](
                PREP["control"](prepared, "input-bindings.tsv").decode("ascii").splitlines()))
            readback = decode(PREP["control"](prepared, "input-readback.json"))
            staging_receipt = work / "staging-receipt.json"
            write(staging_receipt, STAGE["stage"](source, media, bindings, readback))
            phase = "unsigned_manifest"
            LAYOUT["assemble"](prepared, media, staging_receipt, review, timeouts)
            report.update(result="unsigned_ready_for_review", verified_inputs=70, manifest=str(review / I["MANIFEST"]),
                          manifest_sha256=hashlib.sha256((review / I["MANIFEST"]).read_bytes()).hexdigest(),
                          finished_utc=datetime.now(timezone.utc).isoformat())
            write(work / "build-receipt.json.partial", report)
            (work / "build-receipt.json.partial").rename(work / "build-receipt.json")
            return report
        except FAILURES as error:
            try:
                write(work / "first-refusal.json", report | {"result": "refused", "phase": phase,
                      "first_failure": str(error), "observed_utc": datetime.now(timezone.utc).isoformat()})
            except OSError:
                pass
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("intake", "wiki-run", "operator-dir", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    for scope in ("basic", "full"):
        parser.add_argument(f"--{scope}-timeout-seconds", type=int, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        report = build(Path.home().resolve(), args.intake, args.wiki_run, args.operator_dir, args.work,
                       {"basic": args.basic_timeout_seconds, "full": args.full_timeout_seconds})
    except Busy as error:
        parser.exit(75, f"{error}\n")
    except FAILURES as error:
        parser.exit(2, f"RC19 build refused: {error}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
