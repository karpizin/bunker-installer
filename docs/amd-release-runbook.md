# Building and accepting an AMD offline release

Use this runbook to produce an independently verified AMD64 candidate and
accept it on the target AMD hardware. It does not replace the per-release
acceptance matrix. The [RC19 installer notes](install-amd-rc19.md) describe
the current toolchain and are a worked example, not settings for future
releases. The RC19 scripts pin release identity, source lock, model IDs and
host requirements in code; port and test those pins before using them on a
new release. Do not feed a new tag to an older installer.

## 1. Freeze the candidate before copying

Open an isolated producer workspace and one candidate record. Assign an
operator, the product signer and an independent reviewer. Reuse an existing
component only if its locked identity, architecture, digest and qualification
match this candidate. Do not infer the Linux image identity from a Mac
image, a tag or a previous release.

| Record | What to pin before the first large copy |
|---|---|
| Release identity | Version/RC, source-lock SHA-256, component commits, installer and activation-driver revisions, target OS/architecture and AMD host class. |
| Profile inventory | Basic and Full asset roles with source, byte size and SHA-256; for native images record the OCI manifest/config digests and platform. Check that the profile selects the required roles, not just that they are somewhere on the disk. |
| Model catalog | Exact model IDs, files and shards, quantization and SHA-256. Pin one admitted acceptance model for both profiles; delivering several models does not mean loading them together. |
| Offline inputs | Host package closure, native services, model/voice/retrieval data, Wiki archives and Geo data; record required fixtures and digests. Check that each service can consume its data using the planned mounts and entry point. |
| Topology | Separate Basic and Full plan with ports, dependencies, health checks, service identities, owned runtime state and teardown. Label fixtures and isolated substitutions; do not put them in the release plan. |
| Acceptance | Matrix revision, per-profile IDs, exact model, offline network boundary, destinations, storage plan and location for evidence. |

The acceptance model is not a Full-only runtime restriction. Bind every
local inference consumer, including OpenClaw's isolated model relay, to the
same selected model from the signed catalog. Keep the relay's exact-model
and credential checks; do not silently substitute Gemma when Qwen is
selected. A run on one model does not qualify every shipped model.

For the 1.2 Full line the inventory includes the four frozen LLMs, the
selected Wiki archives in EN/RU/ZH, physical world tiles z0-z9, large cities
through z12, worldwide place-name search, the Russian address index, and
the base road graph for RU/BY/LT/LV/EE. This graph is part of Full, not an
optional region. For RC19 specifically, check the eight transported Wiki
archives **and** the already present Basic EN archive against SHA-256.

Start the AMD Full plan from the approved Apple Full inventory and the AMD
modules Compose file, not just from the image list. Carry over dependency
order, bridge/worker/store roles, readiness, state mounts and Gateway
registrations. Keep device test fixtures separate. Run
`check-rc19-full-stock-parity.py --ops-root "$OPS_ROOT"` on the selected Ops
checkout. It records source hashes and currently verifies only the
Archivarius and DataClerk contracts; other discovered roles do not pass
merely because they appear in the report.

For the multilingual Wiki worker, export the tokenizer, embedding, framing,
and exchange code from the pinned Apple implementation with
`build-rc19-apple-wiki-transport.py`. Do not replace the stock 256-token
packing or offline stdio exchange with a direct HTTP upload just because an
embedding health request succeeds. The Linux adapter supplies the rootless
worker with delegated resource limits, a private checkpoint directory, and
local interfaces to the pinned embedding service and owned Qdrant.
The component sampler is stop-at-checkpoint evidence; it does not certify
a complete archive or the installer peak.

**Stop here** if the product inventory, clean installer entry point or either
activation plan is missing. Continue only the missing wiring or component
qualification; do not copy a full candidate to find out what it contains.

For RC19, generate a draft service plan with
`build-rc19-amd64-activation-draft.py --bindings-dir "$INTAKE_DIR" --output-dir "$REVIEW_DIR"`.
Keep the four operator TSVs in that private intake directory:
`rc19-amd64-input-bindings.tsv`, `rc19-amd64-activation-replacements.tsv`,
`rc19-amd64-protocolist-addendum.tsv`, and `rc19-amd64-activation-additions.tsv`.
Use the common [binding format](install-amd-rc19.md#native-activation-handoff).
Pass the qualified n8n replacement through `--n8n-binding`. The draft is
not a sealable layout; it does not attest staged bytes or service readiness.

## 2. Qualify small pieces

Before assembling the kit, exercise the actual AMD64 assets in an owned,
offline test environment. Build in parallel only when jobs do not share the
GPU, protected ports, writable state, or an already busy disk. Run the
smallest test that demonstrates each new binding:

- Confirm the native host package closure via the platform's signed package
  metadata, including packages required to bootstrap Python services offline.
- Load OCI archives in an empty rootless store using the intended production
  import path and verify the loaded Linux AMD64 config digest. Check native
  binaries, service startup and the expected readiness contract, not just
  image load or process presence. An OCI archive's registry alias may refer
  to a different digest; only a controlled local copy may change the alias.
  The signed carrier, manifest and blobs must remain unchanged.
- For images built from precompiled binaries, make the COPY modes explicit.
  Verify the image's entry point and any worker, store, or verification binary
  under the mapped runtime UID, not under the image-builder UID. A root-owned
  executable with mode 0700 can pass image import and still fail at startup.
- Test real Wiki/voice services, paired Coder API and worker with an offline
  rootless job and enforced limits, and ready Geo dependencies. For Valhalla,
  run HTTP routes against the supplied graph using the request shape of the
  product Geo client. Do not let an image default silently build another graph.
- To diagnose storage use, sample preparation and activation on representative clean state: use
  allocated filesystem bytes and record the observed peak. Include temporary
  image carriers, the production engine's storage driver, Geo extraction and
  runtime files, Wiki indexing and its database, logs and retained run state.
  A sum of logical archive sizes is not the measured peak.

For RC19 AMD, free space and filesystem peaks are telemetry only. Do not
require a minimum, a reserve, a storage forecast or a completed peak
measurement to admit or stop a ready operation. Check ownership and active
writers before staging, preparation and GPU handoff. If an actual write
fails (`ENOSPC` or another filesystem error), preserve the first failure
and partial outputs; do not mark the phase successful or retry unchanged.
Do not delete data, stop someone else's transfer or change the destination
without the applicable approval. Signature, digest, archive bounds and
service qualification checks are unchanged.

## 3. Assemble, seal and independently verify

For the complete RC19 AMD build after Wiki, use
`build-rc19-amd64-after-wiki.py` as the non-root producer user inside the
same reviewed loopback-only namespace launcher as the n8n repair. Run it
only after checking the actual owner, processes and component ports.
`INTAKE` is the owned directory containing the existing
`.wiki-full-peak.lock`, the retained unsigned `media/` and its
`amd-rc19-input-readback-parity.json`. `WIKI_RUN` is the exact diagnostic
directory inside it, `OPERATOR` is the separately hash-verified private
snapshot (four TSVs and the three Full controls), and `WORK` is a new,
empty mode-0700 directory under the producer's home, separate from both.

```sh
python3 -B build-rc19-amd64-after-wiki.py --intake "$INTAKE" --wiki-run "$WIKI_RUN" \
  --operator-dir "$OPERATOR" --work "$WORK" \
  --basic-timeout-seconds "$BASIC_TIMEOUT_SECONDS" --full-timeout-seconds "$FULL_TIMEOUT_SECONDS"
```

The command takes the Wiki lock itself; do not wrap it in a second
`flock`. Exit 75 means the stand is still busy. It requires the complete
RU/ZH checkpoints, matching filtered counts and stopped owned journal,
then builds and checks the bridge in the isolated runtime, copies only
the three pinned controls (no overwrite), and verifies all 70 inputs.
It stages the new medium in `$WORK/media` and assembles the unsigned
manifest in `$WORK/review`. `$WORK/build-receipt.json` is written last;
the Wiki, pair, readback and staging receipts remain beside it. On a
failed attempt keep the original logs and any `first-refusal.json` and
partial files. Do not retry until the cause changes and do not sign any
outputs of a nonzero exit. There is no signing or installation step in
this command.

For an unsigned build on the producer volume, add `--hardlink-payload`
to stage the 70 assets without copying their bytes. The owned input
files and new private media directory must share a filesystem. The
command refuses symlinks, never falls back to copying, verifies each
linked file against its SHA-256, and hashes the resulting media again
for the manifest. The linked paths share inodes with their sources:
keep both trees read-only in use; never edit, chmod, or chown linked
payload files in place. Use copy mode for a separately managed physical
medium or transfer to another filesystem.

After ENOSPC in staging, reuse the successful handoff rather than
rebuilding n8n. Use the same command and frozen inputs with a **new**
`WORK`, plus `--hardlink-payload --resume-work "$PRIOR_WORK"
--handoff-sha256 "$REVIEWED_HANDOFF_SHA256"`. The new run rechecks the
Wiki completion, prior refusal, independently reviewed handoff digest,
qualified bridge receipts, and actual assets under the shared lock. It
does not reuse or write into the partial media tree. Keep the prior
refusal and all handoff and repair evidence.

For the RC19 Protocolist source permissions refusal, keep the original
archive and use `repair-rc19-protocolist-carrier.py` to append the
permissions-only layer. The repair never starts the image, preserves the
runtime user and parent layers, and grants group 999 access only to the
two affected source packages. Layer in the reviewed language and deadline
backport with `build-rc19-protocolist-summary-carrier.py`; that tool checks
the exact source export, original file bytes, and per-file permissions
before adding the three source files. Verify the repaired API and worker as UID
999 in isolation with the pinned recording, a real Gemma 4 E4B summary,
explicit English, the report deadline, the 16,384/4,096 budgets, and an
owned stop. Only then run
`reassemble-rc19-amd64-protocolist.py` with that run's receipt, the
reviewed prior handoff digest, and a fresh work directory on the same
filesystem. The rebuild permits only the Protocolist carrier and its two
service image bindings to change, checks all 70 inputs, and writes
unsigned media without copying those payload bytes.

The same build steps can be run separately when diagnosing a refusal:

After the RC19 n8n repair and pair check pass, run the preparation command
on the producer with the input root used for the binding (the producer's
home), the private operator directory containing the four baseline TSVs
used by the activation draft, and the repair work directory. Use a fresh,
empty, owned mode-0700 directory for `PREPARED`. The command verifies both
receipts against the repaired archive, retains the engine pin, updates only
`module-n8n`, and regenerates the service plan. Basic must be identical and
only the bridge image may change in Full. Every selected input must match
its expected size and SHA-256; OCI pins also require the expected Linux
AMD64 config.

```sh
python3 -B prepare-rc19-amd64-media-inputs.py --source "$INPUT_ROOT" \
  --bindings-dir "$BASE_BINDINGS_DIR" --n8n-work "$N8N_REPAIR_WORK" \
  --output-dir "$PREPARED"
```

Only a successful command with a complete `handoff.json` (written last)
qualifies these files for staging. It records SHA-256 for the output
controls and the component evidence. If verification or a write fails,
retain the first error and any partial outputs without staging them.
Stage into a new private directory; the stager hashes the copies again.

```sh
BINDINGS="$PREPARED/input-bindings.tsv"
INPUT_READBACK="$PREPARED/input-readback.json"
python3 -B stage-amd-rc19-payload.py --source "$INPUT_ROOT" --media "$MEDIA" \
  --bindings "$BINDINGS" --readback "$INPUT_READBACK" --receipt "$STAGING_RECEIPT"
```

After all 70 files are staged, use an empty private `REVIEW_DIR` outside
the media and the prepared directory. Supply the reviewed activation
timeouts (seconds) for each profile. The command derives both profile
selections and the Gateway/Console ports from the verified intake and
the frozen plan, adds the reviewed driver and plan to the media, and
hashes the staged files again. Do not edit the profile lists by hand.

```sh
python3 -B assemble-amd-rc19-layout.py --prepared "$PREPARED" --media "$MEDIA" \
  --staging-receipt "$STAGING_RECEIPT" --review-dir "$REVIEW_DIR" \
  --basic-timeout-seconds "$BASIC_TIMEOUT_SECONDS" --full-timeout-seconds "$FULL_TIMEOUT_SECONDS"
```

Give the reviewer the staged payload, `$REVIEW_DIR/layout.json` and the
unsigned `$REVIEW_DIR/linux-amd395-rc19-kit.json` only if the command
succeeded. The manifest builder validates both profiles for every catalog
model and rejects a different staged file or any Full-only role in Basic.
The final manifest name appears only after its temporary file has been
flushed and synced. On refusal retain the first error, any `.partial`
manifest and the partial unsigned tree; do not seal them or reuse that
tree as a new staging target.

After review, use only the authorized product signer to create the detached
signature for that exact descriptor. The private key and passphrase stay
with the signer; the product trust root is distinct from any Geo signing
key. Collect the corresponding public key and immutable manifest. Deliver
the independently reviewed manifest SHA-256 via a separate trusted channel.
On the acceptance side, use a trusted installer checkout and independently
verify both scopes from the finished medium before preparing or activating
either:

```sh
for profile in basic full; do
  python3 -B install-amd-rc19.py verify --media-root "$MEDIA" \
    --manifest-sha256 "$REVIEWED_SHA" --scope "$profile" --model "$MODEL_ID" || exit 1
done
```

A staged payload, a generated manifest or a component pass does not qualify
the medium. A changed input after signature is a new candidate and requires
another review, signature and independent verification. Sealing is not
publication; publish only after the release decision.

## 4. Run Basic, then Full

Use the candidate's acceptance matrix and its matching harness from the
pinned checkout. For 1.2 RC19 AMD these are
`docs/releases/1.2-rc19-amd395-acceptance-ru.md` and
`docs/releases/1.2-rc19-amd395-acceptance-matrix.json` in the AMD acceptance
checkout. Use one active installation at a time.

Use the [installed-profile commands](install-amd-rc19.md#operator) for
preparation and the [activation handoff](install-amd-rc19.md#native-activation-handoff)
for an RC19 start or stop. For a different release, use that release's
reviewed installer and commands.

1. **Installer.** Check the signed medium, wrong-signature/hash rejections
   using disposable copies, and separate fresh prepared roots. Record
   signature, handoff and installed identities. Prepare
   Basic and Full in their respective phases, not in the same data root.
2. **Hardware handoff.** After verifying the signed medium, confirm host,
   port ownership and Radeon compute users. For an authorized
   old workload, record the exact process, service owner and GPU device
   before stopping it through its normal owner. Verify that conflicting
   compute is gone; do not stop the desktop or unrelated services. Activate
   and stop as the same non-root operator in the same retained, loopback-only
   namespace with private runtime/storage. Do not change host networking
   to simulate offline mode.
3. **Basic.** Run the entire Basic matrix from a clean installation with the
   selected model. Capture browser evidence and real service outputs, not
   only readiness. Verify lifecycle and persistence; record the result and
   shut down only this run. Start Full only after Basic passes and tears down
   cleanly.
4. **Full.** Use a new installation ID and fresh Full state with the same
   selected model. Complete the browser and installed-service matrix, Wiki
   EN/RU/ZH with local supporting articles, Vulkan offload and resource
   measurements, Geo including supported routes, and state lifecycle.
   The matrix specifies external or optional cases: leave missing or
   unauthorized inputs as `waiting`, never substitute a smoke test.
5. **Close.** Record status per ID (`pass`, `fail`, `blocked`, `waiting`, or
   `not_run`). For the first failure retain its reason, UTC time, run/PID
   where applicable, versions, receipt and logs. Do not retry unchanged
   inputs blindly or run dependent cases. Verify stop and preservation before
   removing only explicitly authorized transient data from the owned run.

Keep the manifest/hash, input readback, disk measurements, explicit run IDs,
per-case evidence and final report under candidate-specific immutable paths.
Do not overwrite the previous publication bundle or a first refusal.

## Before the next RC

Turn anything done by hand twice into a versioned producer step: generate the
source lock, resolve profile inventory and plan together, compare the emitted manifest to the pinned
inputs, then run an independent verifier. Reuse that machinery, not a prior
candidate's approvals. Keep component receipts separate from installed
acceptance so moving faster does not weaken the release gate.
