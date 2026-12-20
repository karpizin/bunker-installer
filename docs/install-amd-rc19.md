# AMD Edition v1.2.0-rc19: offline kit entry point

**Development only.** `install-amd-rc19.py` verifies and prepares an exact
Linux AMD64 RC19 kit. `activate-amd-rc19.py` checks the prepared profile and
hands it to an independently reviewed, signed AMD activation driver. The
native driver is in this checkout; its real service plan, signed AMD media and
Linux qualification are separate deliverables. Do not treat fixtures as media;
do not use the 1.0 `install.sh`, the 1.1 development bootstrap or the Apple
Silicon installer for activation. Neither preparation nor readiness constitutes
Basic or Full acceptance.

See the [AMD release runbook](amd-release-runbook.md) for the reusable
producer, signing and acceptance workflow.

Run the entry point with its bundled `macos-media-transport.py` helper from
an independently trusted installer checkout, not from unverified media.
Only the platform-neutral signature reader, name validation and existing
product public-key fingerprint are shared with the macOS entry point. The
new envelope, payload and source-lock checks are AMD RC19-specific.

## Producer

Populate `payload/` with the reviewed native AMD outputs before generating a
manifest. For each artifact record the exact upstream manifest or locked
source revision, build/transport metadata and the verified result. A file
name or the hash computed by the manifest builder is not release provenance.
Do not substitute a Mac executable, an earlier AMD module image, `latest`,
or a working data directory for a release payload.

On the AMD producer, `stage-amd-rc19-payload.py` copies the exact input
bindings into a new private `payload/` tree and checks SHA-256 during the
copy. To add newly admitted roles to an unsigned tree, pass
`--previous-receipt` and a new `--receipt`; existing files are not replaced.
Run an independent readback against the original input pins in either case. This
only stages the data: it does not produce a service plan, signed kit or
installation. `inspect-amd-rc19-activation-inputs.py` can read image
configurations and logical archive expansion without starting containers.
Those logical sizes do not measure VFS usage, index growth or the
activation high-water mark. Free space can be recorded for diagnosis,
but it does not gate staging, preparation, or activation.

Provide a producer-only `layout.json` with these keys:

- `assets`: role ID to local relative `payload/...` path. Each role has a
  distinct path. The required role sets are `BASE_REQUIRED` and
  `FULL_REQUIRED` in the entry point. A vetted bundle may carry multiple
  files within a role; archive contents and provenance remain part of the
  release review.
- `models`: the four exact RC19 model IDs, each mapped to its own nonempty
  list of asset role IDs. Model role IDs cannot overlap profile asset lists.
- `profiles.basic` / `profiles.full`: `assets`. Basic lists exactly the
  shared runtime roles; Full adds the required modules, Geo and local data.
  Older descriptors may still include historical capacity fields; those
  fields are not used to admit or abort a write.

```sh
python3 -B build-amd-rc19-manifest.py --media-root "$MEDIA" --layout "$LAYOUT" \
  > "$REVIEW_DIR/linux-amd395-rc19-kit.json"
```

The builder hashes bytes on disk and does not sign, publish or copy any
payload. The release reviewer must validate the layout and inspected
content (including native OCI variants and five-country routing), then
provide the exact manifest SHA-256 through a separate trusted channel.
Only the authorized signing process creates the matching detached signature.
The final medium must contain `linux-amd395-rc19-kit.json`,
`linux-amd395-rc19-kit.sig`, `bunker-product-release-2026.pem`, and `payload/`.

## Operator

Independently verify Basic and Full before preparing either scope:

```sh
python3 -B install-amd-rc19.py verify --media-root "$MEDIA" \
  --manifest-sha256 "$REVIEWED_SHA" --scope basic --model gemma-4-e4b-it-q6-k
python3 -B install-amd-rc19.py verify --media-root "$MEDIA" \
  --manifest-sha256 "$REVIEWED_SHA" --scope full --model gemma-4-e4b-it-q6-k
```

`verify` is read-only with respect to the medium and install state. `basic`
selects one specified model, plus only Basic assets; `full` verifies every
delivered model, while still binding one selected model for the run. Both
use the exact release, CPU target, Core revision and source lock. There is
no trust-key replacement flag, older-release fallback, or network download.

On the Ryzen AI Max+ 395, use `prepare` with the same arguments plus a fresh
`--state-dir`, under an owned directory outside the media. Use distinct
locations for Basic and Full. This verifies selected payloads before creating
the state, copies and re-hashes the files, then writes
`prepared-amd395-rc19.json` last. If the filesystem refuses a write, preserve
the actual error and partial state; do not mark the preparation successful.
An identical prepared state can be checked again without copying. A
changed selection, partial state, or extra files are refused; preserve
the initial failure and choose a new state for a later authorized retry.

`prepared: true` means verified bytes and selection are staged. It is not
an installed Basic/Full profile or permission to launch the old platform.

For an isolated Basic or Full with the signed medium attached, avoid duplicating its
immutable payload. Inside the same private mount namespace that will own
activation and stop, create a fresh mode-0700 state directory owned by the
non-root operator and a `payload` mount point. The privileged namespace setup
bind-mounts the exact selected payload at that mount point, then remounts
the bind read-only (`mount --bind`, followed by `mount -o remount,bind,ro`).
For Full the verified media's `payload/` may be used directly if it contains
exactly the selection. For Basic, create an owner-controlled separate view
with hardlinks only to the 21 selected signed files, retaining their original
relative paths; do not link other profiles or additional models. Do not write
to the linked files or change their permissions. Bind the selected view
read-only before preparing Basic.
Do not perform these mounts in the host mount namespace. Drop privileges to
the operator before running:

```sh
python3 -B install-amd-rc19.py prepare --media-root "$MEDIA" \
  --manifest-sha256 "$REVIEWED_SHA" --scope full --model gemma-4-e4b-it-q6-k \
  --state-dir "$FULL_PREPARED" --reuse-readonly-payload
```

This verifies the complete signed selection and matching source inodes, then
writes only the trust controls and receipt (`payload_mode: readonly-bind`).
Replay uses the same flag and refuses changed or writable payload mounts,
missing/extra files, or a different selection. Activation rechecks the
read-only mount and all hashes; ordinary copy preparation keeps its existing
behavior. Keep the medium and mount alive for the entire
run; extracted OCI and writable service state remain disjoint. After the
owned stop, leaving the private mount namespace releases the bind without
changing the signed medium. A detached bind is not a prepared installation.

For startup diagnostics, after the coordinator and driver have written their
owned Full journals, run the read-only observer as the same operator. It does
not invoke Podman or read application log contents, credentials, or command
arguments into its output. Stream the evidence to another filesystem when
investigating write failures:

```sh
python3 -B observe-amd-rc19-start.py --runtime "$FULL_RUNTIME" \
  --manifest-sha256 "$REVIEWED_SHA" --keeper-pid "$NAMESPACE_KEEPER" --watch
```

The observer checks the recorded boot, keeper owner and namespaces, records
launch/application log sizes and timestamps, container metadata presence and
owned init/conmon wait states. It exits when startup leaves `starting`.
For a stopped run, omit `--keeper-pid` and `--watch`; stale PID files are then
recorded only as file metadata, not as live processes. This evidence does not
replace a readiness receipt, change time budgets, or authorize a retry.

## Native activation handoff

The original v1 envelope remains preparation-only. For RC19 AMD, prefer
the [automated unsigned layout step](amd-release-runbook.md#3-assemble-seal-and-independently-verify)
after the verified 70-input handoff and staging. Its v2 producer layout
includes the following:

- An `amd-activation-driver` asset at `payload/amd395-rc19-activation-driver.py`,
  listed in **both** profiles. The builder checks it matches this checkout.
- An `amd-service-plan` asset at `payload/amd395-rc19-services.json` in
  **both** profiles. The builder checks both service lists for every model
  before generating the unsigned v2 manifest.
- A producer `--input-readback` for every non-control payload role, generated
  from the independently pinned AMD64 inputs with
  `verify-rc19-amd64-intake.py`. Keep the operator's intake outside the
  published source tree. Its TSV has five fields: role, path relative to
  the intake root, byte count, SHA-256, and OCI config digest (or `-`).
  Complete and review the missing rows before sealing. A missing file, failed
  SHA-256 or different service image config digest blocks the v2 builder.
- `activation.protocol` set to `bunker.amd395-activation-driver/v1`.

For the reviewed Media Library successor only, use
`build-rc19-amd64-qualified-successor.py` with the verified successor handoff,
the reviewed OpenClaw component receipt SHA-256 and stopped journal, the
verified AMD registry readback, and a fresh private output directory on the
producer volume. A failed import receipt, including ENOSPC, cannot authorize
staging. A receipt from VFS or from a store other than the dedicated
OpenClaw Overlay cannot authorize staging either. Full uses private
`openclaw-oci` and `openclaw-tmp` directories under its runtime; Basic and
other modules do not use that store. The import qualification can mount a
test filesystem at the runtime path and bind the prepared inputs from
their original volume, without a second copy of the archives.
The command keeps the shared run lock, uses hardlinks for all 70
payloads, and writes a new unsigned manifest. It does not modify A07n, sign,
install, or execute the candidate. Run
`verify-rc19-amd64-qualified-successor.py` against the retained A07n,
reviewed successor manifest SHA-256, handoff and OpenClaw receipt SHA-256.
It rehashes the 72 assets, checks all 70 payload device/inode pairs against
their original intake paths, and refuses extra files, changed profile
selections, or unexpected service-plan differences. Store its stdout
receipt outside both media directories before considering a separate
signing operation.
- `activation.profiles.basic` and `.full` each containing `gateway_port`,
  `console_port` (distinct loopback ports), and `timeout_seconds` (1 to 7200).
  The service rows still specify their own reviewed archive expansion
  bounds; these protect payload integrity and are not free-space thresholds.

When independently regenerating the manifest from that layout, pass the
same completed readback explicitly:

```sh
python3 -B build-amd-rc19-manifest.py --media-root "$MEDIA" --layout "$LAYOUT" \
  --input-readback "$INPUT_READBACK" > "$REVIEW_DIR/linux-amd395-rc19-kit.json"
```

The driver takes `start` or `stop`, plus `--prepared`, `--runtime`, `--run-id`,
`--scope`, `--model`, and `--manifest-sha256`. It reads only the verified
selection and must keep container engine state, databases and all other mutable
service state within the owned runtime. It must not install host packages as
a side effect, use the primary Docker socket or replace existing systemd
services. Basic starts only the common native runtime, Gateway, Console and
Wiki/voice services. Full also starts the selected topology and verifies every
module and required sidecar. Actual runtime bindings, model offload and media
content have their own acceptance scenarios.

The service plan has schema `bunker.amd395-service-plan/v1` and
`profiles.basic` and `profiles.full` lists in dependency order. Each service
has `id`, `after`, `argv`, `env`, `port`, and `probe` fields. The normal probe
is a loopback HTTP path; `pgvector` uses `pg-isready`. In Basic, the
`wiki-indexer` has no port and uses `exit-zero`. Full replaces that row
with `scheduled` and the signed `wiki-ru` and `wiki-zh` top-mini
selection, after healthy Qdrant and E5. Console
and Vulkan add `expand_bytes` and use native tar archives rooted at `console/`
and `vulkan/`. Other services use their own signed offline OCI archive and
declare `image` (Linux AMD64 config digest), `entrypoint` (absolute executable
or null), non-root numeric `uid` and `gid`, and `mounts` (`source` and `target`).
Mount sources are `asset:<role>` (read-only) or `state:<name>` (owned and
writable); the latter is private to the service. In arguments and environment
values, exact markers expand to `@port`, `@url:<earlier-service>`, and for native
processes `@asset:<role>` or `@state:<name>`. For Vulkan, `@model:0` is the first
asset of the one selected model; further indices must exist for all model
selections. Use standalone marker values, not interpolated strings. The
finished plan must be reviewed against the actual entry points, mounts,
readiness responses, and deployment sizes of the exact signed payload.

Full Valhalla serves the supplied `geo-road-ru-by-lt-lv-ee` graph. Use
`/usr/local/bin/valhalla_service`, arguments
`["/custom_files/valhalla.json", "1"]`, port 8002, and probe `/status`;
the row has no extra mounts or environment. Its signed expansion budget
must cover the three inner routing files. The driver extracts them into
owned state, places the daemon on loopback and mounts the graph read-only.
The component check posts the same route shape as the pinned Geo client
for one public fixture in each covered country. This is not G01 or a
test of the complete Geo module.

The Full Geo row depends on Valhalla and uses the managed content root.
The driver checks the five pinned local map and name packages with the
Geo image's verifier, matches the Russian address member to its separate
manifest role, and mounts the generation and graph projection read-only.
Readiness requires a 204 response with the exact loaded generation hash.
Count the expanded content and the Valhalla projection separately in
the current layout.

Full requires a signed `full-module-registry` derived from the stock Apple
definitions with `build-rc19-stock-module-registry.py`. Only the local
endpoint is substituted at prepare time. Preserve the exact unenrolled
Aura Home and n8n definitions and keep Coder's already pinned package
registration. This does not qualify the backing services by itself.
The stock unenrolled Aura and MCP rows require their respective
`unenrolled` readiness header; neither receives external configuration or
credentials. Signed staging and integrated Gateway proof remain separate.

After the AMD stand is free and the retained loopback-only namespace is
confirmed, derive and qualify the exact n8n repair in one command:

```sh
python3 -B repair-rc19-n8n-bridge.py --parent "$ORIGINAL_BRIDGE" \
  --media "$MEDIA" --input-readback "$INPUT_READBACK" --work-parent "$HOME"
```

Use the original RC19 archive for `--parent`, not a registry tag. The command
creates a new private work directory and uses the reviewed mode-repair recipe
with no pull or network access. It checks the original archive and OCI config,
keeps the original source and layers, and verifies that the repaired executable
has mode 0555 and unchanged bytes as UID 10001. It rehashes the export and
hands it to the pair probe in a separate private runtime. Keep
`repair-receipt.json`, `pair-receipt.json` and `module-n8n-binding.tsv`
together with the repaired archive. Pass that directory to
[media input preparation](amd-release-runbook.md#3-assemble-seal-and-independently-verify);
do not apply the binding by hand. These are local build and component
receipts, not an installed F10 result.

If the exact repaired archive is already available, run just the pair check
in a fresh private runtime outside the media:

```sh
python3 -B check-rc19-n8n-pair-wiring.py --media "$MEDIA" --runtime "$NEW_RUNTIME" \
  --input-readback "$INPUT_READBACK" --bridge "$REPAIRED_BRIDGE" \
  --bridge-sha256 "$BRIDGE_SHA256" --bridge-config "$BRIDGE_CONFIG"
```

The probe rehashes the exact AMD engine and replacement bridge, checks
their Linux AMD64 OCI identities, and uses the activation driver's non-root
bindings and empty workflow catalog. It requires engine readiness followed
by HTTP 204 with `X-Bunker-N8N-State: unenrolled` from the bridge and stops
only its own pair. The receipt is component evidence; installed F10 still
requires executing the approved local workflow.

Full Archivarius uses one signed OCI row with distinct loopback `port`
and `store_port`. The driver starts the store and bridge from the same
image, generates run-local credentials, keeps records and backup paths
in owned runtime state, and checks for HTTP 204 with
`X-Archivarius-Health: ok` from the bridge. Both containers are journaled
and stopped in reverse dependency order. The component verifier covers a
private write/read, access by a different test subject, and persistence
across a store restart. It does not cover Gateway registration or Console.

Full DataClerk likewise binds distinct bridge and store ports and follows
the signed local All-MiniLM CPU service and the selected chat runtime. The
stock store and bridge settings, health checks and record/backup targets are
carried in the service plan. The Linux driver expands the bindings, supplies
private credentials, and runs both rootless in the owned namespace.
Its store requires hybrid search; do not infer hybrid readiness from a
successful write. The component waits for `hybrid_ready` and requires the
result to cite the fixture without lexical fallback.

DataClerk summaries use the signed plan's `@selected-model` and
`@openai:vulkan` bindings. The latter resolves to the same selected
inference process on a private loopback `/v1` URL. Do not copy the Qwen
default from Compose or use the authenticated Core API as if this stock
DataClerk client could send a token. The CPU-only component uses the real
RC19 Gemma carrier without Radeon; Gateway registration, GPU, and browser
acceptance are separate.

Precompiled Geo build contexts can inherit a restrictive build umask.
Verify that both executables run or are executable under the same mapped
non-root UID as the driver. If a staged image has mode 0700 on root-owned
executables, do not relax the runtime UID. The offline mode-repair recipe
in `packaging/geo-amd64-mode-repair.Containerfile` derives a separate
candidate from the pinned parent. Recheck and repin its OCI identity and
carrier SHA-256 before including it in any release media.

Some OCI exports keep a registry alias that names a different digest
than the exported archive manifest. For a checked, single-image carrier
with that mismatch, the driver uses an owned temporary archive with a
local tag. The original signed carrier, image manifest and layer blobs
are unchanged. Include this scratch copy in the activation peak.

For Basic, the v2 manifest separately binds the shared portable All-MiniLM,
Whisper Small and Piper EN/RU voice models and configs as signed read-only
data, as well as the signed English Qdrant snapshot. Full also requires the
pinned RU/ZH multilingual E5 weights and the public Geo trust store from the
RC19 freeze. The Kiwix plan must expose exactly one signed English archive in
Basic and all nine signed Wiki archives in Full. The Full-only E5 service
reuses the AMD64 embeddings carrier, but runs as a separate CPU-only
endpoint with its own signed weights and generation. It is not a second
chat model. The isolated Kiwix and E5 checks do not prove snapshot restore,
completed indexing or Wiki answer quality in an installed profile.

Full requires the signed `wiki-apple-transport` produced by the pinned Apple
export. It uses the original tokenizer and stdio exchange. The Linux
supervisor starts the mapped worker without network access, applies the
stock resource limits in its owned rootless systemd store, and connects it
to the private Qdrant and E5 on the host. A successful worker exchange is a
startup check, not index completion. Read `wiki-worker-status.json` and
the per-archive checkpoints; `complete` requires both full scans and
agreement with exact filtered Qdrant counts. The worker stops before its
dependencies, and no new service, device or network is enrolled.

Qdrant binds the English snapshot read-only and restores it into its empty,
owned state before the Gateway starts. The driver generates a per-run API
key, denies anonymous reads, and checks 384-dimensional float16 Cosine
vectors and 703,159 points from the pinned English archive and generation.
Use `check-rc19-qdrant-snapshot-wiring.py` to qualify this binding on AMD
without claiming an installed Wiki or Basic pass.

The producer `build-rc19-basic-voice-amd64.sh` builds the Linux AMD64
embeddings, Whisper and Piper images in a private rootless store; qualify
the exact exported archives with `check-rc19-basic-amd64-component.sh`.
For `embeddings`, pass the reviewed native Vulkan archive as its third
argument. The standalone road graph check reads the reviewed package path
from `RC19_ROAD_PACKAGE` and still verifies its size and SHA-256.
All-MiniLM uses CPU only; its sealed entrypoint takes `--port @port` and
serves `/health`. Whisper uses the pinned Core Dockerfile's Whisper.cpp
release, starts in `/tmp` so unprivileged FFmpeg conversion can write its
temporary files, and serves `/`. The Piper image uses the verified RC19
service source, runs Gunicorn with one worker, binds using `--bind @listen`
(`127.0.0.1:<port>`) and serves `/health`. The driver refuses a signed plan
that does not mount each component's exact model files at the tested paths.
`stage-rc19-basic-host-debs.sh` prepares the exact prerequisite packages in
a private APT cache without installing any. Before activation the driver
compares installed root package versions with the signed Ubuntu 26.04 lock.

Full runs Coder 0.4.6 as one service with two owned native processes. Prepare
its CPython 3.14 archive with `stage-rc19-coder-amd64.py --python-minor 14`.
The shared Ubuntu prerequisites must include `python3.14-venv` and its offline
closure. The driver installs only the signed wheels into a private environment.
Use `module-coder` after Vulkan with an empty `argv` and `env`, the signed
job manifest and config digests, the archive expansion size,
`workspace_user=@installed-owner` and `/health/ready`. Vulkan must advertise
`--alias @selected-model --host @vulkan-host`; the native server listens on
both the owned run-local Unix socket and the existing loopback TCP port.
The Full Gateway follows Coder, with `BUNKER_CODER_URL=@url:module-coder`,
`BUNKER_MODULES_DIR=@state:modules`, `BUNKER_LOCAL_LLM_SOCKET=@vulkan-socket`,
the disabled HTTP fallback `LLM_URL=http://127.0.0.1:1`, and
`BUNKER_BOOTSTRAP_USER_ID=@installed-owner`. As on Apple, the driver reserves
one fresh `usr_` owner ID and uses it for both the Gateway bootstrap owner
and Coder workspace ACL. Basic keeps its existing TCP-only binding.
The driver registers the pinned module manifest, generates run-local
credentials and shares its derived Coder key with the API and worker only.
Coder jobs use a separate rootless Podman store, the digest-pinned image
and no network. The current user's systemd manager delegates the resource
limits without exposing its socket to the jobs. Run `check-rc19-coder-full-wiring.py` with the exact archives
in a private loopback namespace to qualify the two processes and a synthetic
job. This does not exercise planner inference or replace Full acceptance.

Full Protocolist uses `protocolist_service()` for two rows backed by the
same reviewed `module-protocolist` AMD64 carrier (UID/GID 999).
`module-protocolist` starts the API with a signed loopback port and
verifies audio/`whisper-gigaam` readiness. The Gateway follows the API
and Vulkan with the same private local inference socket and
`DEFAULT_AGENT_MODEL=@selected-model`; `protocolist-worker` follows
the API and Gateway, has no listening port, and proves its own container
heartbeat. Both containers use one owned data mount and the 11 signed,
read-only model files. The coordinator requires both service IDs.

The worker receives a private read-only file for its generation grant
and calls only the owned Gateway completion URL configured for that
worker. The Gateway receives the named client credential and stock
pipe fence at launch; the API does not receive either. Full Vulkan needs
`--model @model:0 --alias @selected-model --ctx-size 20992 --parallel 1`.
The worker's resulting budget is 16,384 input tokens, 4,096 output
tokens and 512 reserved tokens. There is no legacy endpoint fallback.
Deployment still needs the non-root AMD component test and the installed
F12/F25 checks on the actual Gemma E4B run.

Full Memory uses the four roles from the signed Apple graph:
`pgvector`, `memory-runtime`, `memory-runtime-worker` (the same Linux
image with the stock worker command) and `module-memory`. Only pgvector
owns persistent state; on Linux its socket uses a private writable bind mount under
the run's state with PostgreSQL's mapped UID/GID 999, while its root stays read-only. The DB
and runtime credentials are generated for the run, and the same derived
Memory token is delivered to the authenticated provider and Gateway.
No file-backend fallback is allowed.

The Linux adapter uses a [private Podman bridge](https://docs.podman.io/en/v5.4.0/markdown/podman-network-create.1.html#internal)
with the stock service aliases. Only the authenticated provider is
published to Full's loopback. PostgreSQL, the runtime API and the worker
are not published. Gateway follows the provider and worker; readiness
requires the real `mem0plus-runtime-v1` backend and a worker heartbeat.
The [stock parity checker](../check-rc19-full-stock-parity.py) can compare
the four service definitions with the signed Apple graph
and AMD Compose. The actual rootless network and Memory behavior on AMD
must still be qualified before the installed F07 test.

The RC19 AMD64 Aura Home Console archive is built from commit
`87c272df1f4be19b31fa77a294612ef7c2d92fc7` with
`build-rc19-aura-amd64.sh`, using its pinned Node image. For its Full service
row use `/api/healthz`, UID 100 and GID 101 from the built image, set
`AURA_CONSOLE_VERSION=0.4.2`, and point the
server-side `AURA_UPSTREAM_URL` to the signed Gateway loopback port and
`/v1/modules/aura-home`. It must follow Gateway. The isolated component
test deliberately omitted the upstream and is not the Full browser test.

The approved AMD operator must provision the isolated namespace before invoking
the coordinator. Start and stop must run as the same non-root Linux user in
the **same retained, loopback-only** network namespace, with pidfds, native
Vulkan access, and compatible `/usr/bin/node` and rootless `/usr/bin/podman`
already available. Podman uses the namespace's local network and private
graph/run roots; there is no image pull, port forwarding or access to a shared
container daemon. Stopping does not remove images, work state, or logs.

For new Full installations, the main private `oci` store uses native rootless
Overlay, as does the already separate OpenClaw store. This avoids copying
the entire image filesystem into each writable layer. Basic and the separate
Coder and Wiki stores keep their existing storage configuration. Do not
convert a stopped VFS store in place: Full resume verifies the original
database paths and storage driver, and refuses a different backend. Qualify
this change on a fresh isolated Linux Full before sealing a successor kit;
existing signed media and stopped test evidence remain unchanged.

For RC19, use a 300-second signed Basic activation allowance and a 900-second
signed Full allowance, matching the stock Apple Full launch scenario. The
Full allowance covers native and OCI preparation, image imports and service
readiness. In the actual AMD acceptance run, the former 600-second envelope
expired at the Protocolist API launch after Memory and OpenClaw had started;
this did not prove a Protocolist application failure. Changing the allowance
requires a new reviewed and signed manifest, not an override of a signed kit.

Use a short, private runtime path (separate from the prepared payload and
evidence directories) and a short run ID for Full. For example, on the AMD
acceptance host use `RUNTIME_ROOT=$(mktemp -d "$HOME/r19.XXXXXXXX")` and
`RUN_ID=amd-rc19-f01`. The root must remain on the same filesystem as the
prepared directory. Podman 5.7.0 creates a pathname Unix-domain socket below
`$RUNTIME_ROOT/$RUN_ID/xdg-run/libpod/tmp/rootlessport<random>/.bp.sock`.
Linux permits at most 107 bytes in that pathname (excluding the terminating
NUL). A 109-byte actual path reproduced a hang in the Memory provider's
port helper before its application started; the same length was rejected
by `AF_UNIX` bind. Keep the payload and full diagnostic evidence at their
existing locations; only the runtime root and run ID need to be short. Do
not replace the internal Memory network or loosen its authentication to
work around the port helper.

For Full only, the operator must also provision and retain a mount namespace
with private propagation. Before start, create
`$RUNTIME_ROOT/$RUN_ID/xdg-run/systemd` for the non-root runtime user (all
three directories owned by that user and mode 0700, no symlinks or other
files), and create an empty mountpoint named `private` there. Inside the
retained mount namespace only, verify that
`/run/user/<runtime-uid>/systemd/private` is the canonical socket owned by the
runtime user, then bind that socket file to the mountpoint. Do not mount the
user runtime directory; the single socket is needed by Podman's host-side
internal DNS helper and must not be passed into any container. Run the
coordinator as the non-root user inside both namespaces. Keep the same
namespaces and socket bind through confirmed stop; preserve the journal on
any refusal. The signed driver checks the socket inode and private mount,
records the mount namespace, and refuses a stop in a different one. Basic
must still use a new run ID without precreating its run directory.

The driver writes a single JSON object to stdout: `schema` (the protocol above),
`identity` containing `release`, `run_id`, `scope`, `model`, `manifest_sha256`,
and the canonical `prepared` directory, `result` (`ready` or `stopped`), and
`healthy_services`. The coordinator lists the expected exact Basic and Full
service names in `BASE_SERVICES` and `FULL_SERVICES`. On stop `healthy_services`
is empty. After start the coordinator checks the exact Core commit at `/version`,
Gateway readiness and the Console page over the signed loopback ports. It
verifies those ports are free after stop. Allowlisted plan/receipt validation
does not replace review and real execution of the native driver.

Once the driver has been qualified and included in a signed v2 kit, use
one shared, private `--runtime-root` on the same filesystem as the prepared
profiles, but not inside either one. For example:

```sh
python3 -B activate-amd-rc19.py start --prepared "$PREPARED" \
  --runtime-root "$RUNTIME_ROOT" --run-id amd-rc19-basic-01 \
  --manifest-sha256 "$REVIEWED_SHA" --scope basic --model gemma-4-e4b-it-q6-k
```

Use the same identity and arguments with `stop` to retire the owned run.
After the owned services have stopped, the driver allows a bounded grace
period for the loopback ports to become bindable. A port that remains
occupied still blocks a successful stop receipt.
The native Vulkan runtime is allowed up to 60 seconds to release its GPU
resources after SIGTERM, as is the Wiki worker. Other native services keep
the existing 10-second grace; a process that still has not exited is a
recovery-required failure, not a successful stop.

An ambiguous start, failed readiness or failed stop retains the exclusive
slot, first failure and private logs; it does not restart automatically or
release the slot for Full. Keep the driver, prepared state and runtime journal
unchanged until an explicit stop/recovery can be verified. No cleanup or
legacy service restart is performed by the coordinator.
A normal `start` still creates fresh state. A kit that includes the
resume-capable signed driver can use `resume` with a fresh `--run-id`
and `--resume-from` set to the last cleanly stopped run of the same profile. Keep the
same `--runtime-root`, prepared path, manifest digest, and model. This
creates new service processes and logs on the original installation state.
The old run cannot be forked into another successor; a failed old stop or
changed selection is refused.
Verify that the original account and chat reopen before accepting B05/B06.

For Full, preprovision the new run's private user-manager socket bind just as
for the first start. The clean-stop receipt binds the original installation
directories and Gateway databases to their filesystem identities. The
installation retains its Coder owner, module keys, database credentials and
n8n encryption key in a private installation record; each run gets new model
grants, native sockets and logs. Existing OCI image stores and static Geo
content are reused without loading the signed images and packs again.
The Podman graph root, run root, temporary directory and Memory network
configuration remain bound to the original installation. The driver checks
all four owned OCI stores are inactive and validates the paths recorded in
their database before declaring a clean stop or accepting a resume.
The original Qdrant collections are verified instead of restoring the English
snapshot or creating a new multilingual collection. As in the Apple Wiki
worker, a completed archive is skipped when its exact provenance count and
checkpoint agree; a partial archive retains its original checkpoint.
Do not treat old Full runs without these clean-stop and installation records
as resume-capable. Verify a same-candidate Full stop and resume with the
original account, chat, documents, module data, Geo workspace and unchanged
Wiki checkpoints before accepting F20. Verify background indexing starts or
continues from the retained cursor; completion is not an acceptance gate.

### Local n8n enrollment (Full only)

The signed registry contains the exact Apple enrolled definition alongside
the default unenrolled definition. Default Full remains unenrolled; the
owner explicitly selects `--n8n-admin` on a fresh Full or a clean Full
resume to provision the local workflow through the editor on its owned
loopback port. No external accounts or workflows are provisioned by the
installer. Stop that generation normally, then resume with a fresh run ID,
the same prepared selection and `--n8n-config /absolute/owner-only.json`.
Use the Apple `bunker.macos-full-n8n/v1` configuration with a private API
key, webhook authorization and explicit workflow allowlist (mode 0600).
The subsequent enrolled resume retains that private configuration unless
the owner explicitly switches to admin mode or supplies a new configuration.

The driver projects the signed enrolled definition into a generation-local
registry, preserves the original state and encryption key, and mounts the
catalog and credentials read-only. In enrolled mode the engine and bridge
use a separate owned internal network; only the bridge is published on
Full's loopback, not the editor. Core enables the five installed n8n tools
only for that mode after the authenticated bridge readiness check. The
normal approval and workflow allowlist are required; Community owner keys
remain supported as in Apple 1.2. Verify a real single execution, approval
and replay refusals, status tool readback without another execution, then
normal stop. A component qualification is not an installed F10 pass.
