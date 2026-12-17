#!/bin/bash
# Run on the AMD build host. stdin is the pinned Git source archive.
set -euo pipefail
umask 077

revision=87c272df1f4be19b31fa77a294612ef7c2d92fc7
source_sha=9b1a43acc28a39f7e2cdd65221cb0b9fd4f0a4a52f2c78efe9dbaa6416ea85bd
base_image='docker.io/library/node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a'
image=localhost/aura-home-console:0.4.2-rc19-amd64
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 && "$(id -u)" != 0 ]]
scratch=$(mktemp -d "$HOME/rc19-aura-0.4.2-amd64.XXXXXX")
printf 'evidence_dir=%s\n' "$scratch"
exec > >(tee "$scratch/build.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$scratch/exit.txt"' EXIT

dd of="$scratch/source.tar.gz" bs=65536 count=32 iflag=fullblock status=none
printf '%s  %s\n' "$source_sha" "$scratch/source.tar.gz" | sha256sum --check
tar --extract --gzip --file "$scratch/source.tar.gz" --directory "$scratch" --no-same-owner --no-same-permissions
source="$scratch/aura-home-console"
[[ "$(tr -d '[:space:]' < "$source/VERSION")" == 0.4.2 ]]
[[ "$(jq -er .version "$source/package.json")" == 0.4.2 ]]

uid=$(id -u)
config="$scratch/home/.config"
mkdir -p "$config/containers" "$scratch/tmp"
printf '[storage]\ndriver="overlay"\ngraphroot="%s/store"\nrunroot="%s/runroot"\n' "$scratch" "$scratch" \
  > "$config/containers/storage.conf"
printf '[engine]\nremote=false\nevents_logger="file"\ntmp_dir="%s/libpod-tmp"\n' "$scratch" \
  > "$config/containers/containers.conf"
engine() {
  env -i PATH=/usr/bin:/bin HOME="$scratch/home" XDG_CONFIG_HOME="$config" XDG_RUNTIME_DIR="/run/user/$uid" \
    XDG_DATA_HOME="$scratch/home/.local/share" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    TMPDIR="$scratch/tmp" /usr/bin/podman --remote=false "$@"
}
engine info --format json > "$scratch/podman-info.json"
jq -e --arg store "$scratch/store" --arg run "$scratch/runroot" '
  .host.security.rootless and .host.arch == "amd64" and
  .store.graphRoot == $store and .store.runRoot == $run and .store.graphDriverName == "overlay"
' "$scratch/podman-info.json" >/dev/null
engine pull --platform linux/amd64 "$base_image"
engine image inspect "$base_image" > "$scratch/base-image.json"
jq -e 'length == 1 and .[0].Os == "linux" and .[0].Architecture == "amd64"' "$scratch/base-image.json" >/dev/null

engine build --pull=never --platform linux/amd64 --layers --target dependencies --tag "$image-dependencies" "$source"
engine run --rm --network=none --pull=never --cap-drop=ALL --security-opt=no-new-privileges \
  --volume "$source:/source:ro" "$image-dependencies" sh -ec 'cp -R /source/. /app/ && npm test'
engine build --pull=never --platform linux/amd64 --layers --label "org.opencontainers.image.revision=$revision" \
  --label org.opencontainers.image.version=0.4.2 --tag "$image" "$source"
engine image inspect "$image" > "$scratch/image.json"
jq -e --arg rev "$revision" '
  length == 1 and .[0].Os == "linux" and .[0].Architecture == "amd64" and
  .[0].Labels["org.opencontainers.image.revision"] == $rev and .[0].Labels["org.opencontainers.image.version"] == "0.4.2"
' "$scratch/image.json" >/dev/null

engine run --rm --network=none --pull=never --cap-drop=ALL --security-opt=no-new-privileges \
  --env HOSTNAME=127.0.0.1 --env AURA_CONSOLE_VERSION=0.4.2 --env NEXT_TELEMETRY_DISABLED=1 "$image" node -e '
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { readdirSync } = require("node:fs");
const { setTimeout: sleep } = require("node:timers/promises");
assert.deepEqual(readdirSync("/sys/class/net"), ["lo"]);
assert.equal(process.platform + "/" + process.arch, "linux/x64");
const app = spawn(process.execPath, ["server.js"], {stdio: "inherit"});
(async () => {
  try {
    let response;
    for (let i = 0; i < 50; i++) {
      assert.equal(app.exitCode, null, "Console exited before readiness");
      try {
        response = await fetch("http://127.0.0.1:3000/api/healthz", {signal: AbortSignal.timeout(1000)});
        if (response.ok) break;
      } catch {}
      await sleep(200);
    }
    assert.equal(response?.status, 200);
    const body = await response.json();
    assert.equal(body.version, "0.4.2");
    assert.equal(body.upstream_configured, false);
    const page = await fetch("http://127.0.0.1:3000/", {signal: AbortSignal.timeout(3000)});
    assert.equal(page.status, 200);
    assert.match(page.headers.get("content-type"), /^text\/html/);
    console.log("AURA_AMD64_OFFLINE_COMPONENT_PASS");
  } finally { app.kill(); }
})().catch(err => { console.error(err); process.exitCode = 1; });
'
archive="$scratch/aura-home-console-0.4.2-linux-amd64.oci.tar"
engine save --format oci-archive --output "$archive" "$image"
digest=$(tar -xOf "$archive" index.json | jq -er 'if (.manifests|length) == 1 then .manifests[0].digest else error("expected one image") end')
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
tar -xOf "$archive" "blobs/sha256/${digest#sha256:}" > "$scratch/manifest.json"
[[ "$(sha256sum "$scratch/manifest.json" | cut -d ' ' -f1)" == "${digest#sha256:}" ]]
config_digest=$(jq -er '.config.digest' "$scratch/manifest.json")
image_id=$(jq -er '.[0].Id | sub("^sha256:";"")' "$scratch/image.json")
[[ "$config_digest" == "sha256:$image_id" ]]
jq -n --arg revision "$revision" --arg source "$source_sha" --arg base "$base_image" \
  --arg digest "$digest" --arg config "$config_digest" --arg archive "$(basename "$archive")" \
  --arg sha "$(sha256sum "$archive" | cut -d ' ' -f1)" --argjson bytes "$(stat -c %s "$archive")" \
  '{role:"aura-home-console",version:"0.4.2",target:"linux/amd64",revision:$revision,source_sha256:$source,
    base_image:$base,manifest_digest:$digest,config_digest:$config,archive:$archive,archive_sha256:$sha,bytes:$bytes,
    unit_and_offline_component:"passed",installed_profile_acceptance:false,published:false}' > "$scratch/receipt.json"
printf 'artifact=%s\nreceipt=%s\n' "$archive" "$scratch/receipt.json"
