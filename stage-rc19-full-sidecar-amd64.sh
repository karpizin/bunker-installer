#!/bin/bash
# Stage exact public registry children for Full in a separate rootless store.
set -euo pipefail
umask 077
role=${1:?expected pgvector, valhalla or n8n-engine}
source_mode=${2:-registry}
[[ "$source_mode" == registry || "$source_mode" == docker-cache ]]
case "$role" in
  pgvector)
    repo=docker.io/pgvector/pgvector
    parent=33198da2828a14c30348d2ccb4750833d5ed9a44c88d840a0e523d7417120337
    arm=417eabe00c71238357315d66d024607c6b9a414be3a3ea401d442c5bcbf0c00d
    expected_config=4c0c0efbd40e8ff42363074292654a7831cac506fc01a1c89627f1b1040ba341
    ;;
  valhalla)
    repo=ghcr.io/valhalla/valhalla-scripted
    parent=5d571a3e4c3b9ece838359fbaa12995ef70508093354c1685228fe35f841499d
    arm=428cc28f4ea19cfb2206764b34c71e893071fc69b162eb443bec5f4a13b1a28e
    expected_config=ff9b3286d47000bb64a77b1ace1450af07c64b021db7ee878050f798b0e096f2
    ;;
  n8n-engine)
    repo=docker.n8n.io/n8nio/n8n
    parent=b962d7f8ba9e990a0c530256d841fdc52312dce32173f29808e29a9430811ad3
    # The signed Mac carrier derives from this child by removing foreign ELF.
    arm=554a160f8db8bb0b5f1097dcb5551a66294c388bfbc430443e0c0d7074e8938c
    expected_config=a2e51a9b96070acec18d378c04fa1a6711213b77f2b9e1f62fa0253e63c04462
    ;;
  *) exit 2 ;;
esac
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 && "$(id -u)" != 0 ]]
work=$(mktemp -d "$HOME/rc19-full-$role-amd64.XXXXXX")
printf 'evidence_dir=%s\n' "$work"
exec > >(tee "$work/stage.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$work/exit.txt"' EXIT

dd of="$work/upstream-index.json" bs=65536 count=16 iflag=fullblock status=none
printf '%s  %s\n' "$parent" "$work/upstream-index.json" | sha256sum --strict -c -
amd=$(jq -er --arg arm "sha256:$arm" '
  def matches($arch): [.manifests[] | select(.platform.os=="linux" and .platform.architecture==$arch)];
  if .schemaVersion == 2 and (matches("arm64") | length) == 1 and (matches("arm64")[0].digest == $arm)
     and (matches("amd64") | length) == 1
  then matches("amd64")[0].digest else error("the RC19 ARM64 child or unique AMD64 sibling is missing") end
' "$work/upstream-index.json")
[[ "$amd" =~ ^sha256:[a-f0-9]{64}$ ]]

uid=$(id -u)
config="$work/home/.config"
mkdir -p "$config/containers" "$work/tmp"
printf '[storage]\ndriver="overlay"\ngraphroot="%s/store"\nrunroot="%s/runroot"\n' "$work" "$work" > "$config/containers/storage.conf"
printf '[engine]\nremote=false\nevents_logger="file"\ntmp_dir="%s/libpod-tmp"\n' "$work" > "$config/containers/containers.conf"
pod() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" XDG_CONFIG_HOME="$config" XDG_RUNTIME_DIR="/run/user/$uid" \
    XDG_DATA_HOME="$work/home/.local/share" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    TMPDIR="$work/tmp" /usr/bin/podman --remote=false "$@"
}
pod info --format json > "$work/podman-info.json"
jq -e --arg store "$work/store" --arg run "$work/runroot" '
  .host.security.rootless and .host.arch=="amd64" and .store.graphRoot==$store and .store.runRoot==$run
' "$work/podman-info.json" >/dev/null
ref="$repo@$amd"
archive="$work/$role-rc19-linux-amd64.oci.tar"
if [[ "$source_mode" == docker-cache ]]; then
  cached="$repo@sha256:$parent"
  docker image inspect "$cached" > "$work/cached-image.json"
  jq -e --arg cached "$cached" '
    length==1 and .[0].Os=="linux" and .[0].Architecture=="amd64" and
    (.[0].RepoDigests | index($cached) != null)
  ' "$work/cached-image.json" >/dev/null
  docker image save --platform linux/amd64 --output "$work/docker-readback.tar" "$cached"
  python3 - "$work/docker-readback.tar" "$archive" "$amd" "sha256:$expected_config" <<'PY'
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import PurePosixPath

source, destination, manifest_pin, config_pin = sys.argv[1:]
with tarfile.open(source, "r:") as reader, tarfile.open(destination, "x:") as writer:
    members = {}
    for member in reader:
        key = str(PurePosixPath(member.name))
        if key in members:
            raise ValueError(f"duplicate cached OCI member: {key}")
        members[key] = member

    def blob(pin, size=None):
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", pin):
            raise ValueError("invalid cached OCI blob digest")
        key = "blobs/sha256/" + pin[7:]
        entry = members[key]
        if not entry.isfile() or not (entry.size > 0 and (size is None or entry.size == size)):
            raise ValueError(f"unexpected cached OCI entry: {key}")
        with reader.extractfile(entry) as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != pin[7:]:
                raise ValueError(f"cached OCI blob digest mismatch: {key}")
        return key, entry

    manifest_path, manifest_entry = blob(manifest_pin)
    if manifest_entry.size > 1 << 20:
        raise ValueError("cached OCI manifest is too large")
    manifest = json.load(reader.extractfile(manifest_entry))
    if manifest["schemaVersion"] != 2 or manifest["config"]["digest"] != config_pin:
        raise ValueError("selected cached manifest has the wrong config")
    config_path, config_entry = blob(config_pin, manifest["config"]["size"])
    if config_entry.size > 1 << 20:
        raise ValueError("cached OCI config is too large")
    config = json.load(reader.extractfile(config_entry))
    if (config["os"], config["architecture"]) != ("linux", "amd64"):
        raise ValueError("cached OCI config is not Linux AMD64")
    selected = {manifest_path: manifest_entry, config_path: config_entry}
    for layer in manifest["layers"]:
        key, entry = blob(layer["digest"], layer["size"])
        selected[key] = entry

    def add(name, length, stream):
        info = tarfile.TarInfo(name)
        info.mode, info.size = 0o644, length
        writer.addfile(info, stream)

    index = json.dumps({"schemaVersion": 2, "manifests": [{
        "digest": manifest_pin, "size": manifest_entry.size, "mediaType": manifest["mediaType"],
        "platform": {"os": "linux", "architecture": "amd64"},
    }]}).encode()
    layout = b'{"imageLayoutVersion":"1.0.0"}'
    add("index.json", len(index), io.BytesIO(index))
    add("oci-layout", len(layout), io.BytesIO(layout))
    for name, entry in sorted(selected.items()):
        with reader.extractfile(entry) as stream:
            add(name, entry.size, stream)
PY
  pod load -i "$archive"
else
  pod pull --retry=0 --platform linux/amd64 "$ref"
  pod image inspect "$ref" > "$work/registry-image.json"
  jq -e --arg manifest "$amd" --arg config "$expected_config" '
    length == 1 and .[0].Digest==$manifest and (.[0].Id | sub("^sha256:";""))==$config
    and .[0].Os=="linux" and .[0].Architecture=="amd64"
  ' "$work/registry-image.json" >/dev/null
  pod save --format oci-archive --output "$archive" "$ref"
fi

manifest=$(tar -xOf "$archive" index.json | jq -er '
  if (.manifests|length)==1 then .manifests[0].digest else error("expected one exported manifest") end')
[[ "$manifest" =~ ^sha256:[a-f0-9]{64}$ ]]
tar -xOf "$archive" "blobs/sha256/${manifest#sha256:}" > "$work/manifest.json"
[[ "$(sha256sum "$work/manifest.json" | cut -d ' ' -f1)" == "${manifest#sha256:}" ]]
jq -e --arg config "sha256:$expected_config" '.config.digest==$config' "$work/manifest.json" >/dev/null
tar -xOf "$archive" "blobs/sha256/$expected_config" > "$work/config.json"
[[ "$(sha256sum "$work/config.json" | cut -d ' ' -f1)" == "$expected_config" ]]
jq -e '.os=="linux" and .architecture=="amd64"' "$work/config.json" >/dev/null
jq -n --arg role "$role" --arg index "sha256:$parent" --arg arm "sha256:$arm" --arg child "$amd" \
  --arg manifest "$manifest" --arg config "sha256:$expected_config" --arg path "$archive" \
  --arg source_mode "$source_mode" --arg sha "$(sha256sum "$archive" | cut -d ' ' -f1)" \
  --argjson bytes "$(stat -c %s "$archive")" \
  '{role:$role,target:"linux/amd64",upstream_index_digest:$index,upstream_arm64_digest:$arm,
    upstream_amd64_digest:$child,manifest_digest:$manifest,config_digest:$config,archive:$path,
    archive_sha256:$sha,bytes:$bytes,source_mode:$source_mode,installed_profile_acceptance:false,published:false}' > "$work/stage-receipt.json"
printf 'artifact=%s\nreceipt=%s\n' "$archive" "$work/stage-receipt.json"
