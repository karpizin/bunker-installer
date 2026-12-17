#!/bin/bash
# Build RC19 Basic dependency images in a private Linux AMD64 rootless store.
set -euo pipefail
umask 077

root=${1:?expected owned RC19 input directory}
role=${2:?expected whisper, piper or embeddings}
[[ "$role" == whisper || "$role" == piper || "$role" == embeddings ]]
[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 && "$(id -u)" != 0 ]]
[[ -O "$root" && "$(realpath -e "$root")" == "$root" && "$root" == "$HOME/rc19-basic-deps-amd64."* ]]
work=$(mktemp -d "$root/$role-build.XXXXXX")
printf 'evidence_dir=%s\n' "$work"
exec > >(tee "$work/build.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$work/exit.txt"' EXIT

core=81d76966eba539344ac85e8ec7dc6320ba78dc11
whisper_revision=d1be6fde11ac6e0407606b4e42fe72d34add8037
image="localhost/bunker-rc19-$role:amd64"
uid=$(id -u)
config="$work/home/.config"
mkdir -p "$config/containers" "$work/context" "$work/tmp"
printf '[storage]\ndriver="overlay"\ngraphroot="%s/store"\nrunroot="%s/runroot"\n' "$work" "$work" > "$config/containers/storage.conf"
printf '[engine]\nremote=false\nevents_logger="file"\ntmp_dir="%s/libpod-tmp"\n' "$work" > "$config/containers/containers.conf"
pod() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" XDG_CONFIG_HOME="$config" XDG_RUNTIME_DIR="/run/user/$uid" \
    XDG_DATA_HOME="$work/home/.local/share" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    TMPDIR="$work/tmp" /usr/bin/podman --remote=false "$@"
}
pod info --format json > "$work/podman-info.json"
jq -e --arg store "$work/store" --arg run "$work/runroot" '
  .host.security.rootless and .host.arch == "amd64" and .store.graphRoot == $store and .store.runRoot == $run
' "$work/podman-info.json" >/dev/null

if [[ "$role" == whisper ]]; then
  base=docker.io/library/debian:bookworm-slim
  curl -4 -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 \
    --max-filesize 67108864 "https://codeload.github.com/ggml-org/whisper.cpp/tar.gz/$whisper_revision" \
    -o "$work/context/whisper-source.tgz"
  source_sha=$(sha256sum "$work/context/whisper-source.tgz" | cut -d ' ' -f1)
  cat > "$work/context/Containerfile" <<'DOCKER'
ARG BASE
FROM ${BASE} AS build
ARG SOURCE_SHA
RUN apt-get update && apt-get install -y --no-install-recommends build-essential ca-certificates cmake \
    && rm -rf /var/lib/apt/lists/*
COPY whisper-source.tgz /tmp/whisper-source.tgz
RUN echo "$SOURCE_SHA  /tmp/whisper-source.tgz" | sha256sum -c - \
    && mkdir /src && tar -xzf /tmp/whisper-source.tgz -C /src --strip-components=1 \
    && cmake -S /src -B /src/build -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
        -DGGML_NATIVE=OFF -DGGML_VULKAN=OFF -DWHISPER_BUILD_TESTS=OFF -DWHISPER_BUILD_SERVER=ON \
    && cmake --build /src/build --target whisper-server --parallel 2
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates ffmpeg libgomp1 libstdc++6 \
    && rm -rf /var/lib/apt/lists/* && mkdir /models
COPY --from=build /src/build/bin/whisper-server /usr/local/bin/whisper-server
WORKDIR /tmp
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/whisper-server"]
DOCKER
elif [[ "$role" == piper ]]; then
  base=docker.io/library/python:3.12-slim-bookworm
  server_sha=5a197ef94a3ccc05b6d21813a50d105f7dbd0dc5d48ce40143e6de49256771e8
  requirements_sha=bfff255ea0dc3996edd0148c4c7a93695cac5270c746757a1c5a934ada112c69
  printf '%s  %s\n' "$server_sha" "$root/voice-code/server.py" "$requirements_sha" "$root/piper-requirements.txt" \
    | sha256sum --strict -c -
  cp "$root/voice-code/server.py" "$work/context/server.py"
  cp "$root/piper-requirements.txt" "$work/context/requirements.txt"
  source_sha=$server_sha
  cat > "$work/context/Containerfile" <<'DOCKER'
ARG BASE
FROM ${BASE} AS wheels
COPY requirements.txt /tmp/requirements.txt
RUN pip download --only-binary=:all: --no-deps --index-url https://pypi.org/simple \
    -r /tmp/requirements.txt -d /wheelhouse \
    && cd /wheelhouse && sha256sum ./*.whl > SHA256SUMS
FROM ${BASE}
ARG SOURCE_SHA
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 \
    && rm -rf /var/lib/apt/lists/* && mkdir /models /app
COPY requirements.txt /app/requirements.txt
RUN --mount=type=bind,from=wheels,source=/wheelhouse,target=/wheelhouse,ro \
    cd /wheelhouse && sha256sum -c SHA256SUMS \
    && cp SHA256SUMS /app/wheel-sha256.txt \
    && pip install --no-index --no-deps --find-links=/wheelhouse -r /app/requirements.txt \
    && pip check
WORKDIR /app
COPY server.py /app/server.py
RUN echo "$SOURCE_SHA  /app/server.py" | sha256sum -c - && chmod 0644 /app/server.py
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/gunicorn"]
DOCKER
else
  base=docker.io/library/ubuntu:26.04
  source_sha=92f9473c2305959c2246a18d5f49d24a6db609784e69734db1314a4a253470f0
  native=${3:?expected the reviewed native Vulkan archive for embeddings}
  [[ -f "$native" && "$(realpath -e "$native")" == "$native" ]]
  printf '%s  %s\n' "$source_sha" "$native" | sha256sum --strict -c -
  cp "$native" "$work/context/llama-vulkan-linux-amd64.tar"
  cat > "$work/context/Containerfile" <<'DOCKER'
ARG BASE
FROM ${BASE}
ARG SOURCE_SHA
RUN apt-get update && apt-get install -y --no-install-recommends libvulkan1 libgomp1 libstdc++6 \
    && rm -rf /var/lib/apt/lists/* && mkdir /opt/llama /models
RUN --mount=type=bind,source=llama-vulkan-linux-amd64.tar,target=/tmp/llama.tar,ro \
    echo "$SOURCE_SHA  /tmp/llama.tar" | sha256sum -c - \
    && tar -xf /tmp/llama.tar -C /opt/llama --no-same-owner --no-same-permissions
ENV LD_LIBRARY_PATH=/opt/llama/vulkan
USER 10001:10001
ENTRYPOINT ["/opt/llama/vulkan/llama-server", "--device", "none", "--n-gpu-layers", "0", "--embedding", "--pooling", "mean", "--alias", "all-minilm", "--model", "/models/all-minilm.gguf", "--host", "127.0.0.1"]
DOCKER
fi

pod pull --platform linux/amd64 "$base"
pod image inspect "$base" > "$work/base-image.json"
digest=$(jq -er 'if length == 1 and .[0].Os == "linux" and .[0].Architecture == "amd64" then .[0].Digest else error("not Linux AMD64") end' "$work/base-image.json")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
pinned_base="${base%:*}@$digest"
pod image exists "$pinned_base"
pod build --pull=never --platform linux/amd64 --build-arg "BASE=$pinned_base" --build-arg "SOURCE_SHA=$source_sha" \
  --label "org.opencontainers.image.revision=$core" --label "io.bunkerai.rc19.build-role=$role" \
  --tag "$image" "$work/context"

archive="$work/$role-rc19-linux-amd64.oci.tar"
pod save --format oci-archive --output "$archive" "$image"
manifest=$(tar -xOf "$archive" index.json | jq -er 'if (.manifests|length)==1 then .manifests[0].digest else error("expected one manifest") end')
[[ "$manifest" =~ ^sha256:[a-f0-9]{64}$ ]]
tar -xOf "$archive" "blobs/sha256/${manifest#sha256:}" > "$work/manifest.json"
[[ "$(sha256sum "$work/manifest.json" | cut -d ' ' -f1)" == "${manifest#sha256:}" ]]
config_digest=$(jq -er .config.digest "$work/manifest.json")
[[ "$config_digest" =~ ^sha256:[a-f0-9]{64}$ ]]
tar -xOf "$archive" "blobs/sha256/${config_digest#sha256:}" > "$work/image-config.json"
[[ "$(sha256sum "$work/image-config.json" | cut -d ' ' -f1)" == "${config_digest#sha256:}" ]]
jq -e '.os=="linux" and .architecture=="amd64" and .config.User=="10001:10001"' "$work/image-config.json" >/dev/null
jq -n --arg role "$role" --arg rev "$core" --arg base "$pinned_base" --arg sha "$source_sha" \
  --arg manifest "$manifest" --arg config "$config_digest" --arg path "$archive" \
  --arg archive_sha "$(sha256sum "$archive" | cut -d ' ' -f1)" --argjson bytes "$(stat -c %s "$archive")" \
  '{role:$role,target:"linux/amd64",core_revision:$rev,base_image:$base,source_sha256:$sha,
    manifest_digest:$manifest,config_digest:$config,archive:$path,archive_sha256:$archive_sha,bytes:$bytes,
    installed_profile_acceptance:false,published:false}' > "$work/build-receipt.json"
printf 'artifact=%s\nreceipt=%s\n' "$archive" "$work/build-receipt.json"
