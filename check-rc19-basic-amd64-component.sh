#!/bin/bash
# Validate one exact staged OCI archive in a fresh store with no external network.
set -euo pipefail
umask 077
input=${1:?expected RC19 input directory}
build=${2:?expected successful component build directory}
role=${3:?expected embeddings, piper or whisper}
[[ -O "$input" && -O "$build" && "$(realpath -e "$build")" == "$build" && "$build" == "$input/"* ]]
[[ "$(uname -m)" == x86_64 && "$(id -u)" != 0 ]]
receipt="$build/build-receipt.json"
jq -e --arg role "$role" '.target=="linux/amd64" and .role==$role' "$receipt" >/dev/null
archive=$(jq -er .archive "$receipt")
image=$(jq -er .config_digest "$receipt")
sha=$(jq -er .archive_sha256 "$receipt")
[[ "$archive" == "$build/$role-rc19-linux-amd64.oci.tar" && "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$sha" "$archive" | sha256sum --strict -c -
work=$(mktemp -d "$input/$role-check.XXXXXX")
printf 'evidence_dir=%s\n' "$work"
exec > >(tee "$work/check.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$work/exit.txt"' EXIT

uid=$(id -u)
config="$work/home/.config"
mkdir -p "$config/containers" "$work/replies"
printf '[storage]\ndriver="overlay"\ngraphroot="%s/store"\nrunroot="%s/runroot"\n' "$work" "$work" > "$config/containers/storage.conf"
printf '[engine]\nremote=false\nevents_logger="file"\ncgroup_manager="cgroupfs"\ntmp_dir="%s/libpod-tmp"\n' "$work" > "$config/containers/containers.conf"
pod() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" XDG_CONFIG_HOME="$config" XDG_RUNTIME_DIR="/run/user/$uid" \
    XDG_DATA_HOME="$work/home/.local/share" /usr/bin/podman --remote=false "$@"
}
pod info --format json > "$work/podman-info.json"
jq -e --arg store "$work/store" '
   .host.security.rootless and .host.arch == "amd64" and .store.graphRoot == $store
' "$work/podman-info.json" >/dev/null
pod load -i "$archive"
pod image inspect "$image" | jq -e --arg image "${image#sha256:}" '
  length == 1 and (.[0].Id | sub("^sha256:";"")) == $image and
  .[0].Os == "linux" and .[0].Architecture == "amd64"
' >/dev/null
common=(run --rm --network=none --pull=never --cap-drop=ALL --security-opt=no-new-privileges
        --userns=keep-id:uid=10001,gid=10001 --user=10001:10001
        --mount "type=bind,source=$work/replies,target=/data,rw" --entrypoint /bin/bash)
# Only the loopback interface is available to the server and its client.
common_script='set -euo pipefail
[[ "$(ls /sys/class/net)" == lo ]]
wait_http() {
  for i in {1..100}; do
    kill -0 "$child" || return 1
    if (printf "GET %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" "$1" >&3; IFS= read -r line <&3; [[ "$line" == "HTTP/1.1 200 "* ]]) 3<>/dev/tcp/127.0.0.1/18080 2>/dev/null; then
      return
    fi
    sleep .25
  done
  return 1
}'

case "$role" in
  embeddings)
    mount="type=bind,source=$input/payload/all-minilm.gguf,target=/models/all-minilm.gguf,ro"
    pod "${common[@]}" --mount "$mount" "$image" -c "$common_script
      /opt/llama/vulkan/llama-server --device none --n-gpu-layers 0 --embedding --pooling mean --alias all-minilm --model /models/all-minilm.gguf --host 127.0.0.1 --port 18080 --threads 2 >/data/server.log 2>&1 &
      child=\$!; trap 'kill \"\$child\" 2>/dev/null || true' EXIT
      wait_http /health
      body='{\"model\":\"all-minilm\",\"input\":\"A synthetic local retrieval check.\"}'
      exec 3<>/dev/tcp/127.0.0.1/18080
      printf 'POST /v1/embeddings HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \"\${#body}\" \"\$body\" >&3
      timeout 15 cat <&3 >/data/reply.http"
    python3 - "$work/replies/reply.http" <<'PY'
import http.client, json, math, sys
from pathlib import Path

with Path(sys.argv[1]).open("rb") as stream:
    response = http.client.HTTPResponse(type("FileSocket", (), {"makefile": lambda *_: stream})())
    response.begin()
    assert response.status == 200
    value = json.load(response)
    vector = value["data"][0]["embedding"]
    assert value["model"] == "all-minilm" and len(vector) == 384 and all(math.isfinite(x) for x in vector)
PY
    ;;
  piper)
    pod "${common[@]}" --mount "type=bind,source=$input/voices,target=/models,ro" "$image" -c "$common_script
      gunicorn --bind 127.0.0.1:18080 --workers 1 --threads 2 --timeout 90 server:app >/data/server.log 2>&1 &
      child=\$!; trap 'kill \"\$child\" 2>/dev/null || true' EXIT
      wait_http /health
      python -c '
import json, urllib.request, wave
health = json.load(urllib.request.urlopen(\"http://127.0.0.1:18080/health\", timeout=5))
assert health[\"en_voice_model\"].endswith(\"en_US-lessac-medium.onnx\")
assert health[\"ru_voice_model\"].endswith(\"ru_RU-irina-medium.onnx\")
for lang, text in [(\"en\", \"The bunker test is working.\"), (\"ru\", \"\u0422\u0435\u0441\u0442 \u043f\u0440\u043e\u0432\u0435\u0440\u043a\u0438 \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442.\")]:
    request = urllib.request.Request(\"http://127.0.0.1:18080/tts\", json.dumps({\"text\": text}).encode(), {\"Content-Type\": \"application/json\"})
    path = \"/data/\" + lang + \".wav\"
    with urllib.request.urlopen(request, timeout=60) as response:
        assert response.headers.get_content_type() == \"audio/wav\"
        with open(path, \"wb\") as stream:
            stream.write(response.read())
    with wave.open(path) as audio:
        assert audio.getnframes() > audio.getframerate() / 4
'
      python -m pip check
      cp /app/wheel-sha256.txt /data/wheel-sha256.txt"
    ;;
  whisper)
    wav=${4:?expected validated synthetic English WAV from the Piper check}
    [[ -s "$wav" && "$(realpath -e "$wav")" == "$wav" && "$wav" == "$input"/piper-check.*/replies/en.wav ]]
    pod "${common[@]}" --mount "type=bind,source=$input/payload/ggml-small.bin,target=/models/ggml-small.bin,ro" \
      --mount "type=bind,source=$wav,target=/models/test.wav,ro" "$image" -c "$common_script
      /usr/local/bin/whisper-server -m /models/ggml-small.bin -l auto --host 127.0.0.1 --port 18080 --convert --threads 2 >/data/server.log 2>&1 &
      child=\$!; trap 'kill \"\$child\" 2>/dev/null || true' EXIT
      wait_http /
      { printf -- '--rc19-fixture\r\nContent-Disposition: form-data; name=\"file\"; filename=\"test.wav\"\r\nContent-Type: audio/wav\r\n\r\n'; cat /models/test.wav; printf '\r\n--rc19-fixture--\r\n'; } >/data/multipart
      exec 3<>/dev/tcp/127.0.0.1/18080
      printf 'POST /inference HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=rc19-fixture\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' \"\$(wc -c </data/multipart)\" >&3
      cat /data/multipart >&3
      timeout 90 cat <&3 >/data/reply.http"
    python3 - "$work/replies/reply.http" <<'PY'
import http.client, json, sys
from pathlib import Path

with Path(sys.argv[1]).open("rb") as stream:
    response = http.client.HTTPResponse(type("FileSocket", (), {"makefile": lambda *_: stream})())
    response.begin()
    assert response.status == 200
    assert "test" in json.load(response)["text"].lower()
PY
    ;;
  *) exit 2 ;;
esac
printf 'RC19_OFFLINE_%s_COMPONENT_PASS\n' "${role^^}"
