#!/bin/bash
# Verify Coder importability under CPython 3.12 AMD64, not worker readiness.
set -euo pipefail
location=${1:?expected owned Coder check directory}
sha=${2:?expected reviewed archive SHA-256}
[[ "$(uname -m)" == x86_64 && -O "$location" && "$(realpath -e "$location")" == "$location" ]]
[[ "$location" == "$HOME/rc19-coder-amd64-wheelcheck."* && "$sha" =~ ^[0-9a-f]{64}$ ]]
archive="$location/bunker-coder-0.4.6-linux-amd64-unsigned.tar.gz"
printf '%s  %s\n' "$sha" "$archive" | sha256sum --strict -c -
store=${3:?expected the owned private Podman store with the pinned Python image}
[[ -d "$store" && -O "$store" && "$(realpath -e "$store")" == "$store" ]]
uid=$(id -u)
engine() {
  env -i PATH=/usr/bin:/bin HOME="$store/home" XDG_CONFIG_HOME="$store/home/.config" \
    XDG_DATA_HOME="$store/home/.local/share" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" TMPDIR="$store/tmp" /usr/bin/podman --remote=false "$@"
}
engine info --format json | jq -e --arg store "$store/store" '.host.security.rootless and .store.graphRoot==$store' >/dev/null
engine run -i --rm --network=none --pull=never --cap-drop=ALL --security-opt=no-new-privileges \
  --userns=keep-id --user "$uid:$(id -g)" --mount "type=bind,source=$archive,target=/input/coder.tar.gz,ro" \
  --entrypoint /bin/sh docker.io/library/python@sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d -eu <<'CONTAINER'
test "$(ls /sys/class/net)" = lo
test "$(uname -m)" = x86_64
cd "$(mktemp -d)"
export PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
tar --no-same-owner --no-same-permissions -xzf /input/coder.tar.gz
(cd bunker-module-coder/offline-wheels && sha256sum --strict -c SHA256SUMS)
python -m venv ./runtime
./runtime/bin/pip install --no-index --no-deps bunker-module-coder/offline-wheels/*.whl
./runtime/bin/pip check
./runtime/bin/python - <<'PY'
from importlib.metadata import version
import sys

import bunker_coder.api
import bunker_coder.worker
import httptools
import pydantic_core
import uvloop
import watchfiles

assert sys.version_info[:2] == (3, 12)
assert version("bunker-module-coder") == "0.4.6"
print("RC19_CODER_AMD64_OFFLINE_WHEELHOUSE_PASS")
PY
CONTAINER
