#!/bin/bash
# Exercise one staged upstream dependency without using an installed profile.
set -euo pipefail
umask 077
work=${1:?expected newly staged sidecar directory}
[[ "$(uname -m)" == x86_64 && "$(id -u)" != 0 && -O "$work" && "$(realpath -e "$work")" == "$work" ]]
receipt="$work/stage-receipt.json"
role=$(jq -er '.role | select(.=="pgvector" or .=="valhalla" or .=="n8n-engine")' "$receipt")
[[ "$work" == "$HOME/rc19-full-$role-amd64."* ]]
archive=$(jq -er '.archive' "$receipt")
digest=$(jq -er '.config_digest' "$receipt")
sha=$(jq -er '.archive_sha256' "$receipt")
[[ "$archive" == "$work/$role-rc19-linux-amd64.oci.tar" && "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$sha" "$archive" | sha256sum --strict -c -

uid=$(id -u)
config="$work/home/.config"
pod() {
  env -i PATH=/usr/bin:/bin HOME="$work/home" XDG_CONFIG_HOME="$config" XDG_RUNTIME_DIR="/run/user/$uid" \
    XDG_DATA_HOME="$work/home/.local/share" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
    TMPDIR="$work/tmp" /usr/bin/podman --remote=false "$@"
}
pod info --format json | jq -e --arg store "$work/store" '
  .host.security.rootless and .host.arch=="amd64" and .store.graphRoot==$store
' >/dev/null
pod image inspect "$digest" | jq -e --arg config "${digest#sha256:}" '
  length==1 and (.[0].Id | sub("^sha256:";""))==$config and .[0].Os=="linux" and .[0].Architecture=="amd64"
' >/dev/null
args=(run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges)

case "$role" in
  pgvector)
    pod "${args[@]}" --user postgres --entrypoint /bin/sh "$digest" -ec '
      test "$(ls /sys/class/net)" = lo
      test "$(id -u)" != 0
      state=$(mktemp -d)
      cd "$state"
      initdb -D database -U postgres --auth=trust --no-locale >/dev/null
      pg_ctl -D database -o "-c listen_addresses= -k $state" -w start >/dev/null
      trap "pg_ctl -D database -w stop >/dev/null" EXIT
      version=$(psql -h "$state" -U postgres -At -v ON_ERROR_STOP=1 -c "CREATE EXTENSION vector; SELECT extversion FROM pg_extension WHERE extname = '"'"'vector'"'"';")
      test -n "$version"
      test "$(psql -h "$state" -U postgres -At -v ON_ERROR_STOP=1 -c "SELECT ('"'"'[1,2]'"'"'::vector <-> '"'"'[1,2]'"'"'::vector) = 0")" = t
      printf "pgvector extension: %s\n" "$version"
    '
    ;;
  valhalla)
    pod "${args[@]}" --user 10001:10001 --entrypoint /bin/sh "$digest" -ec '
      test "$(ls /sys/class/net)" = lo
      test "$(id -u)" != 0
      valhalla_service --version
    '
    ;;
  n8n-engine)
    pod "${args[@]}" --user 1000:1000 --entrypoint /bin/sh "$digest" -ec '
      test "$(ls /sys/class/net)" = lo
      test "$(id -u)" != 0
      export N8N_USER_FOLDER="$(mktemp -d)" N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false
      export N8N_LISTEN_ADDRESS=127.0.0.1 N8N_HOST=localhost N8N_PORT=15678
      test "$(n8n --version)" = 2.6.4
      n8n start &
      child=$!
      trap "kill $child 2>/dev/null || true" EXIT
      node -e '"'"'
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
(async () => {
    for (let i=0; i<75; ++i) {
        try {
            const result = await fetch("http://127.0.0.1:15678/healthz/readiness", {signal: AbortSignal.timeout(1000)});
            if (result.ok) return;
        } catch {}
        await sleep(400);
    }
    process.exitCode = 1;
})().catch(err => { console.error(err); process.exitCode = 1; });
'"'"'
    '
    ;;
esac
printf 'RC19_OFFLINE_%s_COMPONENT_PASS\n' "${role^^}"
