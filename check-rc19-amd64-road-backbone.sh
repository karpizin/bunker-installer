#!/bin/bash
# Check local routes on the exact RC19 five-country graph, not an installed profile.
set -euo pipefail
umask 077
image_root=${1:?expected the staged Valhalla directory}
retained=${2:-}
[[ "$(uname -m)" == x86_64 && "$(id -u)" != 0 && -O "$image_root" ]]
[[ "$(realpath -e "$image_root")" == "$image_root" && "$image_root" == "$HOME/rc19-full-valhalla-amd64."* ]]
receipt="$image_root/stage-receipt.json"
digest=$(jq -er '.config_digest|select(.=="sha256:ff9b3286d47000bb64a77b1ace1450af07c64b021db7ee878050f798b0e096f2")' "$receipt")
package=${RC19_ROAD_PACKAGE:?expected the absolute path to the reviewed five-country road package}
package_sha=0ec1a15baae9ade0997c16dc0bace50b8586b156c4b9a472c7962acd73df924c
[[ "$(realpath -e "$package")" == "$package" && "$(stat -c %s "$package")" == 1435525637 ]]
printf '%s  %s\n' "$package_sha" "$package" | sha256sum --strict -c -
work=$(mktemp -d "$HOME/rc19-amd64-backbone-check.XXXXXX")
printf 'evidence_dir=%s\n' "$work"
exec > >(tee "$work/check.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$work/exit.txt"' EXIT

if [[ -n "$retained" ]]; then
  [[ -O "$retained" && "$(realpath -e "$retained")" == "$retained" && "$retained" == "$HOME"/rc19-amd64-backbone-check.*/routing.tar ]]
  outer="$retained"
else
  outer="$work/routing.tar"
  tar --zstd -xOf "$package" russia-backbone/2026-12-12.1/routing.tar > "$outer"
fi
[[ "$(stat -c %s "$outer")" == 811223040 ]]
printf '%s  %s\n' 0edd4ab4a8420d2b24220b8d0ead649760432db550d22dddd88af8fbc51708a6 "$outer" | sha256sum --strict -c -
# routing.tar is a transport envelope, not the Valhalla tile extract.
mkdir "$work/replies" "$work/runtime"
for member in metadata.json valhalla.json valhalla_tiles.tar; do
  tar -xOf "$outer" "$member" > "$work/runtime/$member"
done
[[ "$(stat -c %s "$work/runtime/valhalla_tiles.tar")" == 811212800 ]]
jq -e '.schema_version=="bunker.geo.routing/v1" and .engine=="valhalla" and .profiles==["car"]' "$work/runtime/metadata.json" >/dev/null
jq -e '.mjolnir.tile_extract=="/custom_files/valhalla_tiles.tar"' "$work/runtime/valhalla.json" >/dev/null
uid=$(id -u)
pod() {
  env -i PATH=/usr/bin:/bin HOME="$image_root/home" XDG_CONFIG_HOME="$image_root/home/.config" \
    XDG_DATA_HOME="$image_root/home/.local/share" XDG_RUNTIME_DIR="/run/user/$uid" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" TMPDIR="$image_root/tmp" /usr/bin/podman --remote=false "$@"
}
pod info --format json | jq -e --arg store "$image_root/store" '
  .host.security.rootless and .host.arch=="amd64" and .store.graphRoot==$store
' >/dev/null
pod run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges \
  --userns=keep-id:uid=10001,gid=10001 --user=10001:10001 \
  --mount "type=bind,source=$work/runtime,target=/custom_files,ro" \
  --mount "type=bind,source=$work/replies,target=/data,rw" --entrypoint /bin/sh "$digest" -ec '
    test "$(ls /sys/class/net)" = lo
    cd /tmp
    route() {
      label=$1
      request=$2
      valhalla_service /custom_files/valhalla.json route "$request" > "/data/$label.json" 2> "/data/$label.stderr"
    }
    route RU-Moscow      "{\"locations\":[{\"lat\":55.766,\"lon\":37.605},{\"lat\":55.758,\"lon\":37.614}],\"costing\":\"auto\"}"
    route BY-Minsk       "{\"locations\":[{\"lat\":53.9045,\"lon\":27.560},{\"lat\":53.915,\"lon\":27.589}],\"costing\":\"auto\"}"
    route LT-Vilnius     "{\"locations\":[{\"lat\":54.686,\"lon\":25.279},{\"lat\":54.699,\"lon\":25.280}],\"costing\":\"auto\"}"
    route LV-Riga        "{\"locations\":[{\"lat\":56.950,\"lon\":24.117},{\"lat\":56.964,\"lon\":24.133}],\"costing\":\"auto\"}"
    route EE-Tallinn     "{\"locations\":[{\"lat\":59.438,\"lon\":24.754},{\"lat\":59.424,\"lon\":24.752}],\"costing\":\"auto\"}"
  '
for name in RU-Moscow BY-Minsk LT-Vilnius LV-Riga EE-Tallinn; do
  jq -er --arg name "$name" '
    if .trip.status==0 and .trip.units=="kilometers" and (.trip.legs|length)>0
      and .trip.summary.length > 0 and .trip.summary.length < 25
    then [$name,.trip.summary.length] | @tsv else error("the route failed its local-only check") end
  ' "$work/replies/$name.json"
done
printf 'RC19_OFFLINE_FIVE_COUNTRY_BACKBONE_COMPONENT_PASS\n'
