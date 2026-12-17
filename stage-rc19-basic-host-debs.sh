#!/bin/bash
# Resolve and cache an Ubuntu AMD64 package closure; never install on the host.
set -euo pipefail
umask 077
input=${1:?expected owned RC19 input directory}
snapshot=${2:?expected Ubuntu snapshot UTC}
cache_from=${3:-}
[[ "$snapshot" =~ ^[0-9]{8}T[0-9]{6}Z$ && "$(dpkg --print-architecture)" == amd64 && "$(id -u)" != 0 ]]
grep -Fxq 'VERSION_CODENAME=resolute' /etc/os-release
[[ -O "$input" && "$(realpath -e "$input")" == "$input" && "$input" == "$HOME/rc19-basic-deps-amd64."* ]]
work=$(mktemp -d "$input/host-debs.XXXXXX")
printf 'evidence_dir=%s\n' "$work"
exec > >(tee "$work/resolve.log") 2>&1
trap 'status=$?; printf "exit=%s utc=%s\n" "$status" "$(date -u +%FT%TZ)" > "$work/exit.txt"' EXIT

mkdir -p "$work/"{apt.conf.d,preferences.d,sources.d,lists/partial,cache/archives/partial,log,host-packages/debs}
: > "$work/status"
cat > "$work/apt.conf" <<APT
Dir::Etc::main "$work/apt.conf";
Dir::Etc::parts "$work/apt.conf.d";
Dir::Etc::sourcelist "$work/ubuntu.sources";
Dir::Etc::sourceparts "$work/sources.d";
Dir::Etc::preferences "$work/preferences";
Dir::Etc::preferencesparts "$work/preferences.d";
Dir::State "$work";
Dir::State::status "$work/status";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Dir::Cache::archives "$work/cache/archives";
Dir::Log "$work/log";
APT::Architecture "amd64";
Debug::NoLocking "true";
Acquire::Retries "1";
Acquire::http::Timeout "25";
Acquire::https::Timeout "25";
Acquire::Languages "none";
APT
cat > "$work/ubuntu.sources" <<APT
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: resolute resolute-updates resolute-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Snapshot: $snapshot

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: resolute resolute-updates resolute-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
Snapshot: no
APT
roots=(python3 python3.14-venv nodejs podman runc conmon uidmap slirp4netns passt openssl ca-certificates iproute2
       mesa-vulkan-drivers vulkan-tools libvulkan1 libgomp1)
exact=()
for pkg in "${roots[@]}"; do
  record=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Version}' "$pkg")
  [[ "$record" == 'ii '*$'\t'* ]]
  version=${record##*$'\t'}
  exact+=("$pkg=$version")
done
printf '%s\n' "${exact[@]}" > "$work/host-packages/roots.lock"

export APT_CONFIG="$work/apt.conf"
dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\n' | awk -F '\t' '
  $1=="ii " && $4 ~ /^(amd64|all)$/ && $2 ~ /^[a-z0-9][a-z0-9.+-]+$/ && $3 ~ /^[0-9A-Za-z.+:~_-]+$/ {
    printf "Package: %s\nPin: version %s\nPin-Priority: 1001\n\n", $2, $3
  }
' > "$work/preferences"
if [[ -n "$cache_from" ]]; then
  [[ -O "$cache_from" && "$(realpath -e "$cache_from")" == "$cache_from" && "$cache_from" == "$input/host-debs."* ]]
  cmp "$cache_from/ubuntu.sources" "$work/ubuntu.sources"
  grep -q '^Reading package lists\.\.\.$' "$cache_from/resolve.log"
  find "$cache_from/lists" -maxdepth 1 -type f ! -name lock -exec cp --reflink=auto -t "$work/lists" -- {} +
fi
apt-get --error-on=any update
apt-get --simulate --no-install-recommends install "${exact[@]}" | tee "$work/simulate.log"
apt-get --print-uris --download-only --assume-yes --no-install-recommends install "${exact[@]}" > "$work/download-plan.log"
apt-get --download-only --assume-yes --no-install-recommends install "${exact[@]}"
apt-get --no-download --download-only --assume-yes --no-install-recommends install "${exact[@]}"

for pkg in "$work/cache/archives/"*.deb; do
  name=$(dpkg-deb -f "$pkg" Package)
  version=$(dpkg-deb -f "$pkg" Version)
  architecture=$(dpkg-deb -f "$pkg" Architecture)
  [[ "$architecture" == amd64 || "$architecture" == all ]]
  sha=$(sha256sum "$pkg" | cut -d ' ' -f1)
  ln "$pkg" "$work/host-packages/debs/"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$version" "$architecture" "$sha" "$(stat -c %s "$pkg")" "$(basename "$pkg")"
done | LC_ALL=C sort > "$work/host-packages/packages.tsv"
printf 'ubuntu\t26.04\tamd64\t%s\n' "$snapshot" > "$work/host-packages/platform.tsv"
cp "$work/ubuntu.sources" "$work/host-packages/ubuntu.sources"
archive="$work/host-packages-ubuntu-26.04-amd64.tar"
tar -C "$work" -cf "$archive" host-packages
sha256sum "$archive"
printf 'artifact=%s\n' "$archive"
