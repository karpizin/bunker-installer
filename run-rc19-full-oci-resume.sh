#!/bin/bash
# RC19 AMD F20 component only: two fresh private namespaces, one retained store.
set -euo pipefail
umask 077
root=$1
test "$(id -un)" = bunkerai
test "$(realpath "$root")" = "$root"
test "$(stat -c '%a:%u' "$root")" = "700:$(id -u)"
prior="$HOME/r19u.K0zic6QX"
media="$HOME/rc19-900-successor.OhK4PK2i/media"
exec 9<"$HOME/rc19-amd64-unsigned-media.hQqncg1r/.wiki-full-peak.lock"
flock -n -E 75 9
test "$(sha256sum "$prior/full.stop.json" | cut -d' ' -f1)" = 611f23e81e0aec0ad8d06adfe264423ef52ff974d5b972bf925366e3a57043b2
jq -e '.run==null' "$prior/r/active-run.json" >/dev/null
jq -e '(.entries|length)==34 and all(.entries[];.stopped==true)' "$prior/r/amd-rc19-f902/driver-state.json" >/dev/null
test -z "$(ps -o pid= -p 1856946,1857060,1880902,1866689 || true)"
test ! -e "$root/first.json" && test ! -e "$root/resume.json"
(cd "$root" && sha256sum --check --strict SHA256SUMS) | tee "$root/bundle-verify.log"
printf 'utc=%s pid=%s\n' "$(date -u +%FT%TZ)" "$$" | tee "$root/start.tsv"
uid=$(id -u)
gid=$(id -g)
system_pid=$(systemctl show -p MainPID --value bunker-llama-vulkan.service)
user_pid=$(systemctl --user show -p MainPID --value bunker-dataclerk-demo-qwen38.service)
test "$system_pid" != 0 && test "$user_pid" != 0
df -PB1 "$root" | tail -n 1
host_net=$(readlink /proc/self/ns/net)
for phase in first resume; do
    printf 'utc=%s phase=%s\n' "$(date -u +%FT%TZ)" "$phase" | tee -a "$root/phases.tsv"
    sudo -n /usr/bin/unshare --mount --propagation private --net /bin/sh -eu -c '
        ip link set dev lo up
        test "$(ip -o link show | wc -l)" = 1
        test -z "$(ip route show)" && test -z "$(ip -6 route show)"
        test "$(readlink /proc/self/ns/net)" != "$6"
        mount --bind "$5" "$5"
        mount -o remount,bind,ro "$5"
        exec /usr/bin/setpriv --reuid "$1" --regid "$2" --init-groups /usr/bin/env -i HOME="$3" PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 /usr/bin/python3 -IB "$4/check-rc19-full-oci-resume.py" "$7" --root "$4" --media "$5" --candidate "$4/F20-local-unsigned-manifest.json"
    ' sh "$uid" "$gid" "$HOME" "$root" "$media" "$host_net" "$phase" 9>&- >"$root/$phase.stdout" 2>"$root/$phase.stderr"
    jq -ce 'select(.result=="pass" and .component_only and .stopped)' "$root/$phase.json"
done
test "$(systemctl show -p MainPID --value bunker-llama-vulkan.service)" = "$system_pid"
test "$(systemctl --user show -p MainPID --value bunker-dataclerk-demo-qwen38.service)" = "$user_pid"
jq -en --slurpfile first "$root/first.json" --slurpfile resume "$root/resume.json" '
  select($first[0].storage_inode==$resume[0].storage_inode and $first[0].db_paths==$resume[0].db_paths and
    $first[0].namespace!=$resume[0].namespace and $resume[0].exact_points==1 and ($resume[0].write_calls|length)==0) |
  {result:"pass",component_only:true,manifest_sha256:$resume[0].manifest_sha256,retained_qdrant_points:1,
   new_private_namespace:true,no_resume_writes:true,same_storage_inode:true,legacy_services_unchanged:true}' | tee "$root/component.json"
