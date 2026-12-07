# Guest, set -eu; the parent already refused any previous private root.
# mktemp reserves a private sibling on the same filesystem; interruption here
# cannot leave the public mount point behind. Publish only after journaling.
mktemp -d /etc/.nginx-webui-stage.XXXXXX >"$d/staging"
stage=$(cat "$d/staging")
mkdir -m 700 "$stage/root"
(cd "$stage/root" && ls -di .) >"$d/mount-dir.new"
mv "$d/mount-dir.new" "$d/mount-dir"
# Prepare the tmpfs while detached. No write through the public name is needed.
"$d/watch" --publish-fixture "$stage/root" "$d"
awk -v id="$(cat "$d/mount-id")" -v src="$d" '$5=="/etc/nginx-webui" {n++; owned=($1==id && $(NF-2)=="tmpfs" && $(NF-1)==src)} END {exit !(n==1 && owned)}' /proc/self/mountinfo
[ "$(cat /etc/nginx-webui/.traffic-owner)" = "$d" ] || { echo 'Published fixture owner is missing' >&2; exit 2; }
