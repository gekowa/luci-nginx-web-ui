# Boot-pinned guest fragment: $1 expected registration count (0 or 1), then
# the transaction. Object-add events contain only an object path and numeric ID.
expected=$1; shift; case $expected in 0|1) ;; *) exit 2;; esac
w=$(mktemp -d /tmp/nginx-webui-rpcd.XXXXXX); fence=nginxwebui.fence.${w##*.}
ubus -S listen ubus.object.add "$fence" >"$w/events" & watcher=$!
trap 'kill "$watcher" 2>/dev/null || :; wait "$watcher" 2>/dev/null || :; rm -f "$w/events"; rmdir "$w"' EXIT
barrier() {
  for i in $(seq 1 15); do
    kill -0 "$watcher"; ubus send "$fence" "{\"phase\":\"$1\"}"; sleep 1
    if grep -Fq "\"phase\":\"$1\"" "$w/events"; then return 0; fi
  done; echo 'No ubus observation barrier' >&2; exit 1
}
barrier ready
before=$(rpcd_identity); "$@"
if [ "$expected" = 1 ]; then
  for i in $(seq 1 30); do
    grep -Fq '"path":"session"' "$w/events" && break; sleep 1
  done
fi
barrier done; after=$(rpcd_identity)
count=$(awk '/"ubus\.object\.add"/ && /"path":"session"/ {n++} END {print n+0}' "$w/events")
printf 'rpcd transaction: %s -> %s; session registrations=%s (expected %s)\n' "$before" "$after" "$count" "$expected"
[ "${before% @*}" = "${after% @*}" ] || { echo 'rpcd restarted' >&2; exit 1; }
[ "$count" = "$expected" ] || { echo 'Unexpected rpcd session registration count' >&2; exit 1; }
if [ "$expected" = 1 ]; then [ "$before" != "$after" ]; else [ "$before" = "$after" ]; fi
