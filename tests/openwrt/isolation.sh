#!/bin/sh
# From a clean, disposable VM with an existing system-Nginx loopback test site.
set -eu
. "$(dirname "$0")/target.sh"
: "${TEST_CAPTURE:?absolute executable capturing the existing system site, procd master/workers and config}"
. "$(dirname "$0")/ipks.sh"
identity_code=$(cat "$(dirname "$0")/rpcd-identity.sh")
transaction_code=$(cat "$(dirname "$0")/rpcd-transaction.sh")
mode=${1:-lifecycle}
: "${TEST_EVIDENCE:?empty or existing private directory for test snapshots}"
out=$TEST_EVIDENCE
mkdir -p "$out"
snapshot() {
  "$TEST_CAPTURE" >"$out/$1.site"
  remote 'sha256sum /etc/config/firewall /etc/config/luci /etc/config/uhttpd /etc/config/nginx /usr/sbin/nginx; opkg list-installed | grep "^nginx-" | grep -v "^nginx-webui"' >"$out/$1.config"
}
unchanged() { snapshot "$1"; diff -u "$out/before.site" "$out/$1.site"; diff -u "$out/before.config" "$out/$1.config"; }
status() { remote 'ubus -t 60 call nginx-webui status' | jq -e '.ok == true and (.enabled == $e) and (.running == $e) and ((.masterPID > 0) == $e)' --argjson e "$1" >/dev/null; }
check_rpcd() { remote "$identity_code; rpcd_identity"; }
transaction() { remote "$identity_code; set -- $2; $transaction_code" >"$out/rpcd-$1.transaction"; cat "$out/rpcd-$1.transaction"; }
valid_digest() {
  LC_ALL=C awk 'NR!=1 || length(substr($0,1,64))!=64 || substr($0,1,64) ~ /[^0-9a-f]/ || substr($0,65)!="  /etc/nginx-webui/task8-preservation.key" {bad=1} END {exit (NR!=1 || bad)}' "$1"
}
require_marker() {
  valid_digest "$out/key.sha256" &&
    current=$(remote 'test -f /etc/nginx-webui/task8-preservation.key; sha256sum /etc/nginx-webui/task8-preservation.key') &&
    [ -n "$current" ] && [ "$current" = "$(cat "$out/key.sha256")" ] ||
    { echo 'VM preservation marker mismatch; refusing uninstall' >&2; exit 2; }
}
install() {
  resolve_ipks "$1"
  remote "umask 077; cat >'$tmp/nginx-webui.ipk'" <"$backend_ipk"
  remote "umask 077; cat >'$tmp/luci-app-nginx-webui.ipk'" <"$luci_ipk"
  transaction "$2" "1 opkg install '$tmp/nginx-webui.ipk' '$tmp/luci-app-nginx-webui.ipk'"
  for i in $(seq 1 30); do if remote 'ubus -t 10 call nginx-webui status' 2>/dev/null | jq -e '.ok' >/dev/null; then return; fi; sleep 1; done
  return 1
}
if [ "$mode" = after-reboot ]; then
  prior=$(cat "$out/boot-id"); printf '%s\n' "$prior" | grep -Eq '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
  [ "$prior" != "$TEST_BOOT_ID" ]; require_marker
  status false; snapshot boot; diff -u "$out/before.config" "$out/boot.config"
  # The reference capture labels its volatile process records; compare every
  # other field, including response marker and native config, across boots.
  sed '/^procd_service=/d;/^system_child_pid=/d' "$out/before.site" >"$out/before.stable"
  sed '/^procd_service=/d;/^system_child_pid=/d' "$out/boot.site" | cmp - "$out/before.stable"
  # The independent capture checks the marker on every read; new PIDs are normal.
  transaction uninstall '0 opkg remove luci-app-nginx-webui nginx-webui'
  remote 'test ! -e /usr/sbin/nginx-webui; test ! -e /usr/libexec/nginx-webui-dns; test -z "$(ubus call service list | jsonfilter -e '\''@["nginx-webui-proxy"].instances.proxy.pid'\'')"'
  snapshot uninstalled; diff -u "$out/boot.site" "$out/uninstalled.site"; diff -u "$out/before.config" "$out/uninstalled.config"
  require_marker
  echo 'Uninstall preserved private data, native system master/workers/site and configs.'; exit 0
fi
[ "$mode" = lifecycle ] && [ ! -e "$out/boot-id" ] || exit 2
: "${PREVIOUS_DIST:?SDK-built earlier version required}" "${CURRENT_DIST:?SDK-built release required}"
remote 'test ! -e /etc/nginx-webui; test ! -e /usr/sbin/nginx-webui; test -z "$(opkg list-installed nginx-webui)"'
: "${TEST_OFFLINE_RENEWAL:?explicitly enable the network-isolated fixture.test renewal check}"
[ "$TEST_OFFLINE_RENEWAL" = yes ] || exit 2
remote 'test -z "$(ip route | grep "^default" || :)"; test -s /root/offline-ca/issued-root.pem; test -s /root/offline-ca/provider.env; grep -Fxq "192.168.1.10 pebble.test fixture.test dnsapi.cn dnspod.tencentcloudapi.com acme-staging-v02.api.letsencrypt.org" /etc/hosts'
snapshot before; printf '%s\n' "$TEST_BOOT_ID" >"$out/boot-id"
tmp=$(remote 'mktemp -d /tmp/nginx-webui-ipks.XXXXXX'); case $tmp in /tmp/nginx-webui-ipks.*) ;; *) exit 1;; esac
trap 'remote "rm -f $tmp/nginx-webui.ipk $tmp/luci-app-nginx-webui.ipk; rmdir $tmp"' EXIT
install "$CURRENT_DIST" fresh; status false; unchanged installed
rpcd=$(check_rpcd); printf '%s\n' "$rpcd" >"$out/rpcd-fresh"
remote 'umask 077; head -c 32 /dev/urandom >/etc/nginx-webui/task8-preservation.key; test "$(wc -c </etc/nginx-webui/task8-preservation.key)" -eq 32; sha256sum /etc/nginx-webui/task8-preservation.key' >"$out/key.sha256.new"
valid_digest "$out/key.sha256.new"; mv "$out/key.sha256.new" "$out/key.sha256"
draft=$(remote 'ubus call nginx-webui getDraft' | jq -ce 'select(.ok) | {revision,config} | .config.basic.workerProcesses="1" | .config.sites=[{id:"isolated",enabled:true,domains:["proxy.test"],listen:{host:"127.0.0.1",port:28082},tls:false,paths:[{prefix:"/",scheme:"http",backend:{host:"127.0.0.1",port:28081},webSocket:false}]}]')
# Pass only public JSON here. No credentials or private keys in argv.
bad=$(printf '%s' "$draft" | jq -c '.config.sites[0].listen.port=28081')
rev=$(remote "ubus call nginx-webui saveDraft '$bad'" | jq -er 'select(.ok)|.revision')
remote "ubus -t 90 call nginx-webui apply '{\"revision\":$rev}'" | jq -e '.ok==false and .code=="operation-failed" and .message=="nginx could not bind candidate listener"' >/dev/null
status false; unchanged first-failure; [ "$(check_rpcd)" = "$rpcd" ]
# Exercise a genuine previous→current live upgrade separately from the
# fresh-install failure of the delivery version. Preserve the same private root.
transaction remove-fresh '0 opkg remove luci-app-nginx-webui nginx-webui'; unchanged removed-fresh
install "$PREVIOUS_DIST" predecessor; status false; unchanged predecessor
old=$(remote 'opkg list-installed nginx-webui'); rpcd=$(check_rpcd)
printf '%s\n' "$rpcd" >"$out/rpcd-before"
draft=$(printf '%s' "$draft" | jq -c --argjson r "$rev" '.revision=$r')
rev=$(remote "ubus call nginx-webui saveDraft '$draft'" | jq -er 'select(.ok) | .revision')
apply() { remote "ubus -t 90 call nginx-webui apply '{\"revision\":$rev}'" | jq -e '.ok' >/dev/null; status true; }
apply; unchanged applied
read_proxy() { remote "{ printf 'GET /preexisting.txt HTTP/1.0\\r\\nHost: proxy.test\\r\\n\\r\\n'; sleep 1; } | nc 127.0.0.1 28082 | awk 'NR==1 && \$2==200 {ok=1} ok && /^preexisting-system-site:/ {print; seen=1} END {exit !seen}'"; }
marker=$(read_proxy); [ -n "$marker" ]; pid=$(remote 'ubus call nginx-webui status | jsonfilter -e @.masterPID'); actual=$(remote 'ubus call service list | jsonfilter -e '\''@["nginx-webui-proxy"].instances.proxy.pid'\'''); [ "$pid" = "$actual" ]
rev=$(remote 'ubus call nginx-webui getDraft' | jq -ce 'select(.ok)|{revision,config}|.config.http.gzip=true' | { read -r d; remote "ubus call nginx-webui saveDraft '$d'"; } | jq -er 'select(.ok)|.revision')
apply; unchanged reloaded; [ "$(read_proxy)" = "$marker" ]; [ "$(check_rpcd)" = "$rpcd" ]
remote 'ubus -t 90 call nginx-webui stop' | jq -e '.ok' >/dev/null; status false; unchanged stopped
remote 'ubus -t 90 call nginx-webui enableLast' | jq -e '.ok' >/dev/null; [ "$(read_proxy)" = "$marker" ]; [ "$(check_rpcd)" = "$rpcd" ]
install "$CURRENT_DIST" upgrade; new=$(remote 'opkg list-installed nginx-webui'); [ -n "$old" ]; [ -n "$new" ]; [ "$old" != "$new" ]; printf 'Real opkg upgrade: %s -> %s\n' "$old" "$new"
status true; [ "$(read_proxy)" = "$marker" ]; unchanged upgraded
require_marker
new_rpcd=$(check_rpcd); [ "$new_rpcd" != "$rpcd" ]; printf '%s\n' "$new_rpcd" >"$out/rpcd-after-upgrade"
# The delivered version must not re-register rpcd on save/apply or ACME jobs.
rpcd=$new_rpcd
sh "$(dirname "$0")/isolated-renewal.sh"
unchanged renewed; [ "$(check_rpcd)" = "$rpcd" ]; [ "$(read_proxy)" = "$marker" ]
rpcd=$(check_rpcd); remote 'ubus -t 90 call nginx-webui stop' | jq -e '.ok' >/dev/null; status false; unchanged disabled; [ "$(check_rpcd)" = "$rpcd" ]
echo 'Reboot the disposable guest, then rerun after-reboot with its new boot UUID.'
