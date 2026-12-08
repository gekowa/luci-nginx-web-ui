#!/bin/sh
# Cross-compile on the workstation, never on the target. 443 is not probed;
# the first client connection is made only after an explicit successful Apply.
set -eu
. "$(dirname "$0")/ipks.sh"
root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd -P)
: "${CURRENT_DIST:?directory containing delivered IPKs}" "${TEST_TRACE443:?compiled Linux x86/64 tests/openwrt/trace443.c}"
resolve_ipks "$CURRENT_DIST"
version=$(sh "$root/tests/openwrt/package.sh" --version)
[ "${backend_ipk##*/}" = "nginx-webui_${version}_x86_64.ipk" ] && [ "${luci_ipk##*/}" = "luci-app-nginx-webui_${version}_all.ipk" ] || {
  echo "Traffic acceptance requires both $version build outputs" >&2; exit 2
}
. "$(dirname "$0")/target.sh"
: "${CHROME:?}" "${TEST_AGENT_BROWSER:?absolute agent-browser CLI for native LuCI select elements}" "${TEST_UI_URL:?}" "${TEST_READER_PASSWORD_FILE:?}" "${TEST_OPERATOR_PASSWORD_FILE:?}"
[ -x "$TEST_AGENT_BROWSER" ]
[ -r "$TEST_TRACE443" ]; [ -r "$TEST_READER_PASSWORD_FILE" ]; [ -r "$TEST_OPERATOR_PASSWORD_FILE" ]
# No earlier confirmed selection (even if disabled), private data, or app
# installation may be replaced. A fresh test mount contains every generated key.
remote 'test -z "$(uci -q get uhttpd.main.listen_https || :)"; for p in /etc/nginx-webui /var/run/nginx-webui /usr/sbin/nginx-webui /usr/libexec/rpcd/nginx-webui; do test ! -e "$p" || exit 2; test ! -L "$p" || exit 2; done; test -z "$(opkg list-installed nginx-webui)$(opkg list-installed luci-app-nginx-webui)"'
# Fail before installing packages or altering guest configuration. luci.sh
# also checks the actual binary it will exercise (including source installs).
remote "$(cat "$(dirname "$0")/absent-directive.sh")" >/dev/null
umask 077; localdir=$(mktemp -d); tmp=$(remote 'mktemp -d /tmp/nginx-webui-traffic.XXXXXX')
case $tmp in /tmp/nginx-webui-traffic.*) ;; *) exit 1;; esac
cleanup() {
  rc=$?; trap - EXIT; set +e
  if [ "$rc" != 0 ]; then remote "test ! -f '$tmp/result' || cat '$tmp/result'" >&2; fi
  remote "d='$tmp'; $(cat "$(dirname "$0")/traffic-cleanup.sh")" || rc=1
  rm -f "$localdir/test" "$localdir/inputs"; rmdir "$localdir"; exit "$rc"
}
trap cleanup EXIT
remote "cat >'$tmp/nginx-webui.ipk'" <"$backend_ipk"
remote "cat >'$tmp/luci-app-nginx-webui.ipk'" <"$luci_ipk"
remote "cat >'$tmp/watch'; chmod 700 '$tmp/watch'" <"$TEST_TRACE443"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -C "$root" -c -tags openwrttarget -trimpath -ldflags='-s -w' -o "$localdir/test" ./tests/openwrt
remote "cat >'$tmp/test'; test -s '$tmp/test'; chmod 700 '$tmp/test'; d='$tmp'; $(cat "$(dirname "$0")/traffic-mount.sh")" <"$localdir/test"
# Trace the shell running opkg and its descendants, procd-launched services,
# and the existing rpcd/uhttpd. No register/payload other than port is logged.
remote "cd '$tmp'; ./watch ready 1 \$(pidof rpcd) \$(pidof uhttpd) \$\$ >trace 2>watch.err </dev/null & watch=\$!; echo \$watch >watch.pid; for i in \$(seq 1 10); do test ! -f ready || break; kill -0 \$watch; sleep 1; done; test -f ready; touch installing; opkg install ./nginx-webui.ipk ./luci-app-nginx-webui.ipk; kill -0 \$watch; test ! -s trace"
for pkg in nginx-webui luci-app-nginx-webui; do
  [ "$(remote "opkg list-installed $pkg")" = "$pkg - $version" ] || { echo "Wrong installed $pkg version" >&2; exit 2; }
done
for i in $(seq 1 30); do remote 'ubus call nginx-webui status' 2>/dev/null | jq -e '.ok and (.running|not) and .activeGeneration==""' >/dev/null && break; sleep 1; done
remote "cd '$tmp'; echo \$\$ >client.pid; export TEST_BOOT_ID='$TEST_BOOT_ID' TEST_TRAFFIC_DIR='$tmp'; exec ./test -test.run '^TestPackagedTraffic$' -test.v -test.timeout 6m >result 2>&1" &
client=$!
for i in $(seq 1 40); do kill -0 "$client" || break; remote "test -f '$tmp/inputs'" 2>/dev/null && break; sleep .5; done
remote "cat '$tmp/inputs'" >"$localdir/inputs"
TEST_TRAFFIC_INPUT=$localdir/inputs sh "$(dirname "$0")/luci.sh"
master=$(remote 'ubus call nginx-webui status | jsonfilter -e @.masterPID')
observed=$(remote "cd '$tmp'; kill -0 \$(cat watch.pid); test ! -s watch.err; cat trace")
printf '%s\n' "$observed"
printf '%s\n' "$observed" | awk -v master="$master" 'NF!=4 || $1!="bind" || $2!=master || $3!="/usr/sbin/nginx" {bad=1} $4==443 {tls++} $4==28188 {stream++} END {exit (bad || tls!=1 || stream<2)}'
remote "touch '$tmp/applied'"
wait "$client"
remote "cd '$tmp'; cat result; grep -qx PASS result; kill -0 \$(cat watch.pid); test ! -s watch.err"
