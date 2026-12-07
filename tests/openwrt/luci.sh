#!/bin/sh
# Workstation: Node >=22, Chromium, pinned SSH transport, and two dedicated
# disposable logins, with reader-only and proxy+certificate operator roles.
set -eu
if [ -n "${TEST_REPAIR_INPUT:-}" ] && [ "${TEST_STRICT_FIREWALL_MODAL_WIDTH:-}" = yes ]; then
	printf '%s\n' 'TEST_REPAIR_INPUT and TEST_STRICT_FIREWALL_MODAL_WIDTH=yes are mutually exclusive.' >&2
	exit 2
fi
. "$(dirname "$0")/target.sh"
: "${TEST_UI_URL:?loopback SSH-forwarded LuCI origin required}" "${CHROME:?absolute Chromium executable}"
: "${TEST_AGENT_BROWSER:?absolute agent-browser CLI for native LuCI select elements}"; [ -x "$TEST_AGENT_BROWSER" ]
: "${TEST_OPERATOR:?}" "${TEST_READER:?}" "${TEST_OPERATOR_PASSWORD_FILE:?}" "${TEST_READER_PASSWORD_FILE:?}"
printf '%s\n' "$TEST_UI_URL" | grep -Eq '^http://127\.0\.0\.1:[0-9]{1,5}$' || exit 2
# Never submit even a fixture password to a tunnel that leads somewhere else.
file=$(remote 'mktemp /www/nginx-webui-vm-check.XXXXXX'); case $file in /www/nginx-webui-vm-check.*) ;; *) exit 1;; esac
trap 'remote "rm -f $file"' EXIT
nonce=$(openssl rand -hex 24); printf %s "$nonce" | remote "cat >'$file'; chmod 644 '$file'"
[ "$(curl --noproxy '*' -fsS --max-time 5 "$TEST_UI_URL/${file##*/}")" = "$nonce" ]
node "$(dirname "$0")/luci.mjs"
