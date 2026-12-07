#!/bin/sh
# Solely for the networkless Pebble clone with the pre-seeded native site.
set -eu
. "$(dirname "$0")/target.sh"
[ "${TEST_OFFLINE_RENEWAL:-}" = yes ] || exit 2
. "$(dirname "$0")/staging-leaf.sh"
umask 077; temp=$(mktemp -d); domain=fixture.test; TEST_PORT=28443; STAGING_ROOT_PEM=$temp/root.pem
trap 'rm -f "$temp/root.pem" "$temp/leaf" "$temp/rest"; rmdir "$temp"' EXIT
remote 'cat /root/offline-ca/issued-root.pem' >"$STAGING_ROOT_PEM"
remote 'test -z "$(ip route | grep "^default" || :)"; test -s /root/offline-ca/issued-root.pem; grep -Fxq "192.168.1.10 pebble.test fixture.test dnsapi.cn dnspod.tencentcloudapi.com acme-staging-v02.api.letsencrypt.org" /etc/hosts; wget -qO- https://fixture.test/state' | jq -e '.records|any(.zone=="fixture.test" and .value=="unrelated-before-order")' >/dev/null
remote 'set -a; . /root/offline-ca/provider.env; set +a; ucode -e '\''print({provider:"dnspod",email:"ops@fixture.test",terms:true,tokenId:getenv("DP_Id"),tokenKey:getenv("DP_Key")})'\'' | /usr/libexec/rpcd/nginx-webui call setCredentials' | jq -e '.ok' >/dev/null
trap 'rm -f "$temp/root.pem" "$temp/leaf" "$temp/rest"; rmdir "$temp"; remote '\''ubus call nginx-webui setCredentials "{\"remove\":true}"'\'' | jq -e .ok >/dev/null' EXIT
order() {
  reply=$(remote "ubus call nginx-webui requestCert '$1'"); job=$(printf '%s' "$reply" | jq -er 'select(.ok)|.jobID|select(test("^j[0-9a-f]{32}$"))'); id=$(printf '%s' "$reply" | jq -er 'select(.ok)|.id|select(test("^stg-[0-9a-f]{32}$"))');
  for i in $(seq 1 100); do
    phase=$(remote "ubus call nginx-webui getJob '{\"jobID\":\"$job\"}'" | jq -er --arg id "$id" 'select(.ok and .id==$id)|.phase'); case $phase in deployed) return;; failed) echo 'ACME fixture job failed' >&2; return 1;; esac; sleep 2
  done; echo 'No confirmed deployment within observation window' >&2; return 1
}
order '{"action":"issue","domains":["fixture.test"],"environment":"staging","autoRenew":false}'
draft=$(remote 'ubus call nginx-webui getDraft' | jq -ce --arg id "$id" 'select(.ok and (.config.sites|length)==1 and .config.sites[0].id=="isolated")|{revision,config}|.config.sites+=[(.config.sites[0]|.id="renewal"|.domains=["fixture.test"]|.listen.port=28443|.tls=true|.certificateId=$id)]')
rev=$(remote "ubus call nginx-webui saveDraft '$draft'" | jq -er 'select(.ok)|.revision')
remote "ubus -t 90 call nginx-webui apply '{\"revision\":$rev}'" | jq -e '.ok' >/dev/null
leaf() {
  pin=$(material_fingerprint "$id" "$job") || return 1
  verified_leaf "$pin"
}
newline='
'
old=$(leaf); "$TEST_CAPTURE" >"$TEST_EVIDENCE/before-renew.site"; cmp "$TEST_EVIDENCE/before.site" "$TEST_EVIDENCE/before-renew.site"
old_id=$id; order "{\"action\":\"renew\",\"id\":\"$old_id\"}"; [ "$id" = "$old_id" ]
new=$(leaf); [ "${new%%"$newline"*}" != "${old%%"$newline"*}" ]; printf '%s\n%s\n' "$old" "$new" >"$TEST_EVIDENCE/renewal-leaves"; printf '%s\n' "$job" >"$TEST_EVIDENCE/renewal-job"; echo 'New verified TLS leaf after actual private ACME renewal.'
