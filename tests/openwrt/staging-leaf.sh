# Host helpers shared by the read-only observer and isolated renewal. Only
# public catalogue metadata and the public peer chain cross the transport.
catalogue() {
  args='{}'
  while :; do
    page=$(remote "ubus call nginx-webui listCerts '$args'") || return 1
    printf '%s' "$page" | jq -e '.ok' >/dev/null || return 1
    printf '%s' "$page" | jq -c --arg d "$domain" '.certificates[]|select(.policy.environment=="staging" and .policy.domains==[$d])|{id,job:.job.jobID,fp:(if .material.source=="acme" and .material.environment=="staging" and .material.names==[$d] then .material.fingerprint else null end)}' || return 1
    cursor=$(printf '%s' "$page" | jq -r '.nextCursor // empty') || return 1
    [ -n "$cursor" ] || break
    case $cursor in *[!a-zA-Z0-9_:-]*) return 1;; esac; args=$(jq -nc --arg c "$cursor" '{cursor:$c}') || return 1
  done
}
material_fingerprint() {
  rows=$(catalogue) || return 1
  printf '%s' "$rows" | jq -ers --arg id "$1" --arg j "$2" 'map(select(.id==$id and .job==$j and (.fp|type)=="string")) | if length==1 then .[0].fp|select(test("^[0-9a-f]{64}$")) else false end'
}
verified_leaf() {
  # $1 is the fingerprint of THIS deployed job, not just any new leaf.
  rm -f "$temp/leaf" "$temp/rest" || return 1
  handshake=$(remote "openssl s_client -connect 127.0.0.1:$TEST_PORT -servername '$domain' -showcerts </dev/null 2>/dev/null") || return 1
  printf '%s\n' "$handshake" | awk -v leaf="$temp/leaf" -v rest="$temp/rest" '/-----BEGIN CERTIFICATE-----/{n++;active=1} active{print > (n==1?leaf:rest)} /-----END CERTIFICATE-----/{active=0}' || return 1
  wanted=$1; set -- -trusted "$STAGING_ROOT_PEM" -purpose sslserver -verify_hostname "$domain"
  [ ! -s "$temp/rest" ] || set -- "$@" -untrusted "$temp/rest"
  openssl verify "$@" "$temp/leaf" >&2 || return 1
  desc=$(openssl x509 -in "$temp/leaf" -noout -text) || return 1
  printf '%s\n' "$desc" | grep -q 'Public-Key: (2048 bit)' && printf '%s\n' "$desc" | grep -q 'Public Key Algorithm: rsaEncryption' || return 1
  info=$(openssl x509 -in "$temp/leaf" -noout -serial -sha256 -fingerprint) || return 1
  actual=$(printf '%s\n' "$info" | sed -n '/ingerprint=/s/.*=//p' | tr -d : | tr A-F a-f)
  [ -n "$wanted" ] && [ "$actual" = "$wanted" ] || { echo 'Served leaf does not match deployed job fingerprint' >&2; return 1; }
  printf '%s\n' "$info"
}
