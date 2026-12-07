#!/bin/sh
# Read-only observer. The administrator submits ONE single-name staging order
# in LuCI; this script never accepts DNS credentials or contacts an ACME account.
set -eu
unverified() { echo "未验证：$*" >&2; exit 2; }
[ "${ALLOW_EXTERNAL_STAGING:-}" = yes ] && [ -n "${AUTHORIZED_TEST_DOMAIN:-}" ] || unverified '需要单一授权测试域名及管理员在 LuCI 单独配置的受限凭据；未联系公网'
domain=$AUTHORIZED_TEST_DOMAIN
case $domain in ''|*[!a-z0-9.-]*) unverified '不是单一授权 DNS 名称';; esac
printf '%s\n' "$domain" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$' && [ "${#domain}" -le 253 ] || unverified '只接受一个确切的 DNS 名称，不允许通配符'
: "${TEST_EVIDENCE:?use a dedicated private evidence directory}" "${TEST_AUTH_NS:?authoritative DNS server IP}"
case $TEST_AUTH_NS in ''|*[!0-9a-fA-F.:]*) unverified '需要权威 DNS 服务器的 IP';; esac
dnsport=${TEST_AUTH_PORT:-53}
case $dnsport in ''|*[!0-9]*) exit 2;; esac; [ "$dnsport" -gt 0 ] && [ "$dnsport" -le 65535 ] || exit 2
. "$(dirname "$0")/target.sh"
umask 077
mkdir -p "$TEST_EVIDENCE"
file=$TEST_EVIDENCE/staging-before.json
records() {
  raw=$(dig -p "$dnsport" +norecurse +time=5 +tries=1 +comments +answer +noauthority +noadditional "@$TEST_AUTH_NS" "_acme-challenge.$domain." TXT) || return 1
  printf '%s\n' "$raw" | grep -Eq 'status: (NOERROR|NXDOMAIN),' && printf '%s\n' "$raw" | grep -Eq 'flags:[^;]* aa[ ;]' || return 1
  printf '%s\n' "$raw" | awk '$4=="TXT" {$1=$2=$3=$4=""; print}' | LC_ALL=C sort
}
. "$(dirname "$0")/staging-leaf.sh"
baseline() {
  jq "$@" --arg d "$domain" --arg boot "$TEST_BOOT_ID" --arg ns "$TEST_AUTH_NS" --arg port "$dnsport"
}
listener_owner() {
  # Match the inode of this exact TCP LISTEN socket to the procd-named master.
  # Inspecting a descriptor makes no connection and does not bind any port.
  remote "port=$TEST_PORT; $(cat "$(dirname "$0")/listener-owner.sh")"
}
case ${1:-} in
before)
  [ ! -e "$file" ] || unverified '基线已存在，使用新目录'
  data=$(records) || unverified '未取得权威 TXT 基线'
  rows=$(catalogue) || unverified '目录改变或不可用，请重新读取'
  printf '%s' "$rows" | baseline -sc --arg txt "$data" '{domain:$d,boot:$boot,ns:$ns,port:$port,txt:$txt,previous:.}' >"$file"
  echo '已记录基线（未验证签发）。在 LuCI 选择 staging、一个授权域名；部署到独立回环测试监听，再运行 after。';;
after)
  baseline -e '.domain==$d and .boot==$boot and .ns==$ns and .port==$port' <"$file" >/dev/null || unverified '目标、域名或权威 DNS 端点与基线不匹配'
  : "${TEST_JOB_ID:?LuCI staging issue/renew job ID}" "${TEST_PORT:?dedicated guest loopback test listener above 1023}" "${STAGING_ROOT_PEM:?trusted staging root PEM on workstation}"
  case $TEST_JOB_ID in *[!j0-9a-f]*) exit 2;; esac
  printf '%s\n' "$TEST_JOB_ID" | grep -Eq '^j[0-9a-f]{32}$' || unverified '任务编号错误'
  case $TEST_PORT in ''|*[!0-9]*) exit 2;; esac; [ "$TEST_PORT" -gt 1023 ] && [ "$TEST_PORT" -le 65535 ] || exit 2
  job=$(remote "ubus call nginx-webui getJob '{\"jobID\":\"$TEST_JOB_ID\"}'")
  id=$(printf '%s' "$job" | jq -er 'select(.ok and .phase=="deployed" and (.pendingTXT|length)==0 and (.action=="issue" or .action=="renew"))|.id') || unverified '签发、部署或清理未确认'
  fp=$(material_fingerprint "$id" "$TEST_JOB_ID") || unverified '没有对应的单域名 staging 证书'
  jq -e --arg j "$TEST_JOB_ID" --arg fp "$fp" 'all(.previous[];.job!=$j and .fp!=$fp)' "$file" >/dev/null || unverified '这不是基线之后的新签发/续期'
  temp=$(mktemp -d); trap 'rm -f "$temp/leaf" "$temp/rest"; rmdir "$temp"' EXIT
  owner=$(listener_owner) || unverified '专用回环监听不属于运行中的插件实例'
  verified_leaf "$fp" >/dev/null || unverified '新握手的证书、RSA 位数、信任链或任务指纹不符'
  [ "$(listener_owner)" = "$owner" ] || unverified '握手期间插件监听发生变化'
  now=$(records) || unverified '权威 DNS 未确认'; [ "$(jq -r .txt "$file")" = "$now" ] || unverified 'TXT 尚未恢复至基线'
  printf '已验证所选单域名 staging 任务、权威 TXT 基线及新 TLS 握手 SHA-256：%s\n' "$fp";;
*) unverified '指定 before 或 after';;
esac
