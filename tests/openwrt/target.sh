# Sourced on the host. A transport is a pinned-key SSH wrapper accepting one
# command (and stdin). Obtain the expected boot ID independently at VM creation.
set -eu
: "${TEST_TRANSPORT:?set an absolute path to the disposable VM transport}"
: "${TEST_BOOT_ID:?supply the explicitly authorized disposable VM boot UUID}"
[ "${ALLOW_DISPOSABLE_OPENWRT:-}" = yes ] || { echo 'Disposable target not authorized' >&2; exit 2; }
case $TEST_TRANSPORT in /*) [ -x "$TEST_TRANSPORT" ];; *) exit 2;; esac
case $TEST_BOOT_ID in *[!a-f0-9-]*) exit 2;; esac
printf '%s\n' "$TEST_BOOT_ID" | grep -Eq '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$' || exit 2
remote() {
  "$TEST_TRANSPORT" "set -eu; [ \"\$(cat /proc/sys/kernel/random/boot_id)\" = '$TEST_BOOT_ID' ] && [ \"\$(ubus call system board | jsonfilter -e '@.release.target')\" = 'x86/64' ] && grep -q \"^DISTRIB_RELEASE='23.05\\.\" /etc/openwrt_release || { echo 'Unexpected VM, refusing' >&2; exit 2; }; $1"
}
remote ':'
