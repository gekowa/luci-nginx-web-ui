#!/usr/bin/env bash
# Build from a clean checkout on a Linux x86_64 host. Never reuse a local SDK or dist.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
version=$(sh "$root/tests/openwrt/package.sh" --version)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$ ]] || { echo "Invalid package release: $version" >&2; exit 1; }
if [[ ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_NAME:?} != "v$version" ]]; then
  echo "Tag $GITHUB_REF_NAME does not match package version v$version" >&2; exit 1
fi
[[ ! -e $root/dist && ! -L $root/dist ]] || { echo 'Refusing existing dist; use a clean checkout' >&2; exit 1; }

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/openwrt-release.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cd "$work"
fetch() {
  local url=$1 sha=$2 name=${1##*/}
  curl --fail --location --silent --show-error --retry 3 --output "$name" "$url"
  printf '%s  %s\n' "$sha" "$name" | sha256sum --check --strict
}
# SDK checksum from this target's sha256sums; Go checksum from go.dev/dl.
sdk=openwrt-sdk-23.05.3-x86-64_gcc-12.3.0_musl.Linux-x86_64
fetch "https://archive.openwrt.org/releases/23.05.3/targets/x86/64/$sdk.tar.xz" f90d60c7a00a50a1c80807fb32fd4c12bed1fb65871328f3c2171caf9b711254
fetch https://go.dev/dl/go1.21.7.linux-amd64.tar.gz 13b76a9b2a26823e53062fa841b07087d48ae2ef2936445dc34c4ae03293702c
tar -xJf "$sdk.tar.xz"
tar -xzf go1.21.7.linux-amd64.tar.gz
export GOROOT="$work/go" PATH="$work/go/bin:$PATH" OPENWRT_SDK="$work/$sdk"
cd "$OPENWRT_SDK"

# version.buildinfo and feeds.buildinfo for this SDK. Shallow-fetch the exact
# commits; index them locally rather than cloning full histories or moving branches.
feed() {
  local name=$1 rev=$3 dir=feeds/$1 url=https://github.com/openwrt/$2.git
  git init -q "$dir"
  git -C "$dir" fetch --depth=1 --no-tags "$url" "$rev"
  git -C "$dir" checkout -q --detach "$rev"
  printf 'src-git %s %s^%s\n' "$name" "$url" "$rev" >> feeds.conf
}
feed base openwrt 234f1a2efa558074dfa29382cf86f0024d71c524
feed packages packages 063b2393cbc3e5aab9d2b40b2911cab1c3967c59
feed luci luci b07cf9dcfc37e021e5619a41c847e63afbd5d34a
./scripts/feeds update -i
./scripts/feeds install luci-base rpcd ubus
make defconfig
sh "$root/tests/openwrt/package.sh"
