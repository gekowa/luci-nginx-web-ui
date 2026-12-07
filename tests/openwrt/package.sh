#!/bin/sh
# Run on the build host, never on a router. Use a dedicated configured SDK.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
version=
for pkg in nginx-webui luci-app-nginx-webui; do
  [ -f "$root/openwrt/$pkg/Makefile" ] || { echo "Missing recipe: $pkg" >&2; exit 1; }
  recipe="$root/openwrt/$pkg/Makefile"
  candidate=$(sed -n 's/^PKG_VERSION:=//p' "$recipe")-$(sed -n 's/^PKG_RELEASE:=//p' "$recipe")
  [ -z "$version" ] || [ "$version" = "$candidate" ] || { echo 'Backend and LuCI releases differ' >&2; exit 1; }
  version=$candidate
done
case $#:${1:-} in
  1:--version) printf '%s\n' "$version"; exit 0;;
  0:) ;;
  *) echo "Usage: $0 [--version]" >&2; exit 2;;
esac
cd "${OPENWRT_SDK:?set OPENWRT_SDK to a configured OpenWrt 23.05 x86/64 SDK}"
sdk=$(pwd -P)
if ! grep -Eq 'VERSION_NUMBER\),23\.05([.)])' include/version.mk || ! grep -qx 'CONFIG_TARGET_x86_64=y' .config; then
  echo 'Not a configured 23.05 x86/64 SDK' >&2; exit 1
fi
for pkg in nginx-webui luci-app-nginx-webui; do
  if [ -e "package/$pkg" ] || [ -L "package/$pkg" ]; then echo "Refusing existing SDK package/$pkg" >&2; exit 1; fi
done
# Do not leave links to transient project snapshots in the SDK.
cleanup_links() {
  for p in nginx-webui luci-app-nginx-webui; do
    link="$sdk/package/$p"
    [ "$(readlink "$link")" != "$root/openwrt/$p" ] || rm "$link"
  done
}
trap cleanup_links EXIT
for p in nginx-webui luci-app-nginx-webui; do ln -s "$root/openwrt/$p" "package/$p"; done
make defconfig
# Only a host translation compiler is needed; do not rebuild target runtime packages.
make -j1 package/feeds/luci/luci-base/host/compile
for p in nginx-webui luci-app-nginx-webui; do
  make -j1 "package/$p/clean" V=s
  make -j1 "package/$p/compile" V=s NO_DEPS=1
done
out="$root/dist"
mkdir -p "$out"
for p in nginx-webui luci-app-nginx-webui; do
  case $p in nginx-webui) arch=x86_64;; *) arch=all;; esac
  ipk="${p}_${version}_${arch}.ipk"
  cp "$sdk/bin/packages/x86_64/base/$ipk" "$out/"
  printf '%s\n' "$ipk"
done
cd "$out"
set -- nginx-webui_*_x86_64.ipk luci-app-nginx-webui_*_all.ipk
if [ "$#" -ne 2 ] || [ ! -f "$1" ] || [ ! -f "$2" ]; then echo 'Use a clean dist for this release' >&2; exit 1; fi
sha256sum "$@" >SHA256SUMS
sha256sum -c SHA256SUMS
