#!/bin/sh
# Optional: provide standard zh-cn registration and the core LuCI catalogue
# for English-only installs. Never install/repackage the LuCI runtime itself.
set -eu
out=${1:?output directory}; cd "${OPENWRT_SDK:?}"
export TOPDIR=$(pwd -P)
set -- -s --no-print-directory -C feeds/luci/modules/luci-base "TOPDIR=$TOPDIR" LUCI_LANGUAGES=zh_Hans CONFIG_PACKAGE_luci-i18n-base-zh-cn=m
# The upstream translation install rule uses only po/*.po and host po2lmo.
# Don't build its sibling C runtime or its luacheck targets for this data IPK.
meta=$(make "$@" --eval 'translation-inputs: ; @echo "$(IPKG_luci-i18n-base-zh-cn) $(IPKG_luci-base) $(STAMP_BUILT)"' translation-inputs)
read -r ipk runtime stamp <<EOF
$meta
EOF
case $ipk in "$TOPDIR"/bin/packages/x86_64/luci/luci-i18n-base-zh-cn_*_all.ipk) ;; *) exit 1;; esac
make "$@" -o "$runtime" -o "$stamp" "$ipk"
mkdir -p "$out/optional"
cp "$ipk" "$out/optional/"
(cd "$out"; set -- optional/luci-i18n-base-zh-cn_*_all.ipk; [ "$#" -eq 1 ]; sha256sum nginx-webui_*_x86_64.ipk luci-app-nginx-webui_*_all.ipk "$1" >SHA256SUMS; sha256sum -c SHA256SUMS)
