include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-nginx-webui
PKG_VERSION:=1.0.0
PKG_RELEASE:=5
PKG_BUILD_DEPENDS:=luci-base/host

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-nginx-webui
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI management for the isolated Nginx proxy
  PKGARCH:=all
  DEPENDS:=+luci-base
  EXTRA_DEPENDS:=nginx-webui (= $(PKG_VERSION)-$(PKG_RELEASE))
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	$(STAGING_DIR_HOSTPKG)/bin/po2lmo ./po/zh_Hans/nginx-webui.po $(PKG_BUILD_DIR)/nginx-webui.zh-cn.lmo
endef

define Package/luci-app-nginx-webui/install
	$(INSTALL_DIR) $(1)/www $(1)/usr/lib/lua/luci/i18n
	$(CP) ./htdocs/* $(1)/www/
	$(CP) ./root/* $(1)/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nginx-webui.zh-cn.lmo $(1)/usr/lib/lua/luci/i18n/
endef

define Package/luci-app-nginx-webui/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || rm -f /tmp/luci-indexcache.*
endef

$(eval $(call BuildPackage,luci-app-nginx-webui))
