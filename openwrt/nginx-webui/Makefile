include $(TOPDIR)/rules.mk

PKG_NAME:=nginx-webui
PKG_VERSION:=1.0.0
PKG_RELEASE:=4
PROJECT_ROOT:=$(realpath $(CURDIR)/../..)
PKG_FILE_DEPENDS:=$(PROJECT_ROOT)/go.mod $(PROJECT_ROOT)/cmd $(PROJECT_ROOT)/internal

include $(INCLUDE_DIR)/package.mk

define Package/nginx-webui
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Isolated Nginx proxy manager
  DEPENDS:=@TARGET_x86_64 +rpcd +ubus
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(PROJECT_ROOT)/go.mod $(PROJECT_ROOT)/cmd $(PROJECT_ROOT)/internal $(PKG_BUILD_DIR)/
endef

define Build/Compile
	cd $(PKG_BUILD_DIR) && GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w -buildid=' -o bin/ ./cmd/nginx-webui ./cmd/nginx-webui-dns
endef

define Package/nginx-webui/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec/rpcd $(1)/usr/share/rpcd/acl.d $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/nginx-webui $(1)/usr/sbin/
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/nginx-webui-dns $(1)/usr/libexec/
	ln -s /usr/sbin/nginx-webui $(1)/usr/libexec/rpcd/nginx-webui
	$(INSTALL_DATA) ./files/nginx-webui.acl.json $(1)/usr/share/rpcd/acl.d/nginx-webui.json
	$(INSTALL_BIN) ./files/nginx-webui.init $(1)/etc/init.d/nginx-webui
	$(INSTALL_BIN) ./files/nginx-webui-proxy.init $(1)/etc/init.d/nginx-webui-proxy
endef

define Package/nginx-webui/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || /etc/init.d/rpcd reload
endef

$(eval $(call BuildPackage,nginx-webui))
