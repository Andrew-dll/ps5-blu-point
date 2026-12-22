include $(TOPDIR)/rules.mk
PKG_NAME:=luci-app-ps5blu
PKG_VERSION:=1.2.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_MAINTAINER:=lzq960605
include $(INCLUDE_DIR)/package.mk
define Package/luci-app-ps5blu
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=PS5 Blu-Point 开机自动越狱 (DHCPv6 RCE, FW 8.00-13.60)
  DEPENDS:=+luci-base +python3-light +python3-logging
  PKGARCH:=all
endef
define Package/luci-app-ps5blu/description
  PS5 Blu-Point 中文管理界面：使能后路由器开机自动对 PS5 13.60 发起 DHCPv6 预认证 RCE 并完成 relapse 内核越狱。
endef
define Build/Compile
endef
define Package/luci-app-ps5blu/install
	$(CP) ./root/* $(1)/
	$(INSTALL_DIR) $(1)/usr/libexec/ps5blu
	$(CP) ./payload/. $(1)/usr/libexec/ps5blu/
	chmod +x $(1)/etc/init.d/ps5blu $(1)/usr/libexec/ps5blu/ps5blu-daemon.sh
endef
$(eval $(call BuildPackage,luci-app-ps5blu))