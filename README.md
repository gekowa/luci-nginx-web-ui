# OpenWrt LuCI 独立 Nginx 代理

通过 **服务 → Nginx 代理** 将请求转发到内网服务，支持 HTTP(S)、WebSocket、TCP/UDP，以及使用 DNSPod 签发和自动续期证书。插件复用路由器上的 Nginx 程序，但运行独立实例：不接管系统 Nginx，不修改 LuCI 的监听地址或防火墙。初装默认停用。

**[下载最新 Release](https://github.com/gekowa/luci-nginx-web-ui/releases/latest)** · [安装](#安装) · [添加第一个站点](#添加第一个站点) · [证书与自动续期](#证书与自动续期) · [开发与发布](docs/development.md)

## 安装

适用 **OpenWrt 23.05 x86/64，使用 opkg**；验证环境为 23.05.3、内核 5.15.150。不要把 `x86_64` 后端装到 ARM/MIPS 设备，也不要混用 APK、其他固件版本或第三方 ABI 不同的 Nginx 模块。[OpenWrt 23.05 已结束安全维护](https://openwrt.org/releases/23.05/start)，长期向公网开放前应评估固件安全维护状态。

### 1. 安装 Nginx 及所需模块

在**路由器**上通过 SSH 检查架构和已有服务：

```sh
ubus call system board
opkg print-architecture
opkg list-installed | grep -E '^nginx($|[- ])'
```

- **尚未安装 Nginx**：使用当前固件配置的匹配软件源。`nginx-ssl` 提供 HTTP/HTTPS 反代；要代理原始 TCP/UDP，还需 `nginx-mod-stream`：

  ```sh
  opkg update
  opkg install nginx-ssl nginx-mod-stream
  ```

- **已有 Nginx，尤其是 LuCI 正由它提供服务**：先运行 `nginx -V 2>&1` 查看变体。已有兼容的 SSL 版本（例如 `nginx-full`）就保留，不卸载、不替换。若编译为动态 Stream 且尚未安装模块，只执行 `opkg update`、`opkg install nginx-mod-stream`。提示冲突、依赖缺失或版本不符时停止，核对固件软件源；不要用 `--force-depends` 或改系统监听来绕过错误。安装发行版 Nginx 包本身可能启动它的系统服务，这和插件的独立实例不是一回事。
- **要使用 DNSPod 签发和续期**：再运行 `opkg install acme-acmesh ca-bundle`，并确认路由器时间正确、能访问外部 HTTPS。仅导入已有 PEM 证书不需要 ACME 客户端。若英文固件没有简体中文选项，可从同一固件源安装 `opkg install luci-i18n-base-zh-cn`；插件自己的译文已包含在前端包中。

### 2. 安装两个同版 IPK

打开 [GitHub Releases](https://github.com/gekowa/luci-nginx-web-ui/releases)，在同一版本的 **Assets** 下载 `nginx-webui_…_x86_64.ipk`、`luci-app-nginx-webui_…_all.ipk` 和 `SHA256SUMS`。不要下载 *Source code* 作为安装包。

在电脑上把这三个文件放在同一目录，运行 `sha256sum -c SHA256SUMS`（macOS：`shasum -a 256 -c SHA256SUMS`）。校验通过后，把两个 IPK 通过 SCP 上传到路由器 `/tmp/`。以 `v1.0.0-4` 为例，在**路由器**执行：

```sh
opkg install /tmp/nginx-webui_1.0.0-4_x86_64.ipk /tmp/luci-app-nginx-webui_1.0.0-4_all.ipk
```

刷新或重新登录 LuCI，打开 **服务 → Nginx 代理**。安装和升级会让 rpcd 重新注册一次；日常保存、应用和续期不重载 rpcd。升级时也请成对安装，不要混用不同版本的后端与前端。

## 添加第一个站点

示例：让局域网客户端访问 `http://nas.example.test:8081`，通过路由器 `192.168.1.1:8081` 转发到 NAS `http://192.168.1.20:8080`。请换成你自己的地址、域名与空闲端口；先在内网验证，不必先开放 WAN。

**1. 添加站点：填写客户端访问的入口。** 打开 **服务 → Nginx 代理 → 反向代理站点 → 添加站点**。站点 ID 填 `nas`，勾选「已启用」，精确域名填 `nas.example.test`，监听 IP 地址填**路由器自己的地址** `192.168.1.1`、端口填 `8081`。示例暂不开启 HTTPS。域名栏不填 `http://`、端口或路径。

![LuCI 反向代理站点：添加站点后填写域名和路由器监听地址](docs/images/add-site.png)

**2. 添加路径规则：这里才填写上游。** 在刚添加的站点下面点击 **「添加路径规则」**。若要转发整个站点，按下表填写：

| 字段 | 本例填写 |
| --- | --- |
| 路径前缀 | `/` |
| 后端协议 | `http` |
| 后端主机 | `192.168.1.20`（NAS 地址，不带协议或端口） |
| 后端端口 | `8080` |

![LuCI 路径规则：路径前缀、后端协议、后端主机和后端端口](docs/images/add-path-rule.png)

一个站点可再添加 `/api/` 等路径，较长前缀优先；`/` 是显式兜底。需要 WebSocket 时在相应规则中开启。**只有「监听地址」而没看见「后端主机」时，不要把 NAS 地址填到监听栏，先添加路径规则。**

**3. 保存、应用并验证。** 点击 **「保存草稿」**，再点击 **「应用已保存的修订版」**。保存本身不改变流量。应用后可在「代理设置」核对实例是否运行、监听地址和端口是否正确：

![应用后 LuCI 显示运行中、已启用，nas 的本机端点为 192.168.1.1:8081](docs/images/applied-listener.png)

实例已启动不等于后端服务可达。确保内网 DNS 将 `nas.example.test` 指向路由器；也可以先不修改 DNS，在局域网电脑上测试：

```sh
curl -v --resolve nas.example.test:8081:192.168.1.1 http://nas.example.test:8081/
```

应收到内网服务的响应。直接用 IP 访问不会携带配置的域名，不能验证按域名匹配的站点。要从 WAN 访问，业务流量必须先到达**路由器本机监听端口**；已有 DNAT 若直接指向 NAS，就会绕过反代。插件不会创建防火墙规则，也不要把 LuCI 管理入口一起开放。

## 证书与自动续期

- **托管签发**：在「证书管理」选择 DNSPod 传统令牌（Token ID / Token Key）或腾讯云 API 3.0（SecretId / SecretKey），二者不可混用。通过可信 HTTPS 管理入口录入联系邮箱、条款确认和凭据。HTTP-only LuCI 可先建加密隧道：`ssh -N -L 127.0.0.1:18080:127.0.0.1:80 root@ROUTER`，核对 SSH 主机密钥后，从本机打开 `http://127.0.0.1:18080/cgi-bin/luci/`。[OpenWrt 安全访问 LuCI](https://openwrt.org/docs/guide-user/luci/luci.secure)。
- **先测试再上线**：选择 staging CA、填写已获授权的测试域名，按需开启自动续期。DNS-01 不需要开放 80/443；staging 签发的证书不受普通浏览器信任。托管证书使用 RSA 2048，按整条链的可用有效期在剩余约三分之一时续期。查看任务状态分别确认签发、部署和 TXT 清理；如果已签发但部署失败，重试部署，不必重新下单。
- **绑定或导入**：在站点勾选「HTTPS 监听」并选择覆盖该域名的证书，这与路径里的「后端协议」独立。也可直接导入完整 PEM 证书链和匹配私钥。用导入材料替换托管证书将取消其自动续期；已有材料损坏时选原生产证书 ID 做替换，避免重新绑定站点。

## 其他功能与故障恢复

- **基本 / HTTP**：配置 worker、连接数、日志级别、上传限制和超时。**TCP / UDP 转发**在规则中直接填写监听和后端，不按 HTTP 域名或路径分流。TCP 和 UDP 可以使用相同的端口号。
- 用 `ubus call service list '{"name":"nginx-webui-proxy"}'` 查看独立实例 `proxy` 和 master PID。端口冲突时，请查看「最近一次错误」并选择其他监听，勿停止已有系统服务。管理请求超时先刷新状态，不要盲目重复应用。
- **开机 DNS 超时（1.0.0-4）**：监听地址尚未分配、校验阶段明确提示域名无法解析时会有限退避重试。若 DNS 无响应导致校验超过 10 秒，或者实际启动时再次解析失败，DNS 恢复后代理仍可能离线。此时点击 **「启用上次确认的配置」**，不用发布草稿或重启路由器。
- 只读账户授予 `nginx-webui-read` 和基本 LuCI 登录权限；代理和证书写权限分别为 `nginx-webui-proxy`、`nginx-webui-cert`。`/etc/nginx-webui/` 的备份含私钥、DNS 凭据和 ACME 账户，应加密保存，不要贴日志或上传工单。卸载执行 `opkg remove luci-app-nginx-webui nginx-webui`，保留私有数据，不删除共享依赖。

[贡献约定（AGENTS.md）](AGENTS.md) · [构建、测试与发版](docs/development.md) · [各版本的验收证据与未验证范围](docs/validation.md)
