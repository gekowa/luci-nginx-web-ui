# OpenWrt LuCI 独立 Nginx 代理

通过 **服务 → Nginx 代理** 将请求转发到内网服务，支持 HTTP(S)、WebSocket、TCP/UDP，以及使用 DNSPod 签发和自动续期证书。插件复用路由器上的 Nginx 程序，但运行独立实例：不接管系统 Nginx，不修改 LuCI 的监听地址或防火墙。初装默认停用。

**[下载最新 Release](https://github.com/gekowa/luci-nginx-web-ui/releases/latest)** · [安装](#安装) · [添加第一个站点](#添加第一个站点) · [设置请求头](#示例给上游设置请求头) · [证书与自动续期](#证书与自动续期) · [查看日志](#查看日志)

**版本说明：** 本指南适用于 [`1.0.0-6`](https://github.com/gekowa/luci-nginx-web-ui/releases/tag/v1.0.0-6)，截图取自 OpenWrt 23.05.3 x86/64 的中文 LuCI。如果仍在使用 `1.0.0-5`，请看[旧版图文指南](https://github.com/gekowa/luci-nginx-web-ui/blob/v1.0.0-5/README.md)：该版额外参数只有五项，没有下文的完整指令选择器。安装或升级都要使用同一版本的两个 IPK。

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

在电脑上把这三个文件放在同一目录，运行 `sha256sum -c SHA256SUMS`（macOS：`shasum -a 256 -c SHA256SUMS`）。校验通过后，把两个 IPK 通过 SCP 上传到路由器 `/tmp/`。以 `v1.0.0-6` 为例，在**路由器**执行：

```sh
opkg install /tmp/nginx-webui_1.0.0-6_x86_64.ipk /tmp/luci-app-nginx-webui_1.0.0-6_all.ipk
```

刷新或重新登录 LuCI，打开 **服务 → Nginx 代理**。安装和升级会让 rpcd 重新注册一次；日常保存、应用和续期不重载 rpcd。升级时也请成对安装，不要混用不同版本的后端与前端。

## 添加第一个站点

示例：让局域网客户端访问 `http://nas.example.test:8081`，通过路由器 `192.168.1.1:8081` 转发到 NAS `http://192.168.1.20:8080`。请换成你自己的地址、域名与空闲端口；先在内网验证，不必先开放 WAN。

**1. 添加站点。** 打开 **服务 → Nginx 代理 → 反向代理站点 → 添加站点**。在「快速配置」填站点名称 `nas`，勾选「已启用」，精确域名填 `nas.example.test`。「监听 IP 地址」按接口列出本机地址，本例选 `br-lan · 192.168.1.1`，监听端口填 `8081`。这里选的是**一个 IP**，不是防火墙的「源区域」；只有确实要监听该地址族的所有接口时才选 `0.0.0.0` 或 `::`。

**2. 配置上游。** 保持「启用快速根路径配置」开启，在同一弹窗填写：

| 字段 | 本例填写 |
| --- | --- |
| 根路径 | `/`（快速配置固定使用这个前缀，不需填写） |
| 上游协议 | http |
| 上游主机 | `192.168.1.20`（从候选中选择，或输入 IP / DNS 名后按回车确认） |
| 上游端口 | 8080 |

![nas 站点的快速配置：监听 192.168.1.1:8081，根路径转发至 192.168.1.20:8080](docs/images/add-site.png)

切到同一弹窗的「路径配置」，可以看到刚才配置的 `/`，不用再添加一次。点「添加路径规则」可另加 `/api/`；较长前缀优先。关闭快速根路径且没有其他匹配规则时，请求返回 404。「Host 参数」只决定发送给上游的 Host，不改变上游 HTTPS 验证名。

![路径配置页签：同一站点的根路径和 /api/ 规则](docs/images/add-path-rule.png)

**3. 确认、保存、应用。** 弹窗「确定」只更新本页；「保存草稿」才写入路由器；「应用已保存的修订版」才改变流量。在「代理设置」查看实例是否**运行中**、活动配置代是否已更新。「本草稿中的监听」仅列出草稿内容，不是当前端口占用清单。

![应用后概览中的独立实例、已确认配置和草稿监听](docs/images/applied-listener.png)

实例已启动不等于后端服务可达。确保内网 DNS 将 `nas.example.test` 指向路由器；也可以先不修改 DNS，在局域网电脑上测试：

```sh
curl -v --resolve nas.example.test:8081:192.168.1.1 http://nas.example.test:8081/
```

应收到内网服务的响应。直接用 IP 访问不会携带配置的域名，不能验证按域名匹配的站点。要从 WAN 访问，业务流量必须先到达**路由器本机监听端口**；已有 DNAT 若直接指向 NAS，就会绕过反代。插件不会创建防火墙规则，也不要把 LuCI 管理入口一起开放。

## 示例：给上游设置请求头

如果某个 **HTTPS 站点**的后端要求收到 `X-Scheme: https`，在「快速配置」展开「HTTPS 与站点额外参数」，点「添加指令」，按下图填写。这个头不是上面 HTTP 入门示例的必填项。

| 字段 | 本例填写 |
| --- | --- |
| 指令 | 从下拉框选择 `proxy_set_header`；可先在「筛选指令名称」中搜索 |
| 参数 | `X-Scheme https`：第一个参数是头名，第二个是发送给上游的值 |

![指令编辑器：「指令」选择 proxy_set_header，「参数」填写 X-Scheme https](docs/images/proxy-set-header.png)

这对应 Nginx 的 `proxy_set_header X-Scheme https;`。**输入框里不要再写指令名或结尾的分号。** `https` 是固定值，不会自动判断客户端协议。一个参数本身含空格时用引号，例如 `X-Label "two words"`。

站点指令对该站点的业务路径生效，不影响其他站点。要仅覆盖 `/api/`，在「路径配置」编辑该路径，展开「Host、WebSocket 与路径额外参数」，再设置同一头名。同一层不能重复设置同一个头（头名不区分大小写）；不同头各占一行。

选择器列出官方 `location` 指令及其语法和文档，不代表路由器已安装所有模块，或插件允许所有用法。受管的 Host、WebSocket、TLS 验证和日志请用各自的设置。块指令在子列表中编辑，`types` 单独填写 MIME 类型和扩展名。保存或应用被拒时，能定位的错误会指向相应行；应用失败不会替换上次成功的配置。

例如，`grpc_ssl_trusted_certificate` 只能选择 `@system-ca`（系统 CA），不能输入文件路径；`proxy_pass_request_body` 只允许 `on`；`slice` 只允许 `0`（关闭），未安装该模块时不必添加。

## 证书与自动续期

- **托管签发**：在「证书管理」选择 DNSPod 传统令牌（Token ID / Token Key）或腾讯云 API 3.0（SecretId / SecretKey），二者不可混用。通过可信 HTTPS 管理入口录入联系邮箱、条款确认和凭据。HTTP-only LuCI 可先建加密隧道：`ssh -N -L 127.0.0.1:18080:127.0.0.1:80 root@ROUTER`，核对 SSH 主机密钥后，从本机打开 `http://127.0.0.1:18080/cgi-bin/luci/`。[OpenWrt 安全访问 LuCI](https://openwrt.org/docs/guide-user/luci/luci.secure)。
- **先测试再上线**：选择 staging CA、填写已获授权的测试域名，按需开启自动续期。DNS-01 不需要开放 80/443；staging 签发的证书不受普通浏览器信任。托管证书使用 RSA 2048，按整条链的可用有效期在剩余约三分之一时续期。查看任务状态分别确认签发、部署和 TXT 清理；如果已签发但部署失败，重试部署，不必重新下单。
- **绑定证书**：在站点勾选「HTTPS 监听」，按证书实际覆盖的域名（含通配域名）选择。同域名证书用环境、到期日区分；仍相同时核对完整 ID。草稿保存的是所选 ID，刷新不会改绑。仅标有「申请域名」的策略尚无可绑定的材料。「HTTPS 监听」与路径的「上游协议」独立。
  如果证书列表暂时无法读取，可在站点弹窗内刷新，不会丢失正在编辑的字段。读取失败不表示已选证书消失；若成功刷新后确认该证书已无可用材料，则须重新选择或关闭 HTTPS 监听。
- **导入或替换**：通过可信 HTTPS 或回环 SSH 隧道录入完整 PEM 证书链和匹配私钥。替换时核对域名和 ID；用导入材料替换托管证书会取消自动续期。原材料损坏时选原生产证书 ID，无需重新绑定站点。如果目标已消失，必须另选目标或明确选择「分配新证书 ID」。关闭弹窗会清空 PEM 或凭据输入，切换 DNS 提供方也会清空令牌。

## 查看日志

「日志」分为「证书续期」「Nginx 访问」「Nginx 错误」三个页签。切换页签或点击「刷新」只读取当前来源，不更改代理草稿。续期页可输入证书 ID 后点击「刷新」（或按回车），留空查看全部；从证书详情点击「查看续期日志」会自动带入该证书 ID。只读账户也可以切页和筛选。

要看到自己的请求，先到「代理设置 → HTTP 默认参数」勾选「访问日志（易失存储，大小受限）」，保存并应用，再访问站点。访问页显示时间和 HTTP 状态码，错误页显示错误分类。关闭采集或停用代理不会清空已有记录，但记录可能随重启或轮转消失；不展示请求正文、URL、DNS 凭据或系统 Nginx 日志。

![日志页的三个原生页签；Nginx 访问页列出示例请求的时间和 HTTP 200 状态码](docs/images/log-tabs.png)

## 其他功能与故障恢复

- **基本 / HTTP**：配置 worker、连接数、日志级别、上传限制和超时。**TCP / UDP 转发**在规则中选择监听地址、选择或输入上游，不按 HTTP 域名或路径分流。TCP 和 UDP 可以使用相同的端口号。
- 用 `ubus call service list '{"name":"nginx-webui-proxy"}'` 查看独立实例 `proxy` 和 master PID。端口冲突时，请查看「最近一次错误」并选择其他监听，勿停止已有系统服务。管理请求超时先刷新状态，不要盲目重复应用。
- **开机 DNS 超时（1.0.0-4）**：监听地址尚未分配、校验阶段明确提示域名无法解析时会有限退避重试。若 DNS 无响应导致校验超过 10 秒，或者实际启动时再次解析失败，DNS 恢复后代理仍可能离线。此时点击 **「启用上次确认的配置」**，不用发布草稿或重启路由器。
- 只读账户授予 `nginx-webui-read` 和基本 LuCI 登录权限；代理和证书写权限分别为 `nginx-webui-proxy`、`nginx-webui-cert`。`/etc/nginx-webui/` 的备份含私钥、DNS 凭据和 ACME 账户，应加密保存，不要贴日志或上传工单。卸载执行 `opkg remove luci-app-nginx-webui nginx-webui`，保留私有数据，不删除共享依赖。

[贡献约定（AGENTS.md）](AGENTS.md) · [构建、测试与发版](docs/development.md) · [各版本的验收证据与未验证范围](docs/validation.md)
