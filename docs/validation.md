# OpenWrt 23.05.3 验收记录

这里记录首次公开前在隔离环境测试过的版本、场景与限制。下列哈希属于当时的本地构建，不能用于校验 GitHub Actions 重新构建的安装包；下载时请使用同一 Release 的 `SHA256SUMS`。

测试目标是独立 QEMU OpenWrt **23.05.3 r23809-234f1a2efa，x86/64，内核 5.15.150**；不是物理路由器。构建自 23.05.3 x86/64 SDK，Go 1.21.7，两个插件均为 `1.0.0-4`。后端 `x86_64` 依赖 `libc, rpcd, ubus`；前端 `all` 依赖 `nginx-webui (= 1.0.0-4), libc, luci-base`。测试使用官方匹配的 `nginx-ssl`/`nginx-mod-stream` 1.25.0-4、动态 Stream、LuCI `git-24.073.29889-cd7e519`。

| 文件（相对 `dist/`） | SHA-256 |
|---|---|
| `nginx-webui_1.0.0-4_x86_64.ipk` | `9724aa8c9041aa60592f3bf232877ad9f3c0af81ef8001a3b977d5d60fe616d8` |
| `luci-app-nginx-webui_1.0.0-4_all.ipk` | `df56f2011828c66f1e59f388aca5cd6ec0681ecc70b1c5044819fa03eb550f50` |
| `optional/luci-i18n-base-zh-cn_240320.71710_all.ipk` | `d33e8a7262ea5b1f9c3b4843e865dc16a6832d65c72c09c3cc70d15964d94555` |

`1.0.0-4` 已在隔离机全新安装，并从运行中的 `1.0.0-3` 成对升级。启用状态下真实重启：监听地址晚到和上游 DNS 晚到两种情况都自动恢复原确认代并返回原站点内容；等待时操作员停用后，网络恢复也不会重启代理。另用全新认证的 LuCI 会话，在引用中的生产证书丢失密钥时查看健康项并按原 ID 替换，新 TLS 握手返回新指纹，草稿修订与引用不变；只读登录没有替换控件。
同一版本在无默认路由的私有 `fixture.test` 环境中，用 90 天叶证书及更早到期的签发链验证自动续期。LuCI 在旧链到期前 9 分钟显示重试时间，调度器在该时间后一秒已开始续期；私有 Pebble 签发的新证书在旧链到期前六分多钟部署完成，一个测试 TXT 创建并删除，所有既有记录不变。未向公共 CA 或真实 DNSPod 发起请求。

以下是此前 `1.0.0-3` 的隔离验收历史，不是所有项目都在 `1.0.0-4` 上重跑：

- `isolation.sh` 的独立系统站点在安装前就由原生 `nginx.instance1` 提供（master **2593**）。全新 `1.0.0-3` 首次应用与该站点端口冲突，返回明确的候选监听绑定失败，插件仍停用。实际 opkg 从运行中的 `1.0.0-2` 升到 `1.0.0-3` 后仍可读取原站点并通过代理收到相同内容；原生进程、响应、Nginx/LuCI/uhttpd/防火墙配置快照均未变。标准升级重载保持 rpcd PID **965** 不变但使 ubus `session` 对象 `@012a58ef` 变为 `@f831ca12`；日常操作前后对象未被重新注册。
- `traffic.sh` 在全新 HTTP-only 隔离机上安装交付 IPK，用实际 LuCI 登录、导入 TLS PEM、编辑基本及 HTTP 参数、两个站点/路径和两条 Stream 规则。`ptrace` 旁观安装、保存直至应用确认：TCP 443 唯一 `bind` 来自命名插件 master **8496**，28188 的 TCP/UDP 监听也只由此 master 绑定；没有发现管理器、语法检查进程或辅助程序的临时绑定或连接。旧版仅看 `Tcp.ActiveOpens` 无法发现 `nginx -t` 短暂绑定；本版在独立私有目录用 Unix 套接字做语法检查。`TestPackagedTraffic` 通过真实新连接验证双域名 443、最长路径及查询串、WebSocket 帧、TCP/UDP 同端口二进制回显、未知 SNI 与错配 Host 拒绝。另一个被占用的高端口得到明确绑定失败，旧代、原后端仍可访问。
- 实际安装后用 Chromium 通过测试 SSH 隧道登录：只读登录看到中文四个视图；通过真实 `/ubus/` 读取证书成功，调用 `apply`、`importCert`、`setCredentials` 被 rpcd 拒绝。操作员保存草稿不改变活动代，应用后从后端读到新代和真实 master。使用 5 张各含 140 个 SAN 的导入证书，`listCerts` 实际分 3 页，完整还原 5 份域名列表，没有截断。
- DNS/ACME **仅为本地网络隔离验收**：`TestOfflineHookDiscovery`、`TestOfflinePebble/{dnspod,tencent}` 使用 IPK 内 root:root、0755 的 `/usr/libexec/nginx-webui-dns` 和真实 OpenWrt `acme-acmesh` 3.0.7-2，对私有 Pebble CA 签发及续期。两种认证分别被各自夹具验证；错误密钥被拒。根域及通配符共用挑战名，legacy 的 3 个订单有 18 次 CA 验证查询、6 次精确创建/删除，TC3 的 2 个订单有 12 次查询、4 次创建/删除，无关 TXT 原样保留。均为 RSA 2048，新旧序列号不同；仅 staging 仓库有对应材料。
- 系统站点持续运行时，对 `1.0.0-3` 以默认 DNS 等待时间下单、绑定独立 TLS 测试站点、再续期。两次经私有 CA 验证的新 SNI 握手：叶证书序列号 `1155E80C9D1FF20B` → `232F54C70876AECA`；原生站点 PID、worker、响应及配置的完整快照始终为 `511686d063cb7e1d6f6d1f7cf31d7e43409b78ce10854f9222bbf14c35784532`。上一轮还在相同 LuCI 资产上验证了签发后本地部署失败时复用原任务、在站点表单选择目录末页证书并从证书页续期。均不据此推断公网 DNSPod、公开 CA 或 WAN 连通性。
- `acme-staging.sh after` 在指定的私有根下验链，确认权威 TXT 恢复、该监听属于插件，以及实际叶证书 SHA-256 `158295dd95df51c885aab49e3fadfd3ae76230c1cca45b161d26bf24d9349447`。禁用后真实重启，插件未自启；原生 master 变为 **1644**。`isolation.sh after-reboot` 对错误标记拒绝卸载，正确标记通过后，卸载前后完整系统快照同为 `e4720f2eb16db16edd86b852b5e3cb312608251dc25263bf4ed9649207219a09`，保留的私有标记摘要未改变。
