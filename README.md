# OpenWrt LuCI 独立 Nginx 代理

在 **服务 → Nginx 代理** 中管理独立的 HTTP(S) 反向代理、TCP/UDP 转发和证书。复用现有 Nginx 程序，但不修改系统 `nginx` 服务、LuCI/uhttpd 的监听或防火墙；不新增管理 TCP 端口。保存草稿不生效，只有明确应用才启动/重载业务代理。没有为管理界面预留 TCP 443，安装、保存、应用和续期也不探测 TCP 443。

## 安装前

- 目标为 **OpenWrt 23.05、x86/64、opkg**。检查 `ubus call system board`、`opkg print-architecture`，不要从内核号反推固件补丁号，不适用于 APK 软件源。[23.05 已结束安全维护](https://openwrt.org/releases/23.05/start)，先在隔离内网测试。长期对公网提供服务前，建议迁移到仍获安全更新的版本。
- 保留现有兼容的 `/usr/sbin/nginx`。在状态页分别查看 Nginx、HTTP TLS、Stream、ACME 和私有 DNS 助手。需要 HTTPS 时使用支持 SSL 的匹配变体（如 `nginx-ssl`）；Stream 需要与当前 Nginx **同源、同版本、ABI 相符**的 `nginx-mod-stream`。缺组件或模块不兼容时先核对官方匹配软件源，不要强制安装不同固件的模块，更不要替换正在提供管理服务的 Nginx。申请证书另需匹配源的 `acme-acmesh` 及其依赖、受信任 CA 和正确的系统时间。DNS 助手由本插件提供，不需要把 hook 装到系统 ACME 的共享目录。
- 发布目录 `dist/` 中是 SDK 构建的版本化 IPK。先在工作站执行 `(cd dist && sha256sum -c SHA256SUMS)`（macOS：`shasum -a 256 -c SHA256SUMS`）。通过已核对主机密钥的 SSH/SCP 把两个插件包传到路由器 `/tmp/`，再安装：

  ```sh
  opkg install /tmp/nginx-webui_1.0.0-4_x86_64.ipk /tmp/luci-app-nginx-webui_1.0.0-4_all.ipk
  ```

  原生 LuCI 前端要求**同版后端**。两包不要拆开升级；不使用 `--force-depends`。安装/升级允许一次标准 rpcd 注册重载，正在进行的管理请求可能中断；重新进入页面读取状态。日常保存、应用和续期不重载 rpcd。初装代理停用，不会绑定任何业务端口。

  **简体中文**：插件译文已经随前端包安装。已经启用简体中文的 LuCI 不需要其他包。纯英文固件若没有中文选项，可**另行选择**安装 `dist/optional/luci-i18n-base-zh-cn_240320.71710_all.ipk`（传到 `/tmp/` 后运行 `opkg install /tmp/luci-i18n-base-zh-cn_240320.71710_all.ipk`）。这是同一 SDK 和 LuCI 源码生成的标准基础语言包，仅由其标准安装钩子注册 `zh_cn`，两只插件包不改 LuCI 配置。不需要重编 LuCI；浏览器首选语言设为 `zh-CN`，刷新或重新登录。不要为了装语言包升级 `luci-base`。

## 管理与故障恢复

- **基本 / HTTP**：调整 worker、连接数、日志级别、上传上限、超时等。先「保存草稿」，再「应用已保存版本」。若修订冲突，保留当前输入，另开标签读取最新值，人工合并；不能把旧表单静默覆盖到新版本。接口超时不等于成功或失败，刷新运行状态、活动代、草稿版本或任务状态，不盲目重发写操作。
- **反代站点**：明确填写本机地址、端口、精确域名和路径；没有默认通配监听。选 HTTPS 时绑定覆盖站点域名的证书；可同端口按域名分流。`/` 是显式兜底，最长路径优先，保留原路径与查询串。HTTPS 上游验证证书；用 IP 连接时另填证书覆盖的 DNS 名。WebSocket 需要在路径上启用。
- **TCP / UDP**：两种协议可使用相同端口号；为 UDP 分配专用端点。插件只核对已启用 UDP 端点的归属，不会为 TCP 443 做可用性预检或终止占用端口的程序。绑定失败保留旧代；不要仅凭 `nginx -t` 或发信号的退出码判断生效。
- **识别实例**：`ubus call service list '{"name":"nginx-webui-proxy"}'` 中看 `instances.proxy` 和 master PID。`nginx` 是系统服务，不是此实例。停用后保留上次成功配置，重启不会自动启用；需要时选择「启用上次确认的配置」或应用新的草稿。代理停用不妨碍管理和证书调度。
- **开机时网络未就绪**：已启用的代理若因本机监听地址尚未分配，或在配置检查中明确收到「上游名称无法解析」，管理器最多退避重试八次，最长间隔一分钟。重试不会发布待应用草稿；显式停用会取消恢复。
- **需要手动恢复的 DNS 情况（1.0.0-4）**：如果上游 DNS 一直不应答，导致配置检查超过 10 秒，或者配置检查通过、但 Nginx 正式启动时再解析失败，代理可能在 DNS 恢复后仍离线。确认上游域名已能在路由器上解析，然后在「服务 → Nginx 代理」选择「启用上次确认的配置」。不用应用待发布草稿、重启路由器或重载系统 Nginx。自动重试用尽时也可用同一方法恢复。
- **管理员自行管理防火墙**：开放 WAN 到**路由器本机**的业务地址/协议/端口是 input 放行；DNAT 把流量转发给**内网主机**，不会抵达本机反代。只允许需要的业务入口，不把 LuCI/SSH 管理界面暴露在业务放行规则中。DNS-01 不要求开放 80/443。

## 证书及 DNSPod

1. 只在可信 HTTPS 管理入口或**加密 SSH 隧道**中录入私钥和凭据。若 LuCI 仅支持 HTTP，不要在不受信网络明文登录：从管理电脑运行 `ssh -N -L 127.0.0.1:18080:127.0.0.1:80 root@ROUTER`（替换 `ROUTER` 并核对主机指纹），用浏览器打开 `http://127.0.0.1:18080/cgi-bin/luci/`。隧道不改变 LuCI 配置，勿绑定 `0.0.0.0`。[OpenWrt 安全访问 LuCI 指南](https://openwrt.org/docs/guide-user/luci/luci.secure)。
2. 在 LuCI「证书」页选 **DNSPod 传统 Token**，使用已轮换的、只获授权测试区所需权限的 **Token ID / Token Key**。通过页面的密码型输入框写入，不在 SSH 命令、配置示例、截图或工单中粘贴。若用腾讯云 **CAM / API 3.0**，则另选该模式，使用 **SecretId / SecretKey**；两套协议、凭据不可混用，不能自动降级。填写账户联系邮箱并确认条款。凭据不回显，清空输入不是删除；移除需要明确操作。
3. **先 staging**：只选择管理员明确授权的**一个确切测试域名**，不要先申请通配符或生产证书。新 ACME 密钥 RSA 2048 位；续期保留 RSA。记下任务编号；部署到独立、非管理的测试监听，对新连接检查实际叶证书。staging 不受浏览器公开信任；不要把它当生产证书。签发、部署和 TXT 清理分别查看；清理待核对时只核对提示的记录名，不批量删除已有 TXT。失败后若有待部署材料，重试部署，无需重新下单。
4. 管理员自行决定是否启用自动续期。上传自己的 PEM 时需要完整证书链和匹配的私钥；新导入**不指定 ID**。指定已有 ID 是替换，若已被删除则返回未找到，**不要**自动改为匿名重试。导入覆盖 ACME 管理证书会取消其续期策略；被站点引用的证书不能直接删除。
   如果某份已发布材料损坏，证书页会显示其 ID、环境和引用站点；其他证书仍可查看。证书操作员可在「要替换的生产证书」中选原 ID，提交新链和匹配私钥，无须改绑站点。自动续期窗口按叶证书开始生效到整条链最早到期的有效时长计算，在剩余约三分之一时尝试；不会等到中间证书到期才开始。

## 备份、卸载与权限

`/etc/nginx-webui/` 保存私有草稿、已确认配置、证书、私钥、DNS 凭据和 ACME 账户。备份**包含可直接使用的私密材料**，应加密并限制访问（私密目录 `0700`、密钥/备份 `0600`）；不要发布、复制到 Web 根目录或贴日志。运行状态位于 `/var/run/nginx-webui/`，不是备份。卸载前可从 LuCI 停用代理；`opkg remove luci-app-nginx-webui nginx-webui` 只卸载插件，保留私有数据，不删除共享 Nginx/ACME 及用户密钥。

只读账户授予 `nginx-webui-read` 和最低 LuCI 登录权限；代理操作另外授予 `nginx-webui-proxy` 写权限，证书/凭据操作另外授予 `nginx-webui-cert` 写权限。接口对象 `nginx-webui` 只公开固定方法。证书目录 `listCerts` 有界分页，视图读取完整目录；目录变更时重新读取，不把部分结果视为完整列表。

## 从源码构建与验收

在 Linux 构建机（不是路由器）准备相应 **23.05 x86/64 SDK**，安装并固定与该发行版匹配的 base、LuCI 等 feeds，生成 `.config`，提供 Go 1.21 或兼容更新版本。使用专用可写 SDK、干净的发布输出目录：

```sh
OPENWRT_SDK=/path/to/sdk sh tests/openwrt/package.sh
# 可选：同一 SDK 的标准 LuCI 基础中文包，更新发布清单
OPENWRT_SDK=/path/to/sdk sh tests/openwrt/base-language.sh "$PWD/dist"
```

目标验证脚本仅供可销毁 VM：指定 `ALLOW_DISPOSABLE_OPENWRT=yes`、已固定 SSH 主机密钥且只接受一条命令及标准输入的绝对路径 `TEST_TRANSPORT`，以及从测试台独立取得的 `TEST_BOOT_ID`。勿对生产路由器运行。

- `traffic.sh` 要求无插件包、无插件数据、没有管理 HTTPS 的专用 VM，以及下述两种 LuCI 测试登录和简体中文基础语言。提供 `CURRENT_DIST`。在 **Linux x86/64 构建机**运行 `cc -O2 -static tests/openwrt/trace443.c -o /tmp/nginx-webui-trace443`（其他主机可用相应交叉编译器），将本地文件路径设为 `TEST_TRACE443`。脚本安装实际 IPK，在独立临时文件系统中操作，结束后卸载，不保留可重新启用的测试规则或私钥。只通过已安装的 LuCI 导入临时 PEM、配置基本与 HTTP 参数、站点/路径及 TCP/UDP 规则，然后验证真实业务流量。旁观系统调用以区分 Nginx 正式绑定回环 TCP 443 与探测；观察器不尝试绑定或连接该端口。
  浏览器驱动使用本机已安装的 `agent-browser` 选择原生下拉选项；把其可执行文件的绝对路径设为 `TEST_AGENT_BROWSER`。仅使用该 VM 的临时测试账户，浏览器调试端口只在本机回环开放，随临时浏览器关闭。
- `isolation.sh` 要求真实前一版及当前 IPK (`PREVIOUS_DIST`/`CURRENT_DIST`)、已有原生 Nginx 站点的确定性检查器 `TEST_CAPTURE` 与新的 `TEST_EVIDENCE` 目录。专用无默认路由的 Pebble 测试机应同时提供 `fixture.test`、其私有 DNS 端点和测试账户，并显式设置 `TEST_OFFLINE_RENEWAL=yes`。原生站点在首次激活失败、绑定证书及成功续期时也会收到新请求。真实重启后换用新 boot ID 执行 `isolation.sh after-reboot`；先匹配此机私有标记，再卸载。

`sh tests/openwrt/luci.sh` 通过回环 SSH 隧道检查实际安装的 LuCI，使用 `TEST_UI_URL=http://127.0.0.1:端口`、本机 Chromium 可执行文件 `CHROME` 和 Node 22+。测试台预先建立独立的 `TEST_OPERATOR`、`TEST_READER` 账户；`TEST_OPERATOR_PASSWORD_FILE` 和 `TEST_READER_PASSWORD_FILE` 指向临时私有文件，不用生产账户。除了相应插件 ACL，测试登录须能读取 LuCI 导航、系统基本信息和 `session.access`；不必赋予只读账户任何写组。脚本先核对目标 VM 是否与隧道另一端一致，再测试中文菜单/视图、直接 rpcd 拒绝写入、实际保存与应用；会修改测试机的草稿和运行代。

外部 DNSPod/Let's Encrypt staging **未验证，也不由安装自动执行**。管理员计划手动测试时，可以在签发前后运行 `tests/openwrt/acme-staging.sh before` / `after`：除上述 VM 保护变量外，需 `ALLOW_EXTERNAL_STAGING=yes`、`AUTHORIZED_TEST_DOMAIN`、对应权威 DNS 服务器 IP `TEST_AUTH_NS`、同一私有 `TEST_EVIDENCE` 目录。先记录 TXT 基线，再由管理员自行通过 LuCI 使用新凭据签发，绑定独立回环高端口。`after` 还需要 LuCI 的 `TEST_JOB_ID`、`TEST_PORT` 和经独立核实的 staging CA 根证书 `STAGING_ROOT_PEM`。脚本只检查任务、权威 TXT 及真实 TLS，不读取 DNS 密钥，不代为下单。工作站需 `jq`、`dig`、OpenSSL；测试 VM 需 `openssl-util`。公网传播、真实账户限额、WAN 放行和物理设备性能均不能由本地夹具代证。
前后观察须使用同一启动周期及同一权威服务器 IP 和端口（默认 `TEST_AUTH_PORT=53`）。仅信任指定根；检查专用 IPv4 回环监听的套接字确实由 `nginx-webui-proxy.proxy` 的 master 持有，不把其他服务返回的同一证书视为部署成功。

## 本次交付的实测记录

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
