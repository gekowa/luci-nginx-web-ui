# OpenWrt 独立 Nginx 反向代理 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在用户的 OpenWrt 23.05 x86/64 上，用 LuCI 管理独立 Nginx 的基本参数、HTTP 参数、反向代理、TCP/UDP Stream，以及 DNSPod 证书签发与自动续期。

**Architecture:** Go 后端持有草稿、已生效配置和版本化证书。LuCI 通过受 ACL 限制的 rpcd 接口操作后端；procd 管理后台及独立 Nginx。业务流量不经过 Go，证书任务不占住 LuCI 请求。

**Tech Stack:** OpenWrt 23.05 SDK、Go（兼容该分支 Go 1.21）、Nginx、LuCI JS、ubus/rpcd、procd、opkg、acme.sh 3.0.7 DNS-01，兼容腾讯云及 DNSPod 传统 Token。

**Spec:** [已确认的首版设计](../specs/2026-12-06-openwrt-nginx-proxy-design.md)。下文路径从仓库根目录算起；这是交付同一个插件的一个计划，配置、证书两条工作线汇入同一个发布事务。

## Global Constraints

- 目标为 OpenWrt 23.05、x86/64、用户设备报告内核 5.15.150；生成 `.ipk`，不在路由器上编译，不根据内核号推定固件补丁号。23.05 已结束安全维护，初验在隔离网络进行。
- `nginx-webui-proxy` / `proxy` 是插件 Nginx 的 procd 服务名/实例名，`nginx` 是系统服务。禁止按进程名发信号、调用系统 Nginx init、修改系统 Nginx/LuCI 配置或防火墙。安装升级可使用一次标准 rpcd 重载；日常操作不重载 rpcd。
- 不探测、不预留 TCP 443。只有管理员启用监听时 Nginx 才实际绑定。配置内的重复监听检查与已启用 UDP 规则的归属检查，不是 TCP 预检。
- 配置只接受固定字段。私有数据根目录 `/etc/nginx-webui/`，目录 `0700`，密钥/备份 `0600`；运行文件在 `/var/run/nginx-webui/`。不向浏览器、日志、进程参数泄露凭据或私钥。不新增管理 TCP 端口。
- 不能以 `nginx -t`、HUP 返回值、ACME 进程退出码或模拟服务证明实际生效。不用另一固件的模块凑齐依赖。不做集群、负载均衡、DDNS。两种 DNSPod 模式分别按对应协议认证；真实 DNS 测试只能操作明确授权的测试域名，不记录或使用已在对话中披露的凭据。

## Review Focus

1. 管理员打开旧标签页后保存：拒绝覆盖较新的草稿，包括后台换证期间的编辑（任务 1、4）。
2. 同一 IP:端口上有多个域名，未知 Host/SNI、SNI 与 Host 不同、路径未命中：都不应泄漏默认内网站点（任务 3）。
3. 新进程已响应但 UDP 端点也被外部进程复用；或草稿无效时仍需停用：不以端口可绑定作为独占证据，停用状态跨重启（任务 4）。
4. ACME 已签发、部署失败时重启，期间用户另存了草稿：自动重试同一份材料，不能重新下单或发布草稿（任务 5）。
5. 根域和通配符共用 TXT 名且已有其他 TXT；更换密钥时仍有任务：不误删记录、不留下可继续使用的旧凭据副本（任务 5、8）。

---

## 文件与依赖

| 单元 | 负责文件 | 对外结果 |
| --- | --- | --- |
| 类型与草稿 | `go.mod`、`internal/model/{config,validate}.go`、`internal/store/draft.go` | 强类型输入和带版本草稿 |
| 密钥材料 | `internal/cert/{repository,validate}.go` | 已校验、不可变的证书版本 |
| 配置编译 | `internal/nginx/{render,http,stream}.go` | 完整的私有 nginx.conf |
| 实例发布 | `internal/deploy/{engine,procd,udp_linux}.go`、代理 init 脚本 | 可验证、可回滚的运行代号 |
| 证书调度 | `internal/acme/{client,jobs,credentials}.go` | 持久任务与私有 ACME 客户端 |
| 管理接口 | `cmd/nginx-webui/main.go`、`internal/api/{service,rpcd}.go`、管理服务 init 与 ACL | 只在本机可用的 RPC |
| LuCI | `openwrt/luci-app-nginx-webui/` | 菜单、原生表单与翻译 |
| 安装交付 | `openwrt/nginx-webui/Makefile`、LuCI `Makefile`、`tests/openwrt/`、`README.md` | SDK 可构建包与真机验收流程 |

任务 1、2 可独立开发；3 使用 1、2；4 使用 3；5 使用 2、4；6 将它们接入 LuCI；7、8 使用真实接口。每个任务绿色后作独立提交。文中 `go test` 是实施时要运行的命令，而不是已经通过的检查；涉及 Nginx 的运行测试使用隔离 Linux 环境、实际兼容的 Nginx 及 Stream 模块，缺依赖不能报通过。

### Task 1: 固定表单模型与持久草稿

**Files:** `go.mod`、`internal/model/{config,validate,validate_test}.go`、`internal/store/{draft,draft_test}.go`。

**Interfaces:** `model.Config{Basic, HTTP, Sites, Streams}`；站点含稳定 ID、启停、精确域名、监听、TLS 证书 ID、可选跳转监听、路径规则与 WebSocket；Stream 规则含 ID、启停、协议、监听、后端与超时。`model.Validate(c Config) error`；`store.Snapshot{Revision uint64, Config model.Config}`；`(*store.Drafts).Load() (Snapshot,error)`、`Save(expected uint64, c model.Config) (Snapshot,error)`。启停实例是独立操作，不把草稿布尔值当运行事实。

- [ ] 写 `TestStaleDraft`：两客户端从 revision 0 开始，`a,err := s.Save(0, first)` 成功；`s.Save(0, second)` 返回 `ErrConflict`，重开存储后配置等于 `first`、版本等于 `a.Revision`。`TestListenMatrix` 覆盖共用 TLS 端点、重名、TCP/UDP 同号、HTTP 与 TCP Stream 冲突、IPv6 通配和禁用规则。
- [ ] 运行 `go test ./internal/model ./internal/store`，观察上述断言在尚无相应行为时失败。
- [ ] 实现上述接口；规范 DNS 名、地址族及端口，校验进程数、连接数、大小、超时、日志级别、上游 DNS 校验名和路径前缀；拒绝未知字段、控制字符、原始 Nginx 片段及重复 ID。默认不启动实例，不添加业务监听。原子替换草稿并检查版本，不改已确认配置。
- [ ] 再运行同一命令，预期 PASS；提交 `feat: validate proxy settings and persist revisioned drafts`。

### Task 2: PEM 导入及不可变证书库

**Files:** `internal/cert/{repository,validate,repository_test}.go`。

**Interfaces:** `cert.Material{ID, Version, ChainPath, KeyPath string}` 是内部类型；`(*cert.Repository).Stage(id string, chain, key []byte, names []string, now time.Time) (Material,error)`，`Get(id,version string) (Material,error)`；`cert.Info` 只含 ID、版本、来源、覆盖域名、到期日等公开元数据，绝不复用内部类型作为 RPC 返回值。版本分为已校验可用与已部署，后者由任务 4 的配置代决定。

- [ ] 在临时目录生成本地 CA 与带 SAN 的叶证书。`TestRejectedMaterialPreservesPrevious` 依次传入错配私钥、过期证书、域名不匹配和断裂的中间证书链，断言 `err != nil` 且原版本仍可读取；`TestImportWildcard` 断言 `*.example.test` 覆盖 `nas.example.test` 而非根域，密钥权限为 `0600`。
- [ ] 运行 `go test ./internal/cert`，预期新行为未实现而 FAIL。
- [ ] 用 `crypto/tls`、`crypto/x509` 验证配对、有效期、SAN 及链顺序/签名；公有链不要求上传根，允许显式导入管理员的私有证书。生产/staging 来源隔离。内部生成路径，不使用上传文件名，不把输入 PEM 写入错误消息。
- [ ] 运行 `go test ./internal/cert`，预期 PASS；提交 `feat: validate and version imported TLS material`。

### Task 3: 编译基本、HTTP、反代与 Stream 配置

**Files:** `internal/nginx/{render,http,stream,render_test,traffic_test}.go`。

**Interfaces:** `nginx.Layout` 含插件前缀、PID、日志接收 socket、临时目录、Unix 探针、受信 CA 和可用模块路径；`nginx.Render(c model.Config, materials map[string]cert.Material, paths Layout, generation string) ([]byte,error)`。输出完整配置，证书路径固定至不可变版本，不写全局文件。

访问日志默认关闭；若开启，使用不含查询串、凭据或认证头的格式，写入由 Go 限长、位于易失目录的独立日志。错误日志走同一受控接收端；测试同时制造含查询串的成功请求与失败请求，断言两条路径都不会记录其中的敏感值。

- [ ] 写 `TestHostBoundary`：两个本地后端分别返回站点名，正确 Host 与最长前缀到对应后端，回显原始路径/查询串；`unexpectedHostResponse != backendMarker`，未知 SNI 握手失败，已知 SNI/不同 Host 不到后端。`TestProxyFeatures` 检查 TLS 后端校验名、WebSocket 升级和独立 HTTP 跳转；`TestStream` 在同号 TCP/UDP 上收发不同内容。
- [ ] 运行 `go test ./internal/nginx`，预期失败；测试用临时前缀与测试专用高位端口，不能碰系统配置。
- [ ] 落实 `Render`：main/events 写工作进程与连接上限，http 写日志、大小、超时、gzip；生成显式默认拒绝站点、前缀 location、无替换 URI 的 `proxy_pass`、HTTPS upstream 校验/SNI、WebSocket 头。只在启用 Stream 时加载匹配模块；按协议渲染转发与超时。探针只在私有 Unix socket 返回代号。显式覆盖可能落入共享目录的 PID、日志、临时路径；剥离客户端传入的不可信代理身份头。
- [ ] 运行 `go test ./internal/nginx`，预期真实 Nginx 路由与握手断言全部 PASS；提交 `feat: render isolated HTTP and Stream proxies`。

### Task 4: 事务发布与独立 procd 实例

**Files:** `internal/deploy/{engine,procd,udp_linux,engine_test,udp_linux_test}.go`、`openwrt/nginx-webui/files/nginx-webui-proxy.init`。

**Interfaces:** `(*deploy.Engine).Apply(ctx context.Context, revision uint64) error`、`EnableLast(ctx context.Context) error`、`Stop(ctx context.Context) error`、`DeployCertificate(ctx context.Context, m cert.Material) error`、`Status() (deploy.Status,error)`。`Status` 区分启用意图、procd 实际状态、master PID、确认代号和待应用草稿。配置发布与换证共享一个部署锁。

- [ ] `TestFailedReloadRetainsActive`：先成功应用 A，再由另一个进程占用新 TCP 端口，应用 B；断言 `Apply(B) != nil`、新开连接仍返回 A。`TestStopWithInvalidDraft` 断言停用不依赖草稿、重启不监听；`TestForeignReusableUDP` 用外部可复用 UDP socket 验证冲突时拒绝，原进程仍收包。初次失败既无监听也无成功指针。
- [ ] 在 Linux 运行 `go test ./internal/deploy`，预期行为测试失败。
- [ ] 写完整候选代并执行 `nginx -t`，经 `nginx-webui-proxy/proxy` 定向启动或 HUP（master 前台运行，用 `-p/-c`）。核对已启用 UDP 端点归属，**不扫描 TCP 443**。用新 Unix 连接确认代号；失败恢复旧运行入口并验证，成功才原子切换持久指针。开机仅启用已确认代；停用先持久化意图再停止，保留草稿与可恢复代。记录受限长度、去除查询串/请求头的诊断，不把原始 Nginx 错误行转至系统日志。
- [ ] 实现 `DeployCertificate`：以当前生效代而非草稿为基线，只替换目标证书；无活动引用则登记新材料而不启动服务。保护草稿、运行代、待部署任务及回滚代引用的材料。删除被引用证书时返回引用站点；停用后重新启用时重新校验最新材料。
- [ ] 运行 `go test ./internal/deploy ./internal/nginx`，预期 PASS；实际 procd 生命周期留给任务 8 的目标系统检查；提交 `feat: activate and roll back the named proxy instance`。

### Task 5: DNSPod 签发、续期及部署恢复

**Files:** `internal/acme/{client,jobs,credentials,jobs_test,credentials_test}.go`。

**Interfaces:** `(*acme.Jobs).Enqueue(id string, action acme.Action) (jobID string,err error)`，`Run(ctx context.Context) error`，`Lookup(jobID string) (acme.JobStatus,error)`；动作区分申请、续期、重试部署。Go 任务使用任务 2 的 `Stage` 与任务 4 的 `DeployCertificate`；DNS 等待期间不持部署锁。

- [ ] `TestResumeDeployment`：ACME 返回一张新证书、第一次部署失败，重建任务队列并再跑；断言 `orders == 1`、最终已部署原新指纹、期间编辑的草稿仍未生效。`TestRenewWindow` 比较实际寿命三分之一两侧的时间、导入证书和关闭续期的证书。`TestCredentialRotation` 用运行中挑战和 dns_tencent 缓存副本验证拒绝并发替换、删除后不能再由旧值认证。
- [ ] 运行 `go test ./internal/acme`，预期上述行为未实现而 FAIL。
- [ ] 固定客户端 `/usr/lib/acme/client/acme.sh`，通过私有 hook 完成 DNS-01，读取隔离的账户配置、目录和 CA 设置。支持腾讯云 API 3.0 及传统 Token；后者参照 3.0.7 `dns_dp` 对固定 HTTPS API 发送表单 POST，不将 `login_token` 放到子进程参数。指定 `--keylength 2048`，对签发与续期验证 RSA 位数。凭据类型显式选择、隔离存储，拒绝混填；清理仅针对此订单的 TXT 值/ID，不按记录名批量删除。不得用系统 hook 或广播 `acme.renew`。
- [ ] 持久化签发、待部署、已部署、失败阶段及脱敏诊断。支持邮箱/条款、多 SAN/通配符、自动开关、手动操作、授权错误、按实际到期窗口调度、限流退避、重启接续，不把 ACME skip 当成功。共享账户写入串行，签发/部署恢复不重复下单。两类凭据都测认证格式、记录保留、清密钥、不泄露于命令行和日志；真实外部签发另行授权验收。
- [ ] 运行 `go test ./internal/acme ./internal/cert ./internal/deploy`，预期 PASS；提交 `feat: renew DNSPod certificates and resume pending deployments`。

### Task 6: Go 服务、rpcd 适配及权限边界

**Files:** `cmd/nginx-webui/main.go`、`internal/api/{service,rpcd,rpcd_test}.go`、`openwrt/nginx-webui/files/{nginx-webui.init,nginx-webui.acl.json}`。

**Interfaces:** `api.Serve(ctx context.Context, paths api.Paths) error` 处理私有 Unix socket；同一二进制安装 rpcd exec 入口 `nginx-webui`，支持其 `list`/`call` 协议。对象 `nginx-webui` 暴露 `status/getDraft/listCerts/getJob`、`saveDraft/apply/enableLast/stop`、`setCredentials/importCert/removeCert/setRenewal/requestCert`。用固定类型传输 `revision`、`config`、`id` 与 `jobID`；系统只读状态返回 `instance, masterPID, activeGeneration, enabled, running, draftRevision, lastError`，不返回内部文件路径或账户缓存。

`requestCert({action:"issue", domains, environment, autoRenew})` 返回证书 ID 与 jobID；已有证书用 `{action:"renew"|"deploy", id}`。`importCert({id?, chainPEM, keyPEM})` 创建或替换并检查所有引用域名。`setRenewal({id, enabled})` 仅适用于 ACME 证书。`setCredentials` 接收邮箱、条款确认和显式 provider：腾讯云 API 3.0（SecretId/SecretKey）或 DNSPod 传统 Token（Token ID/Token Key）；替换与移除均不读取原密钥。只返回公开元数据、任务状态或脱敏错误。

- [ ] `TestPublicResponses` 枚举全部只读返回，断言不含测试私钥与 SecretKey，并验证失败任务不泄密。`TestRPCContract` 验证保存冲突、删除已绑定证书返回站点 ID、停用与证书任务状态；越权在任务 8 通过真实 rpcd 会话验证，不能仅靠隐藏按钮。
- [ ] 运行 `go test ./internal/api`，预期 FAIL。
- [ ] 路由固定方法并连接真实组件；私有 socket 权限 `0600`，所有 mutator 经类型校验。`requestCert` 校验动作并立即返回 jobID，不等 DNS。ACL 分为读取、代理运维与证书运维，无 `file.exec` 或通配 ubus 方法授权。管理服务独立于代理自启，单个调度器负责续期。汇集组件缺项到状态：程序、TLS、匹配 Stream 模块、ACME 客户端与 DNS hook。避免以缺少可选组件阻止查看/停用。
- [ ] 运行 `go test ./internal/api` 和 `go build -o /dev/null ./cmd/nginx-webui`，预期 PASS/退出 0；提交 `feat: expose scoped LuCI RPC methods on a private socket`。

### Task 7: 五项功能的 LuCI 操作界面

**Files:** 在 `openwrt/luci-app-nginx-webui/` 下创建 `htdocs/luci-static/resources/view/nginx-webui/{settings,sites,streams,certificates}.js`、`htdocs/luci-static/resources/nginx-webui/rpc.js`、`root/usr/share/luci/menu.d/luci-app-nginx-webui.json`、`po/zh_Hans/nginx-webui.po`。基本和 HTTP 各占一个设置页签，避免使用两套全局配置。

**Interfaces:** 只调用任务 6 的方法。设置、代理、Stream 编辑同一带 revision 草稿；证书动作独立，不顺带保存或发布草稿。`status` 的进程身份来自 procd，不根据端口猜测。

- [ ] 在隔离的 LuCI 23.05 建立验收用例：编辑上传限制并「保存」，活动代不变；「应用」后生效；另一个旧页面保存提示冲突。反代选已有证书；发起续期后离开再返回仍能看到结果。无写权限用户看不到可执行的写操作。
- [ ] 在实际 LuCI 浏览器走上述路径，先记录功能尚不可用；实现 `form.JSONMap` 原生字段、申请/导入/替换证书、凭据只写、任务状态、冲突处理与独立的停用按钮。显示服务名、master PID、监听用途和手动防火墙提示；不猜测防火墙当前策略，不探测 443。不在浏览器持久存储密钥。
- [ ] 证书页显式区分两种 DNSPod 凭据，展示新申请证书的 RSA 2048 算法，不向只读用户显示敏感字段。凭据、联调域名或示例值不得从开发者个人配置填入产品默认值。
- [ ] 在相同环境复走用例：检查字段错误、后端保存失败不显示成功、只读权限、草稿冲突后不丢失当前输入、长任务不阻塞导航。保存浏览器观察结果；提交 `feat: manage proxy settings and certificates in native LuCI views`。

### Task 8: SDK 打包与真实目标验收

**Files:** `openwrt/{nginx-webui,luci-app-nginx-webui}/Makefile`、`tests/openwrt/{package,isolation,traffic,acme-staging}.sh`、`README.md`。

**Interfaces:** 23.05 SDK 接收两个本地 package 目录，Go 源从本工作树进入构建目录。产物 `nginx-webui`（x86_64）及 `luci-app-nginx-webui`（all）；前端依赖其匹配后端。任务 7 可先把资源部署至隔离开发镜像，最终验收必须使用真实 `.ipk`。

- [ ] 先写目标脚本契约：`package.sh` 读取 `OPENWRT_SDK` 并产出两包；其他脚本只接受明确指定的、允许改动的测试路由器。`acme-staging.sh` 另需获授权测试域名和受限凭据，缺少则明确「未验证」而非 PASS。初次执行打包检查应因包配方尚缺而失败。
- [ ] 写两个包配方、LuCI 翻译和 Go 构建规则。保留独立服务与用户配置；不硬拉可能替换已有变体的 Nginx，提示使用匹配源手动补齐。README 说明安装、卸载、证书备份含私密材料、缺模块诊断、手动 WAN 放行与 DNAT 区别、23.05 维护状态及用 `ubus call service list '{"name":"nginx-webui-proxy"}'` 查看代理身份。
- [ ] 运行 `OPENWRT_SDK=… sh tests/openwrt/package.sh`（变量为真实 SDK 路径），检查包架构和依赖，在 23.05 x86/64 安装。`sh tests/openwrt/isolation.sh` 验证安装/升级/卸载、系统配置与防火墙不变、常规操作不重载 rpcd、进程 PID 与目标实例匹配、停用后不自启。确认安装未替换 Nginx、清除用户密钥或占用 443。
- [ ] `sh tests/openwrt/traffic.sh`：隔离环境通过真实 LuCI 和业务客户端验证五项功能中的配置路径；实际 HTTPS 443 请求成功、无 443 预检、同 TLS 端口双域名、路径/查询串、WebSocket、TCP/UDP 同号、未知主机拒绝。用另一临时端口验证冲突回滚，比较原服务及代理旧站点可达性。
- [ ] 外部验收由管理员交付后在 LuCI 用轮换后的密钥自行执行：`acme-staging.sh` 的联调对象只限明确授权的单一测试域名、staging 账户、RSA 2048 和独立测试监听，不默认请求通配符或生产证书。用隔离 DNS/CA 夹具另测根域与通配符共用挑战名、保留无关 TXT、真实 TLS 握手换证、无效授权和部署失败后重试；明确区分本地 CA、真实客户端与公网未验证项。记录固件、包版本及证据；提交 `build: package and verify the OpenWrt 23.05 proxy plugin`。

## 验收记录边界

`go test` 证明模型、文件与事务行为；真实 Nginx 检查转发与换证；实际 LuCI / procd / opkg 检查系统集成；真实测试域名及 DNSPod/ACME staging 检查外部链路。没有相应环境，不得把其中一层的结果写作另一层已通过。
