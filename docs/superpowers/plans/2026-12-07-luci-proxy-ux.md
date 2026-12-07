# LuCI 代理配置与排障体验 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让管理员在站点弹窗中完成常见的根路径代理，使用地址候选配置其他上游，并在同一 LuCI 插件查看可信的状态与日志。

**Architecture:** 保持 LuCI → rpcd → Go 管理器 → 私有 Nginx 实例的边界。表格、弹窗持有未确认的本地数据；Go 校验并生成 Nginx 配置，地址发现和日志走有限的专用方法。按「编辑体验」「HTTP 与网络」「概览与排障」三条可分别验收的工作线组织，依赖在各任务注明；共用 RPC、ACL 和翻译文件时逐任务集成，不并行覆盖。

**Tech Stack:** OpenWrt 23.05 x86/64、LuCI JS、Go 1.21、rpcd/ubus、opkg、Nginx；现有 Chromium + Node 22 隔离设备测试。

**Spec:** [已批准的体验设计](../specs/2026-12-07-luci-proxy-ux-design.md)。先读设计，再读对应任务。下面 `res/` 表示 `openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/`，`views/` 表示其下 `view/nginx-webui/`，`shared/` 表示其下 `nginx-webui/`；`po` 是 `openwrt/luci-app-nginx-webui/po/zh_Hans/nginx-webui.po`，`acl` 是 `openwrt/nginx-webui/files/nginx-webui.acl.json`，`menu` 是 `openwrt/luci-app-nginx-webui/root/usr/share/luci/menu.d/luci-app-nginx-webui.json`。

## Global Constraints

- 只管理 `nginx-webui-proxy / proxy`：不改系统 Nginx、LuCI 或防火墙；不扫描网段，不通过探测或占用业务端口校验。
- `站点名称` 是既有 `sites[].id` 的显示名；原数据、修订和约束不变。`/` 只存在于 `sites[].paths[]`；保存草稿、应用、停用、证书操作互不替代。
- 只在 HTTP 站点和路径开放经过 Go 逐项校验的额外参数。不给浏览器通用命令、文件读取或原始日志权限。不记录私钥、DNS 凭据、会话、查询串或 TXT 值。
- 各任务同步英文消息、`po`、已受影响的真实页面测试及用户文档；用户截图仅用合成数据。提交时用 `commit.draft()` 限定该任务文件，不带原型、凭据或设备数据。
- 下面的 RED / GREEN 是执行步骤和预期，并非已取得的验收结果。设备测试遵循[开发指南](../../development.md)：在指定 SDK 用 `tests/openwrt/package.sh` 构建，在隔离 VM 安装本次同版两包，准备独立账户、回环隧道与固定主机密钥；不得在生产路由器或用户 DNS 区域执行。真实 Nginx 用隔离 Linux，SKIP 不是通过。

## Review Focus

1. 快速根路径关闭后从路径表重建，再取消站点：原草稿须逐字段不变，不多一条 `/`（任务 1）。
2. 接口消失、访客地址与 LAN 同前缀、用户只有证书权限：不静默改绑或泄露设备清单（任务 3）。
3. `/api/` 触发的等价精确 location 与 `/` 配置不同：真实流量仍送往正确上游并使用正确 Host/参数（任务 2）。
4. 证书替换弹窗打开期间目标消失或权限撤销：不改为新建、不提交私钥，不因刷新丢失其他输入（任务 5）。
5. 关闭访问日志仍有旧记录；证书已签发但尚未部署或清理未确认：显示证据而非笼统的“成功”（任务 6、7）。

---

### 任务 1：表格、站点双标签与草稿事务

**文件：** 新增 `shared/table.js`；改 `shared/editor.js:78-93,115-174`、`views/sites.js`、`views/streams.js`、`po`、`README.md`、`docs/images/add-site.png`、`docs/images/add-path-rule.png`、`tests/openwrt/luci.mjs`。

**接口：** `table.collection(items, {columns, cells, edit, create, writable}) → {node, read()}`；`edit(copy, {creating, writable}) → Promise<object|null>`，`null` 表示取消。`read()` 返回当前页已确认的记录，不含打开的弹窗改动。站点和路径仍用当前 RPC JSON 对象，不新增 `quickRootEnabled` 或第二个上游字段。

- [ ] 在 `luci.mjs` 新增 `siteModalLifecycle` 操作情景，走按钮/表格/表单而非改应用状态。用 `/`、`/api/` 两条规则，断言 `assert.deepEqual(afterCancel.config, before.config)`；关闭后在路径表新增 `/`、编辑上游再切回，断言快速页值相同；确认、保存并重新获取草稿，断言 `paths.filter(p => p.prefix === '/').length === 1`。另盖旧站点无 `/`、开关往返、重复路径、从 `/` 改名、两级取消及两账户版本冲突。
- [ ] RED：运行 `sh tests/openwrt/luci.sh`，旧页面没有「快速配置」页签。保留现有只读与拒绝写操作断言；更新原先直接定位常驻字段的流量/修复测试步骤，禁止强制显示隐藏元素。
- [ ] 实现 `collection` 和站点弹窗。表格仅持有已确认条目；每次编辑仅复制当前条目，确认原子替换，取消不污染父级。根开关只处理前缀严格等于 `/` 的条目；关闭值只暂存在此次弹窗，手工创建的新根优先。保留 HTTPS 证书候选及重定向字段、按条件显示 TLS 验证名、WebSocket；异步刷新不重建弹窗。站点名称提示原 1–64 ASCII 标识规则。用 LuCI 模态容器切换子编辑器并恢复父级标签/焦点，不依赖浏览器多层原生 dialog。同步 Stream 表格，移除不再使用的旧 collection。
- [ ] GREEN：`sh tests/openwrt/luci.sh`；`sh tests/openwrt/traffic.sh` 用 UI 配置原有 HTTP/HTTPS 和 Stream 后实际请求成功。新开旧草稿不变；只读可查看详情，保存不改活动代。更新同版示例截图，不留原型图。
- [ ] 独立提交：`feat(luci): edit sites and paths in transactional tabbed dialogs`。

### 任务 2：HTTP Host 模式与两级额外参数（依赖 1）

**文件：** `internal/model/{config,validate,validate_test}.go`、`internal/nginx/{http,render_test,traffic_test}.go`、`internal/store/draft_test.go`、`internal/api/rpcd_test.go`、`views/sites.js`、`po`、`README.md`、`tests/openwrt/luci.mjs`。新增 `internal/model/http_options.go`、`shared/http-options.js`。

**接口：** `Site.ExtraParams []HTTPParam` 和 `PathRule.ExtraParams []HTTPParam` 对应 `extraParams,omitempty`；`HTTPParam{Name,Value string}` 使用 `name/value`。`PathRule.HostMode string` 对应 `hostMode,omitempty`；值 `""`/`"$host"` 同义，其他值只可取设计列出的三个模式。`model.NormalizeHTTPParam(p HTTPParam) (HTTPParam,error)` 输出可安全渲染的规范形式。`shared/http-options.js` 提供 `editParams(rows,writable)`，沿用任务 1 编辑器读值契约 `{node, read()}`。

- [ ] 新增 `TestHTTPOptions`：`120s/2m` 规范为 `120s`，`65536M` 为 `65536m`；`0s,25h,65537m`、同层重复、未知名称、换行、Host 任意表达式均拒绝。新增 `TestLegacyDraftHTTPOptions` 验证读旧修订不改文件/修订；站点与路径设置同名参数可保存。`TestHTTPOptionTraffic` 用两个端口不同的上游回显 `Host`/`X-Forwarded-Host`，断言四种 Host 模式、请求显式带端口及额外参数继承；用请求体实际验证路径更小限制返回 413、相邻路径/另一站点不受影响，精确兼容路径使用命中规则的配置。
- [ ] RED：`go test -race ./internal/model ./internal/store ./internal/api ./internal/nginx -run 'HTTPOption|LegacyDraft'`；先观察新字段或效果缺失。
- [ ] 实现配置解析、校验、深复制和渲染：三个超时只收 `s/m/h` 正整数、折合 1–86400 秒；`client_max_body_size` 只收 `m/M`、1–65536 MiB；`proxy_buffering` 只收 `on/off`。先检查数值边界再做单位换算；同层名称唯一。默认字段省略，保留现有精确键解码；切勿新建宽松解码通道。仅向业务 server/location 写规范化值；保持其他头部清洗、TLS 校验和拒绝站点。UI 下拉与可输入名称使用同一组说明，在行内指出重复或不支持的值，两标签共用路径编辑器。
- [ ] GREEN：重跑 RED 命令；在有真实 Nginx 的隔离 Linux 上再运行 `go test -race -count=1 -v ./internal/nginx -run 'Test(HTTPOptionTraffic|HostBoundary|ProxyFeatures|HTTPUploadBoundary)$'`；在 LuCI 中保存这五类参数，重开后结果相同，含非法行时不能保存；`sh tests/openwrt/traffic.sh` 证明应用失败后旧流量可用。
- [ ] 独立提交：`feat(proxy): validate scoped HTTP options and upstream Host modes`。

### 任务 3：接口监听选择与 LAN 上游候选（依赖 1）

**文件：** 新增 `internal/api/{addresses,addresses_test}.go`、`shared/addresses.js`；改 `internal/api/{rpcd,service,rpcd_test}.go`、`shared/rpc.js`、`views/{sites,streams}.js`、`acl`、`po`、`README.md`、`tests/openwrt/luci.mjs`。

**接口：** `addressChoices()` 无入参；成功响应 `{ok:true,listeners:[{ip,interface}],upstreams:[{ip,name}],listenersKnown:boolean,upstreamsKnown:boolean}`。分开表达数据源失败和成功但为空。由编辑权调用，地址建议层仅返回字符串，不保存“设备对象”。

- [ ] 写 `TestAddressChoices`，以合成接口/区域/租约和邻居快照断言 `wantLAN := []string{"192.168.1.20","fd00::20"}`；同一 IP 多来源去重，拒绝 WAN/其他区域/歧义匹配/不能无 zone 使用的地址。接口刷新失败或 LAN 区域不可判定要区别处理。在 LuCI 验收现有地址暂未分配、数据加载失败、重开后静态 IP/DNS 名不丢。
- [ ] RED：`go test -race ./internal/api -run 'AddressChoices'`；`sh tests/openwrt/luci.sh` 在受身份认证的浏览器中直接调用方法，旧版本的代理编辑者不能取得预期候选。写入拒绝断言覆盖只读身份；用只授证书操作权的独立账户再跑相同的发现拒绝断言。
- [ ] 实现本机接口地址枚举（含回环）、23.05 网络接口/区域归属、已知主机的合并。可用 `net.Interfaces` 和固定 `ubus` 调用 `network.interface dump`、`uci get`（仅 firewall 的 zone）、`luci-rpc getHostHints`；先用隔离 VM 的响应确认字段，限制调用时间、输入/输出大小，解析后只投影所需字段。先按设计确定主 LAN；地址前缀不能证明归属时保守排除。前端只在可写编辑页读候选；监听控件不可随意输入，额外提供两个通配地址，不默认选择；上游是可输入下拉。覆盖站点、跳转、路径、Stream。方法仅注册在代理编辑 ACL，不授予直接读取系统租约的方法。
- [ ] GREEN：重跑 RED；`sh tests/openwrt/luci.sh` 用实际 rpcd 账户验证上游候选、手输静态 IP/DNS、双栈/通配及权限拒绝。打开旧配置只读查看时不调用发现方法。
- [ ] 独立提交：`feat(luci): offer interface listeners and LAN upstream suggestions`。

### 任务 4：代理设置概览

**文件：** `shared/editor.js:95-113,115-129`、`views/settings.js`、`po`、`tests/openwrt/luci.mjs`、`README.md`、`docs/images/applied-listener.png`。

**接口：** `renderOverview(node, status)` 读取现有 `status()` 的 `running/enabled/masterPID/activeGeneration/draftRevision/pending/components/schedulerRunning/lastError`。用 `draftPage` 已有 `controls` 区分设置页的完整概览和其他页面的简要状态，维持刷新生命周期，无新增 RPC。

- [ ] 增加 LuCI `overviewStates` 情景：部署修订 A，再保存 B，断言 `activeGeneration === before.activeGeneration`，页面独立呈现「待应用」和「草稿中的监听」；只读账户无执行按钮；状态请求失败时不能显示“已停止”。
- [ ] RED：`sh tests/openwrt/luci.sh`，旧状态页缺少分区展示。
- [ ] 按「独立实例」「配置版本」「组件与证书调度」输出 LuCI 分区键值表。最近错误单列；取状态失败显示不可用或带时间的旧值；刷新只更新状态区，不触碰编辑器。保留停用/启用上次确认配置入口。
- [ ] GREEN：重跑命令；在测试 VM 核对实际 PID、草稿未应用和调用失败三种状态，并用示例数据替换旧截图。
- [ ] 独立提交：`feat(luci): distinguish running state from draft listeners in overview`。

### 任务 5：证书表格与独立操作弹窗（依赖 1 的弹窗约定）

**文件：** `views/certificates.js`、`shared/rpc.js` 的 catalogue 消费方、`po`、`tests/openwrt/luci.mjs`、`README.md`。保留现有 `listCerts/getJob/importCert/requestCert/setRenewal/removeCert/setCredentials` 契约，不改 ACL。

**接口：** `certificateRow(row, writable)` 输出单行摘要；`openCertificate(row, mode)` 接受 `detail/import/order/credentials`。突变仍经既有 `mutate()`，提交时使用显式选定的证书 ID 和服务端允许的动作。

- [ ] 扩展现有 `TEST_REPAIR_INPUT` 和只读情景：`assert.equal(afterCancelDraft.revision,beforeDraft.revision)`；取消导入不调用 `importCert`；有损坏证书时可针对原 ID 替换，选择后目标消失则禁止提交，不回退为新建。检查只读详情、权限变更、分页完成后再公布完整列表。
- [ ] RED：`sh tests/openwrt/luci.sh`，旧页面内嵌表单而不是列表和操作弹窗。
- [ ] 将卡片摘要改为表格，长信息放详情，导入/替换、托管签发、凭据分别独立弹窗。每个写动作显示实际业务名称；异步刷新只更新列表与允许动作，失权不允许继续提交，关闭时清空敏感字段。保留待清理、自动重试、部署与材料有效性区分。不得在控制台、截图或新的 URL 上放秘密。
- [ ] GREEN：`sh tests/openwrt/luci.sh` 跑一般用例；在准备好隔离修复夹具（受损的既有证书、同一测试域名有效的替换材料、无关的健康证书）后用 `TEST_REPAIR_INPUT="$repair_fixture" sh tests/openwrt/luci.sh` 进入专用分支。核对两个身份、选择消失、取消、替换 ID 及草稿不变，再通过真实 TLS 握手核对新指纹；不使用用户生产材料。
- [ ] 独立提交：`feat(luci): manage certificates from a table and scoped dialogs`。

### 任务 6：独立实例 Nginx 访问/错误日志

**文件：** 新增 `internal/nginx/{logview,logview_test}.go`、`internal/api/{logs,logs_test}.go`、`views/logs.js`；改 `internal/deploy/engine.go:60-106`、`internal/api/{rpcd,service,rpcd_test}.go`、`shared/rpc.js`、`menu`、`acl`、`po`、`tests/openwrt/luci.mjs`、`README.md`。

**接口：** `getLogs(source,limit,id?)`，`source` 固定为 `access/error`（任务 7 加 `renewal`）；`limit` 为 1–100 的整数，未给取 50，非法值拒绝；`id` 仅续期源允许。响应 `{ok:true,entries,collection}`；`collection` 对访问源为 `active/off/unknown`，其他源省略。`nginx.ReadLog(l Layout, source string, limit int) ([]LogEntry,error)`；输出仅 `time` 和 `status` 或 `level/category`。`deploy.Status.AccessLogging *bool` 仅在根据运行状态和确认代能判定时非 nil。

- [ ] `TestBoundedLogView` 验证最新在前、忽略半行/未知类别/非状态码，不透传原文；`TestLogRPC` 验证 `limit=101`、路径名、对访问源传 `id` 被拒绝；关闭或停用仍能读到关闭前的记录，状态读取故障返回 `unknown` 而不抹掉记录。
- [ ] RED：`go test -race ./internal/nginx ./internal/deploy ./internal/api -run 'BoundedLogView|LogRPC|AccessLogging'`。
- [ ] 仅从 `Layout.AccessLog()/ErrorLog()` 的有界易失文件读（现有每源 256 KiB），处理轮转和最后一行未写完，枚举字段投影，不返回路径或 stderr。状态来自已确认代与实例，不重新推断自草稿。接入固定 RPC 方法及 `nginx-webui-read`。在 LuCI 日志页显示页签、手动刷新和独立的采集状态/读取状态；无记录、禁用、故障分别显示。只使用文本节点。
- [ ] GREEN：重跑 RED；`sh tests/openwrt/luci.sh` 以只读账户查看，`sh tests/openwrt/traffic.sh` 启用访问采集、产生独立实例实际请求，再停用并确认新旧状态。系统 Nginx 请求不应产生插件记录。
- [ ] 独立提交：`feat(logs): expose bounded private nginx event summaries`。

### 任务 7：续期事件历史与按证书定位（依赖 5、6）

**文件：** 新增 `internal/acme/{history,history_test}.go`；改 `internal/acme/jobs.go`、`internal/api/{logs,logs_test}.go`、`views/{logs,certificates}.js`、`po`、`tests/openwrt/luci.mjs`、`docs/{development,validation}.md`、`README.md`。

**接口：** `(*Jobs).RecentEvents(id string, limit int) []JobEvent`，集中于长寿命的管理进程；512 条固定大小的内存环，返回 `time, id, jobID, action, phase, issuance, deployment, cleanup` 及可选的枚举诊断和 `nextAttempt`。三项结果分别表示 `unknown/pending/succeeded/failed` 中有依据的状态。`getLogs('renewal',limit,id?)` 先筛选再限数，ID 采用现有语法；未知 ID 返回空历史。证书详情给「查看续期日志」，仅携带非秘密 ID。

- [ ] `TestRenewalEventHistory`：按任务实际发生的先后验证请求入队、签发、待部署、部署重试、TXT 未确认；一次 journal 写失败不应发布虚假的成功事件。断言从 512 条交错记录按 ID 能找出不在未筛选首页的旧事件，最多返回 100；跨重启事件可为空，但持久任务/清理证据仍在。`TestRenewalLogRPC` 检查拒绝非法 ID 与敏感字段缺席。
- [ ] RED：`go test -race ./internal/acme ./internal/api -run 'RenewalEventHistory|RenewalLogRPC'`。
- [ ] 在手动/自动入队和后台实际状态提交成功后记录，复用 `Jobs` 锁或独立短锁，避免读页面持锁做 I/O；排除只释放 pin 等内部重复更新。只用已有阶段、证书验证/部署结果、清理清单或已确认的清理证据构造事件；空数组本身不证明清理成功，不持久化环，不影响发证、部署或清理。既有私密材料、原始错误文本不入队。日志页支持筛选/手动刷新及调度不可用提示；证书详情仍保留持久证据。
- [ ] GREEN：重跑 RED 与 `go test -race ./internal/acme ./internal/api -run 'ResumeDeployment|RenewalEventHistory|RenewalLogRPC'`。隔离设备用已授权的测试任务验证时间、清理与部署分别显示；没有获授权 staging 区域就明确记录未验证，不能用模拟事件冒充公网验收。最后更新用户指南和实际验收记录，列出已运行与未运行项，不宣称新固件支持。
- [ ] 独立提交：`feat(acme): show bounded renewal events by certificate`。
