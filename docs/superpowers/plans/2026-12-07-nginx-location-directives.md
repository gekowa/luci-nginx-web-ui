# Nginx 官方 HTTP location 指令 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 站点、路径可依据 Nginx 官方目录配置有效的 HTTP `location` 指令，正确区分上下文、模块、参数和受管资源错误。

**Architecture:** 从锁定的官方文档及目标源码得到名录，结合经审查的逐指令语义策略，生成 Go 与 LuCI 共用的数据。Go 校验结构、资源和插件边界，渲染后让当前实例校验版本/模块相关的语法；前端不拥有第二份手写白名单。保持已有不可变代的恢复能力。

**Tech Stack:** Go 1.21、Nginx 1.25.0、OpenWrt 23.05.3 x86/64、LuCI JS。维护时生成，opkg 安装、SDK 构建和路由器运行均不需要下载文档。

**Spec:** [设计](../specs/2026-12-07-luci-native-controls-design.md) · [逐模块名录与版本依据](../specs/2026-12-07-nginx-location-directives.md) · [控件计划](2026-12-07-luci-native-controls.md)

## Global Constraints

- 依据官方 HTTP/通用模块 Context 的 `location` 或 `any`，不是五项白名单，也不是允许原样插入 Nginx 配置文件。
- 原有 `{name,value}` 草稿无需迁移。受管端点、证书材料、HTTP Host/SNI、日志隔离、请求身份头、端口所有权、语法检查副本和失败回滚均不能绕过。
- 不执行用户脚本、接受任意路径或散布私有数据。不在系统 Nginx/生产设备执行验收。新增公开诊断不得回显参数、配置片段、私有路径或 Nginx stderr。

## Review Focus

- 文档有、机器没有的模块，与根本不属于 `location` 的名字必须给不同原因（任务 1、4）。
- 普通文本参数、多词、空字符串、变量、零参数与子块不得混淆；保持有序、可重复的配置语义（任务 2）。
- 文件、脚本、变量展开、内部跳转或嵌套作用域不能绕开受管资源和权限（任务 2、3）。
- 生成的等价精确 `location` 与普通路径必须看到相同的有效头；不改其他站点或未知域名处理（任务 3）。
- 升级后已有五种参数的不可变代仍可恢复，失败应用不覆盖已确认代或占用业务端口（任务 3、4）。

---

### Task 1: 可复现的官方名录及分类

**Files:** 新建 `tools/locationcatalog/main.go`、`tools/locationcatalog/main_test.go`、`internal/directive/catalog.go`、`internal/directive/catalog_gen.go`、`internal/directive/catalog_test.go`、`openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/directive-catalog.js`。维护输入（上游提交、SHA-256、策略注解）与生成器放在 `tools/locationcatalog/`。

**Interfaces:** `directive.Lookup(name string) (Spec,bool)`；`Spec` 记录 `Name`、`Module`、文档锚点、有效上下文、语法变体（包括参数/块）、来源版本和目标源码匹配信息。LuCI 产物提供同名、同序的目录和参数提示，不经 rpcd 枚举 580 行。

- [ ] 加 `TestContextSelection` 和 `TestCatalogParity`：`proxy_set_header`、`if`、`location`、`include` 在；`listen`、`map`、`upstream`、Stream 专属名字不在。多语法、空 XML context 表示 `any`、仅在子块可用不得误收；Go 与 JS 产物名称/版本指纹一致。
- [ ] 用 Go 标准库读取本地上游源码包/文档快照；校验文档提交 `87b9765228f78ef8813bc84bb79abb476371ee6f`、归档摘要与 [OpenWrt 配方](https://github.com/openwrt/packages/blob/openwrt-23.05/net/nginx/Makefile)的 1.25.0 源码摘要。可重生成两个已提交产物；`-check` 只比较，不修改。保留非 location 上下文元数据用于验证树中的子项，不把它们列入顶层下拉。
- [ ] 针对该快照对照已有目录：580 个直接候选、57 篇模块文档、其中 434 个在 1.25.0 原版源码匹配；这三个数字是快照核验，不是运行时模块判定。每项保存官方出处，以便后续升级复核新增/变更。
- [ ] 运行 `go test -race ./tools/locationcatalog ./internal/directive`，再运行 `go run ./tools/locationcatalog -docs "$NGINX_DOCS" -src "$NGINX_SOURCE" -check`，要求离线、无差异。提交 `feat(model): derive location catalog from official nginx metadata`。

### Task 2: 结构化指令、资源策略与旧草稿

**Files:** `internal/model/http_options.go`、`internal/model/config.go`、`internal/model/validate.go`、`internal/store/draft.go`（如果需要在递归解码入口实施预算）；新增 `internal/directive/parse.go`、`internal/directive/policy.go`、`tools/locationcatalog/policy.json`；测试 `internal/model/http_options_test.go`、`internal/store/draft_test.go`、`internal/directive/policy_test.go`。

**Interfaces:** `model.HTTPParam{Name, Value string; Children []HTTPParam}`，旧 JSON 字段不改，新增 `children,omitempty`；块类型由目录确定。`directive.Check(scope Context, name, value string) (Statement,error)` 产生带类型参数，不产生可交给 shell/Nginx 的原始文本。`Statement` 包含指令、已解析参数及合并键/顺序策略；树递归另带当前父上下文。错误公开码固定为 `wrong-context`、`invalid-arguments`、`invalid-block`、`managed-conflict`、`restricted-resource`；保留表单行位置而不是带回输入值。

- [ ] `TestDirectiveRoundTrip` 用实际草稿编解码断言 `{"name":"proxy_set_header","value":"X-Scheme https"}` 存回仍是一个指令、两个参数；再测零参数、引号内空格、显式空值、允许的变量、块和同名头大小写。补 `TestDirectiveTreeBudget`：解码阶段即限制递归，建议上限 8 层、每站点与其路径合计 1024 节点，并保留现有 RPC 总字节限制。更新使用无键 `HTTPParam{...}` 的测试，不因加字段破坏构建。
- [ ] 为全部目录项建立可审查的策略：普通标量/枚举、键值、重复有序、条件/块、受管内容处理器、文件/脚本/网络资源。参数数量/类型/版本随具体语法；不把文档展示字符串当作安全语法。自动测试每项必须有策略、来源及代表合法样本或明确受管限制；没有审查过的条目使生成检查失败，不能默认透传或一律拒绝。
- [ ] 将参数解析成词和允许的变量引用，元字符只按所在语法处理，不允许输入创建额外指令/块。资源参数按指令位置解析，不能仅凭指令名或剔除分号放行；文件仅可映射到允许该用途的受管公开资源，不能引用凭据、私钥、控制目录或任意 glob。无法受管的脚本执行、未授权日志目标等报隔离限制。嵌套 `if`、`location`、`limit_except` 分别校验子上下文，`types` 等特殊块使用其自身的条目语法；子级继承同一资源/身份限制。
- [ ] 保留旧五项的规范化、数值范围与顺序；移除按「五行」和「所有名字只能出现一次」的旧限制。重复项按实际语义处理：单值冲突拒绝，header 按不区分大小写的头名区分，有序规则不随意去重。`Canonical()` 深复制子树；空块与无块按目录区分；旧草稿修订检查不变。
- [ ] `go test -race ./internal/directive ./internal/model ./internal/store`，含 `TestHTTPOptions` 和 `TestLegacyDraftHTTPOptions`。提交 `feat(model): validate typed location statements and resource boundaries`。

### Task 3: 渲染、继承、旧代恢复和真实流量

**Files:** `internal/nginx/http.go`、`internal/nginx/render.go`；新增 `internal/nginx/directives.go`；修改 `internal/nginx/render_test.go`、`internal/nginx/options_traffic_test.go`、`internal/deploy/recovery_linux_test.go`。

**Interfaces:** `effectiveLocationParams(site, path []model.HTTPParam) ([]model.HTTPParam,error)`、`writeLocationParams(b *bytes.Buffer, rows []model.HTTPParam, layout Layout) error`；校验树中包含的资源只由受信 `Layout`/资源引用解析。`RenderCandidate()` 仍返回 live/check 两份配置。校验副本不能引入配置指定的业务端口、活动输出文件或未隔离的副作用。

- [ ] `TestLocationHeaderTraffic`：本地测试 HTTP 上游实际读取请求，站点 `X-Scheme https`，一条路径覆盖为 `http`；断言根路径、子路径、合成精确匹配及另一站点的结果，另测 `X-Forwarded-Proto`、Host 和 WebSocket 原行为未变。`TestLocationRuleOrder` 验证可重复规则次序和受管项冲突。旧代恢复测试增加含旧五个额外参数的升级前配置字节夹具，不只测现有的无参数 SHA。
- [ ] 用校验过的参数结构重建每条指令，不再对任意 `p.Name,p.Value` 直接格式化。站点缺省按指令的合并策略应用到业务路径，`proxy_set_header` 按头名合并；不向拒绝、探针、重定向或其他站点泄漏。使用显式子块写入合法树；与既有路由、代理处理器、身份保护冲突时定位报错，不生成第二个处理器。
- [ ] 为旧快照保留可逐字恢复的渲染规则：原来以 `server` 继承的五项在无需改变语义时保持原位置/字节；新的 `location` 上下文项按业务路径生成。遇到不能字节兼容的情形，给新 generation 明确记录 renderer 版本，旧 generation 按原版本恢复，不能靠改历史校验和过关。
- [ ] 在有真实 Nginx 的隔离 Linux 执行 `go test -race -count=1 -v ./internal/nginx -run 'Test(Location|HTTPOptionTraffic|LegacyGenerationBytes|HostBoundary|ProxyFeatures)'` 和 `go test -race -count=1 ./internal/deploy -run 'Test.*(Recovery|Restore|Rollback)'`；通过必须有流量断言，跳过不是通过。提交 `feat(nginx): render scoped directives without changing existing generations`。

### Task 4: 当前实例能力与可定位的安全错误

**Files:** `internal/nginx/render.go`、`internal/deploy/engine.go`（`prepare`、`syntax`、`activate`）、`internal/api/service.go`、`internal/api/status.go`、`internal/api/rpcd_test.go`、`internal/deploy/engine_linux_test.go`；LuCI 错误读取方 `openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/rpc.js` 和中文 `.po`。

**Interfaces:** 通过既有 `saveDraft`/`apply` 返回稳定错误码及安全定位 `{siteIndex,pathIndex,rowPath,code}`，可选已在官方目录中的名字；不回传参数原文。补充 `module-unavailable`、`version-unavailable`，不能区分的实机拒绝保持 `candidate-rejected` 而不编造原因。

- [ ] 为缺少可选模块、文档新于当前实例、参数语法错误和冲突分别写用例；静态能力未知不等于不支持。只允许固定公开错误字段，检查 RPC、状态、持久诊断中没有私有值。语法检查失败前后比较已确认代和原服务响应。
- [ ] 使用同一个受信实例的版本、编译配置、实际加载模块与审查过的版本规则。不要从用户输入加载模块或用新监听端口做能力探测；不能确定时让现有私有 `nginx -t` 检验候选。同一份渲染记录行号→表单位置，仅在内部匹配有限诊断类别，绝不直传 stderr。保存草稿不部署；应用/启动仍走原有原子选择和回滚。
- [ ] 运行 `go test -race ./internal/api ./internal/deploy -run 'Test.*(Directive|Diagnostic|Rollback|RPCD)'`，并在缺少可选模块的隔离 Nginx 上用该模块指令验证错误分类及旧流量不中断。提交 `feat(deploy): report location directive failures without leaking config`。

### Task 5: LuCI 目录选择器及端到端验收

**Files:** `openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/nginx-webui/http-options.js`、同目录 `directive-catalog.js`、`view/nginx-webui/sites.js`（相对于 `resources/`）、`openwrt/luci-app-nginx-webui/po/zh_Hans/nginx-webui.po`、`tests/openwrt/luci.mjs`、`README.md`、`docs/development.md`。

**Interfaces:** 保留 `editParams(rows,writable) → {node,read,...}` 的调用契约；指令名固定单选（`ui.Dropdown`），参数用适合语法的标准字段；展示所选项参数说明与官方出处。与控件计划先后均可部署：目录数据不依赖安装防火墙 LuCI 应用。

- [ ] 浏览器场景选择 `proxy_set_header`、填写 `X-Scheme https`，另添不同头并编辑路径覆盖；保存确认 RPC 草稿结构，应用后测试上游确认收到实际值。添加/撤销子块、保留多值参数与有序行；同层重复、模块缺失和受管资源错误分别定位到相应行；只读账户能查看而不能添加、重排或写入。
- [ ] 删除 `http-options.js` 内五项硬编码及只支持单词的校验；根据目录和上下文渲染普通行/子块/专用块条目。确认前作结构校验，Go 校验为准。受管冲突说明具体该用哪个原生字段，不让「目录有此项」冒充「当前实例可用」。更新用户文档、必要译文、测试选择器，不修改系统 Nginx 或 ACL。
- [ ] 依 `docs/development.md` 在专用 VM 运行 `sh tests/openwrt/luci.sh` 和定向真实请求；同时核对 `getDraft`、应用结果与实际响应。对这两个包构建安装时保持配方版本/发布号一致；不在没有授权测试材料时下单、发版或改线上路由器。提交 `feat(luci): edit official location directives with native controls`。
