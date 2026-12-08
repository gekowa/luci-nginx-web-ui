# LuCI 原生控件与弹窗 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 操作员用 OpenWrt 标准控件选监听 IP、按域名认出证书，并在真正的站点和日志页签间切换。

**Architecture:** 保留页面和弹窗各自的草稿所有权。已有 `form.JSONMap` 不动；手写输入改用 LuCI 23.05 的 `ui` 控件，按 widget API 读写，不依赖控件渲染出的 HTML 结构。`ui.tabs` 掌管页签，现有弹窗栈负责取消、返回和焦点。该计划独立可交付；指令范围、语法和渲染见[配套计划](2026-12-07-nginx-location-directives.md)。

**Tech Stack:** OpenWrt 23.05.3 x86/64、LuCI JS、Chromium、Node 22+。

**Spec:** [已批准设计](../specs/2026-12-07-luci-native-controls-design.md)

## Global Constraints

- 监听值为单个本机 IP；不引入区域绑定、不预选通配、不新增发现权限。上游保留手输 IP/DNS。
- 弹窗确认只更新页面；保存草稿、应用是独立操作。只读用户可看、可切页，不可修改；不把证书操作放入代理草稿。
- 对照同主题防火墙编辑窗宽度，不写全局 CSS。中文标签同步；不记录密钥、凭据、会话或测试环境。所有 VM 操作遵守 `docs/development.md` 的隔离前提。

## Review Focus

- 同接口双地址、地址消失及发现失败：不能静默改绑或改成通配（任务 1）。
- 子弹窗取消后返回原页签和焦点；另一个页签内有错时能定位（任务 2）。
- 两份证书覆盖相同域名，轮询后不能换成另一证书或变成新建导入（任务 3）。
- 凭据在关闭弹窗及切换提供方后仍可从 widget 读到是泄漏（任务 3）。
- 连续切日志页后旧请求晚返回，不显示在新页；从证书进入不能丢筛选（任务 4）。

---

路径简写：`R/` = `openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/`；`V/` = `R/view/nginx-webui/`；`H/` = `R/nginx-webui/`；`PO` = `openwrt/luci-app-nginx-webui/po/zh_Hans/nginx-webui.po`。浏览器验收入口是 `sh tests/openwrt/luci.sh`，只用固定测试机和测试账户；每个场景通过用户事件交互，不直接改应用状态。以下提交只选本任务改动。

### Task 1: 标准字段与地址选择

**Files:** 修改 `H/table.js`、`H/addresses.js`、`H/http-options.js`、`V/sites.js`、`V/streams.js`、`H/editor.js` 相应调用、`PO`、`tests/openwrt/luci.mjs`；核对 `V/settings.js` 已使用 `editor.record()` 的字段。

**Interfaces:** `table.form(obj, writable).field(key, label, options)` 返回字段句柄 `{node, getValue(), setValue(v), setChoices(entries), setDisabled(b), validate()}`。`entries` 为有序 `[value,label][]`；优先遵循原字段的布尔/字符串类型。站点和证书等调用方不再直接读 `.options` 或替换 `<option>`。保留 `addresses.listeners(data,current)` 的值/标签契约。

- [ ] 在 `tests/openwrt/luci.mjs` 增加操作员场景：同接口有两个测试 IP，选第二个，保存后断言 `saved.listen.host === chosenIP`；三处监听分别覆盖，新增默认无选中地址。已有地址未分配仍可见；发现失败不显示「当前未分配」。上游手输 `origin.example.test` 后确认并重开应保留；只读账户无 `addressChoices` 成功调用。
- [ ] 将共享字段映射到 `ui.Textfield`、`ui.Checkbox`、`ui.Select` 或 `ui.Dropdown`（固定单选）、`ui.Combobox`（可输入候选），用 LuCI 校验、禁用与变更事件保持条件显示和模型同步。动态候选替换按值恢复；保留 `0.0.0.0`、`::` 和历史值。额外指令名本任务先用固定单选呈现现有五项，参数值用标准输入；配套计划替换名称来源，不再换一套字段组件。
- [ ] 迁移共享表单所有调用者，包括快速根路径开关、证书选项刷新。核对每个输入的可访问标签、只读行为、必填和端口范围；不把功能按钮误换成字段。不改变代理设置中已用原生表单的选项。
- [ ] 在测试 VM 以双身份运行 `sh tests/openwrt/luci.sh`，并在已有流量场景验证保存后端点；有编辑权限才能取候选，端口 `0` 和 `65536` 不可确认。通过后提交 `refactor(luci): use native fields for proxy endpoints`。

### Task 2: 弹窗宽度和站点页签

**Files:** `H/table.js`（`show`、`close`、`dialog`）、`V/sites.js`（`openSite`）、`tests/openwrt/luci.mjs`。新增 `H/tabs.js` 给站点与日志复用。

**Interfaces:** `tabs.group(panes, initial)` 返回 `{node, activate(name)}`；`panes` 中每项为 `{name,title,body,onActive?}`。使用 `data-tab`、`data-tab-title`、`ui.tabs.initTabGroup()`、页签自身的 `cbi-tab-active` 事件；`activate` 通过原生页签激活入口切换，不维护第二份活动状态。

- [ ] 扩展已存在的双层取消场景：路径页关闭子弹窗后仍是路径页、触发按钮获焦、`/` 在两处内容一致；从路径页确认时快速页的无效端口可见并获焦；取消后 `actual('getDraft')` 不变。
- [ ] 共用 `ui.showModal(title, nodes, 'cbi-modal')`。在有父容器时初始化原生组，每次打开站点默认快速页，重新挂回同一个父弹窗时不重建组。保持路径表刷新与根路径同步；校验失败先定位目标页、展开折叠区，再定位字段。删除 `switchTab` 及手写 tab 按钮。
- [ ] 在相同主题、视口及滚动状态下对照防火墙原生编辑窗和插件编辑窗，比较外框宽度（允许 1 CSS 像素取整差异）。窄屏下分别取需要滚动的规则窗与无需滚动的区域窗作对照；短表单不强制预留滚动条。确认按钮可达，执行 `sh tests/openwrt/luci.sh`。通过后提交 `fix(luci): use native modal sizing and site tabs`。

### Task 3: 证书以域名为主，保留稳定引用

**Files:** 新建 `H/cert-labels.js`；修改 `H/editor.js`、`V/sites.js`、`V/certificates.js`、`PO`、`tests/openwrt/luci.mjs`。

**Interfaces:** `certLabels.options(rows, purpose, currentID)` 返回有序 `[id,label][]`；`purpose` 为 `site` 或 `replace`，使用现有资格条件（站点要求 `material`，替换要求生产目标）。`certLabels.title(row)` 给列表、详情标题和确认提示复用，不影响操作 RPC 的 ID。

- [ ] 以两份同域名、不同 ID 的测试材料检查选择、刷新和保存：`saved.certificateId === secondID`；同域名、环境、到期日均相同时仍能区分。目录变化不自动选另一证书；已选替换目标消失时不能变成匿名导入。没有材料但有策略时标「申请域名」，不能选给站点。
- [ ] 标签优先 `material.names`，保留通配名；歧义时再加环境、到期日、必要时 ID。无域名时才退到 ID。列表和详情入口以域名为主，完整 ID 留在详情和诊断中。替换/删除确认必须仍能认准目标。
- [ ] 用 LuCI `ui` 字段替换 `certificates.js` 的文本、邮箱、密码、复选、选择及 `ui.Textarea`，保留凭据提供方切换、独立提交和 PEM 重置。测试关闭再打开、切换提供方后敏感字段为空；日志和断言只判断是否为空，不输出值。
- [ ] 同步中文译文、使用说明和受影响的浏览器选择器。`sh tests/openwrt/luci.sh` 通过双身份及证书场景；不下真实 ACME 订单。通过后提交 `feat(luci): identify certificates by covered domains`。

### Task 4: 日志页签和筛选

**Files:** `V/logs.js`、`H/tabs.js`、`PO`、`tests/openwrt/luci.mjs`；用户操作变化同步 `README.md`。

**Interfaces:** 使用任务 2 的 `tabs.group()`；`refresh(source, certificateID)` 只更新发起读取的活动页。其余状态沿用 `life.alive` 与请求序号。

- [ ] 通过证书详情跳转，断言续期页激活且带所选 ID。连续点访问→错误，控制浏览器网络返回次序，断言旧访问结果不覆盖错误页；返回续期页后筛选仍在，其他页请求不携带该 ID。
- [ ] 为三页分别设置稳定面板及状态容器；只在激活页或显式刷新时取数，首次进入不重复请求。证书筛选改为标准控件；保留中文、空态、停采、失败和只读访问。删除模拟 tab 和手工切 CSS 的代码。
- [ ] `sh tests/openwrt/luci.sh`：双身份可切三页，切页不写代理草稿；新开窗口、证书跳转、手动刷新均可用。对比桌面/窄屏后提交 `fix(luci): use native log tabs and filtering`。
