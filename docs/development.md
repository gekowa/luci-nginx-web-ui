# 开发、验收与发布

[用户安装指南](../README.md) · [贡献约定](../AGENTS.md) · [历史验收记录](validation.md) · [原始设计](superpowers/specs/2026-12-06-openwrt-nginx-proxy-design.md)

## 运行路径

LuCI 从 `openwrt/luci-app-nginx-webui/htdocs/luci-static/resources/view/nginx-webui/` 加载原生视图。页面经已认证的 rpcd 对象 `nginx-webui` 调用 Go 管理器；不会获得 shell 或读取私钥。`cmd/nginx-webui` 同时提供管理器和 rpcd exec 入口。Go 将经过校验的配置生成独立 Nginx 配置；业务数据由 Nginx 转发，不经过 Go。ACME 是后台任务，`cmd/nginx-webui-dns` 是插件私有的 DNS 助手。

改字段时从 `internal/model` 跟到存储、RPC、渲染器、LuCI 和 `po/zh_Hans/nginx-webui.po`。例如 HTTP(S) 上游是 `sites[].paths[].backend.{host,port}`，而不是站点根字段。更改保存/生效流程时，分别验证当前草稿修订、已生效配置和实际服务响应。

## 本地开发

从仓库根目录运行，使用 Go 1.21 或兼容版本。普通模型、草稿和 API 检查不需要路由器：

```sh
go test -race ./internal/model ./internal/store ./internal/api
go build ./cmd/...
```

仅编译 Go 命令不会构建 LuCI 或生成 IPK。修改 Nginx 渲染器时，可在具备 Nginx、HTTP TLS 和 Stream 的隔离 Linux 环境中运行：

```sh
go test -count=1 -v -run '^Test(HostBoundary|ProxyFeatures|Stream|HTTPUploadBoundary|HTTPOptionTraffic)$' ./internal/nginx
```

核对输出中的 PASS / SKIP。需要动态 Stream 模块时把 `NGINX_STREAM_MODULE` 指向该 Nginx 版本的模块文件。运行目标类测试之前，先阅读对应脚本的前置条件；不要在日常使用的路由器上试跑。

## 构建两只 IPK

使用 Linux x86_64 构建机及 **OpenWrt 23.05.3 x86/64 SDK**，不是固件 ImageBuilder。发布工作流固定 SDK、feeds 和 Go 版本；以 [release.yml](../.github/workflows/release.yml) 为干净环境的可执行参考。若已准备好可写、完成配置且含 LuCI feed 的 SDK：

```sh
OPENWRT_SDK=/path/to/openwrt-sdk sh tests/openwrt/package.sh
(cd dist && sha256sum -c SHA256SUMS)
```

`dist/` 应为空或只含同一版输出。后端为 `x86_64`，LuCI 包为 `all`，后者**精确依赖**前者的版本。`all` 不意味着后端支持其他 CPU。前端 IPK 已含插件中文译文。可选 `tests/openwrt/base-language.sh` 供需要自行构建上游基础中文语言包的维护者使用，不是构建这两包的前提。

验证完整指令编辑器时，使用同一构建的 `1.0.0-6` 两包。`1.0.0-5` 只有五项额外参数，适合作为旧版升级测试的起点，不能用来验证新编辑器。

## 测试边界

| 入口 | 验证什么 | 必须准备 |
| --- | --- | --- |
| `tests/openwrt/traffic.sh` | 用已安装的 LuCI 配置站点、路径、Stream，再检查真实 TLS、HTTP、WebSocket、TCP/UDP、端口归属和冲突回滚 | 独立 HTTP-only OpenWrt VM、`CURRENT_DIST`、浏览器测试账户、目标架构的 `TEST_TRACE443` |
| `tests/openwrt/isolation.sh`、重启后的 `after-reboot` | 首装、升级、禁用和卸载不影响已运行的系统 Nginx | 两个版本的 IPK、原生站点、`TEST_CAPTURE`、独立证据目录 |
| `tests/openwrt/luci.sh` | 中文界面、草稿、认证后读写权限、同域名证书选择和敏感字段清除 | Chromium、Node 22+、`TEST_AGENT_BROWSER`（agent-browser）、OpenSSL、仅回环可达的测试 LuCI、独立只读与操作员账户 |
| `tests/openwrt/acme-staging.sh before/after` | 对照同一测试机、权威 DNS、指定 CA、任务及实际 TLS 指纹 | 明确授权的域名、独立 staging 账户、用户自己在 LuCI 发起签发；脚本不代为下单 |

目标脚本需要 `ALLOW_DISPOSABLE_OPENWRT=yes`、固定 SSH 主机密钥的 `TEST_TRANSPORT`、独立取得的 `TEST_BOOT_ID` 等保护条件。具体参数以脚本为准。不要把单元测试、私有 CA 或 CI 构建成功描述为公网签发、实机安装或 WAN 可达的证明。

验证 location 指令时，用已安装的 LuCI 从固定下拉框选取名称；在已认证的页面保存后核对 `getDraft` 内有序的 `{name,value,children?}`，再应用并分别请求站点根路径、覆盖路径及第二个站点。`traffic.sh` 的上游只回显专用测试头 `X-Scheme`、`X-Fixture`。只读详情不能改动行或提交。核对可定位错误的当前操作坐标，不从历史状态或 Nginx 文本猜测行号；单看草稿、生成文件或 `nginx -t` 都不能证明请求到达了正确的上游。

流量测试机须已安装兼容的 Nginx。脚本在安装插件前用独立语法检查确认至少有一个可验证的缺失模块（image filter、slice 或 addition）；全部可用或结果不明确时会拒绝测试，而不是在可能成功的应用操作后猜测原因。

## 发布

1. 同时更新两个包配方中的 `PKG_VERSION` 和 `PKG_RELEASE`。核对 README 的安装示例、截图和适用固件；不要提交 `dist/` 或开发者的私有路由器数据。
2. 合并到 `main` 后，可从 **Actions** 手动运行发布工作流做一次只构建的预演；手动运行不创建 Release。
3. 确认源码与预期一致后，为待发布提交创建并推送 `v<PKG_VERSION>-<PKG_RELEASE>` 标签，例如首版 `v1.0.0-4`。不要重推或覆盖已有标签。
4. 在 [Releases](https://github.com/gekowa/luci-nginx-web-ui/releases) 确认两只 `.ipk` 和 `SHA256SUMS` 都存在。将三个文件下载到同一个空目录，用 `sha256sum -c SHA256SUMS` 验证。发布页里的自动源码归档不是安装包。

发布后的内容需要修改时，增加 `PKG_RELEASE` 再打新标签，而不是替换用户已经下载的资产。
