# 贡献与维护约定

本文件适用于整个仓库。[README](README.md) 面向路由器用户；[开发指南](docs/development.md) 说明源码入口、构建、实机验收与发版。目标是 OpenWrt 23.05 x86/64、LuCI JS、Go 1.21 和 opkg。不要把未经验证的平台写入支持列表。

## 改哪里

| 变更 | 入口 | 需要一起检查 |
| --- | --- | --- |
| 表单字段、校验、草稿版本 | `internal/model`、`internal/store` | `internal/api`、对应 LuCI 视图；旧修订不得覆盖新草稿 |
| HTTP(S) 站点、TCP/UDP、监听 | `internal/nginx`、`internal/deploy` | 用真实流量检查路由、失败回滚，不能只看 `nginx -t` |
| PEM、DNS-01 签发和续期 | `internal/cert`、`internal/acme`、`cmd/nginx-webui-dns` | 调度、有效链、换证、旧 TXT 保留，以及 RPC 不回显密钥 |
| RPC、权限、页面 | `internal/api`、`openwrt/nginx-webui/files`、`openwrt/luci-app-nginx-webui` | rpcd 的读写 ACL、中文 `.po`、真实 LuCI 的读写两种身份 |
| 构建与发布 | 两个 `openwrt/*/Makefile`、`tests/openwrt/package.sh`、`.github/workflows/release.yml` | 两包的 `PKG_VERSION`、`PKG_RELEASE` 与发版 tag 一致 |

## 不可越过的边界

- 只管理 procd 的 `nginx-webui-proxy` / `proxy`。不改系统 `nginx`、uhttpd/LuCI、防火墙；不通过探测或暂时占用业务端口做校验。保存草稿、应用、停用是三个不同操作。
- HTTP 上游按路径保存，Stream 上游按规则保存；不要引入未校验的 Nginx 指令、任意文件路径或 shell 命令。
- `/etc/nginx-webui/` 是私有持久状态；`/var/run/nginx-webui/` 是运行状态。不得提交或上传前者、证书私钥、DNS 凭据、会话、备份或私有测试环境。日志、RPC 响应、进程参数和截图也不能包含这些数据。
- 改变接口时同步所有调用者、ACL、中文标签和相关文档。证书签发、DNS 清理、材料部署应分别报告，不能用进程退出码替代业务成功证据。

## 提交前

对改动的 Go 包运行 `go test -race` 并检查调用方；对渲染和部署改动补真实 Nginx 验证。OpenWrt、procd、LuCI、ACME 验收各有独立前提，详见开发指南。不要对生产路由器或用户 DNS 区域运行测试。发布提交只含源码与公开文档；IPK 和校验和通过 GitHub Releases 分发。不要移动已经公开的版本标签。
