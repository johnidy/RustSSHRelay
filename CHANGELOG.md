# Changelog

本文件记录项目的所有重要变更。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。发布流程见 README 的「版本与发布」章节。

## [Unreleased]

### Added

- 独立 WSS 套件（与原 TCP 版可同机并行部署）：新增 `sshrelay-wss-server`（默认 `:443`）与 `sshrelay-wss-agent`，配套独立配置目录 `/etc/sshrelay-wss/`、独立 systemd 单元（`deploy/sshrelay-wss-{server,agent}.service`）与独立环境模板（`deploy/token-wss.env.example`）；原 `sshrelay-server` / `sshrelay-agent`（`:7000` 裸 TCP）保持原样不受影响。
- 可插拔控制/工作传输层（`src/transport.rs`）：支持原生 `wss://`（`--tls-cert/--tls-key` 配合 `deploy/gen-ip-cert.sh` 一键生成无域名私有 CA + SAN IP 证书，systemd 通过 `LoadCredential` + `AmbientCapabilities=CAP_NET_BIND_SERVICE` 安全监听 443）与明文 `ws://`（供 Nginx/Caddy 反代，非 `--ws-path` 返回 404）。
- HTTP `CONNECT` 代理穿透：`sshrelay-wss-agent` 支持 `--proxy` / `SSHRELAY_PROXY` 及自动读取 `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`（支持无认证与 Basic 认证、凭据日志脱敏、由代理端执行远端 DNS 解析）和 `--ca-cert` / `--no-proxy`。
- WebSocket 字节流保活与半关闭保真：周期性 WS 协议层 Ping（默认 30s，`--ws-ping-interval` 可配）防代理/CDN 空闲断连，并以 0 字节 Binary 帧完整保留 TCP 半关闭语义。
- 测试与文档：新增 4 个传输层单测与 4 个端到端集成测试，同步更新设计文档至 v1.3 与 README。

## [0.1.0] - 2026-12-12

### Added

- SSH 中继核心：`sshrelay-server`（VPS）+ `sshrelay-agent`（A 机），B 端用标准 ssh 客户端经 VPS 直达 A 的 sshd；SSH 端到端加密与 host key 校验语义不变，VPS 只转发密文。
- 多 A 注册与静态端口路由：`--route <[绑定地址:]端口>=<name>` 可重复；visitor 端口范围默认 12000–12100（`--visitor-ports` 可调，启动校验）。
- 安全：token 鉴权（`SSHRELAY_TOKEN` env 注入）、同名顶替（generation 防误清理）、跨机 work 归属校验、name 字符集校验。
- 可靠性：心跳保活（30s Ping / 90s 判死）、指数退避自动重连（1s→30s + 抖动，存活 >60s 复位）、握手/配对/心跳三重超时、存量会话与 control 连接解耦、故障按 name 隔离。
- 版本可见性：`--version` 与启动日志均显示版本号（单一来源 `Cargo.toml`）。
- 测试：5 个协议单元测试 + 10 个进程内集成测试（多 A 路由、并发、1MiB 大流量、重连、跨机拒绝、端口范围校验等）；本机真实 sshd 端到端冒烟通过。
- 部署物料：systemd 单元（含安全加固）、`token.env.example`、README 部署/扩容/B 端（Windows/macOS）指南。
- 设计文档：需求 / 总体方案 / 详细设计（v1.2）。