# Changelog

本文件记录项目的所有重要变更。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。发布流程见 README 的「版本与发布」章节。

## [Unreleased]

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