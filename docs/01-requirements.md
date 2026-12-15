# RustSSHRelay 需求文档

| 项目   | 内容                                                         |
| ---- | ---------------------------------------------------------- |
| 版本   | v1.3                                                       |
| 日期   | 2026-12-15                                                 |
| 状态   | 已实现                                                        |
| 变更   | v1.3：新增 `wss://`（WebSocket over TLS，支持无域名自签 IP 证书）与 `HTTPS_PROXY`（HTTP `CONNECT`）传输模式（FR-14/FR-15）；v1.2：visitor 端口范围默认 12000–12100（可配置、启动校验）；v1.1：多 A 注册与路由（FR-12/FR-13） |
| 关联文档 | [总体方案设计](02-architecture.md)、[详细设计](03-detailed-design.md) |

## 1. 背景

现有机器：

- **电脑 A（一台或多台）**：位于地区 A，Ubuntu，各自处于 NAT 之后，**无公网 IP**，各自运行 sshd（默认 127.0.0.1:22 可达）。
- **电脑 B**：位于地区 B，Windows / macOS，**可能多台**，同样处于 NAT 之后，无公网 IP。
- **VPS**：Ubuntu，**有公网 IP**，可被所有 A、B 主动访问。

目标：让 B 能够 SSH 登录到**指定的任意一台 A**。由于双方都在 NAT 后，无法直连，必须经 VPS 中继。

仓库定位（README）：**"Rust 实现的通过 VPS 中继 SSH"** —— 用 Rust 自研中继工具实现上述目标，而非仅给出 OpenSSH 配置说明。

## 2. 目标与非目标

### 2.1 目标（v1）

1. B 端**零额外软件**：使用系统自带标准 ssh 客户端（Windows 10+ / macOS 均内置 OpenSSH）即可连到 A。
2. A 端**主动外连** VPS 建立隧道，穿透 NAT，无需 A 侧路由器做任何端口映射。
3. **端到端 SSH 加密不被破坏**：SSH 握手、认证、加密发生在 B ↔ A 的 sshd 之间，VPS 只转发密文，无法窃听或中间人（B 照常校验 A 的 host key）。
4. 断线**自动重连**：网络抖动、VPS 重启、agent 重启后隧道自动恢复，无需人工干预。
5. 支持**多台 B 并发**会话。
6. 支持**多台 A 注册与路由**：每台 A 以唯一 name 注册，B 通过不同 visitor 端口精确路由到目标 A；各 A 的注册/断线/重连互不影响。
7. 部署简单：A 与 VPS 均为 Ubuntu，用 systemd 常驻；提供完整部署文档（含新增 A 机器与无域名 WSS 证书生成步骤）。
8. 适应**受限网页出网环境**：当 A 端防火墙仅放行 80/443 或强制经 HTTP 代理上网时，支持 `wss://`（WebSocket over TLS）+ `HTTPS_PROXY`（HTTP `CONNECT`）穿透，且不强依赖域名（支持裸 VPS IP 自签 SAN IP 证书）。

### 2.2 非目标（v1 明确不做）

- **每 agent 独立 token**：v1 全部 A 共享一个 token（同一运维者所有的机器群）；按 name 配发独立 token 留待 v2。
- **agent 动态申请端口 / 路由热更新**：路由表为 server 启动时静态配置，变更需重启 server（agent 自动重连，秒级恢复）。
- 任意 TCP/UDP 端口的通用代理产品化（转发面本身是通用 TCP，但 CLI/文档只面向 SSH 场景）。
- Web 管理面板、流量统计报表。
- 企业代理的 NTLM / Kerberos 认证与非 WebSocket HTTP 长轮询回退。
- P2P 打洞直连（xtcp 类能力）。
- Windows/macOS 版 agent 的服务化安装脚本（代码跨平台，v1 只交付 Linux 部署物料）。

## 3. 角色与使用场景

| 角色     | 描述                        | 操作                                                                   |
| ------ | ------------------------- | -------------------------------------------------------------------- |
| 运维者    | 拥有 VPS、全部 A、B 的管理员（即用户本人） | 在 VPS 部署 server 并配置路由表（端口→name）与 token；在每台 A 部署 agent（各自 name）；配置防火墙 |
| B 端使用者 | 地区 B 的 Windows/macOS 用户   | `ssh -p <目标A的路由端口> <A用户名>@<VPS_IP>`，其余与直连 SSH 完全一致                   |

**典型场景 1（日常）**：运维者一次性部署完成后，B 端用户日常打开 PowerShell / 终端，`ssh -p 12000 user@vps` 到家里 A1、`ssh -p 12001 user@vps` 到办公室 A2；期间某台 A 断网 10 分钟恢复后，B 端重新发起 ssh 即可连通，无需任何维护动作。

**典型场景 2（扩容）**：新增一台 A3：在 server 路由表加一行 `12002=a3` 并重启 server（其余 A 的 agent 自动重连），在 A3 部署 agent（name=a3）——新端口在已放行的 12000–12100 范围内，**无需变更防火墙**，B 端即可 `ssh -p 12002` 使用。

## 4. 功能需求

| 编号    | 需求                                                                                                      | 优先级 | 验收要点                                 |
| ----- | ------------------------------------------------------------------------------------------------------- | --- | ------------------------------------ |
| FR-01 | server 多端口监听：control 端口（默认 7000，供全部 A 接入）+ **每条路由一个 visitor 端口**（供 B 接入）；路由表 `端口→name` 可配置且至少一条；visitor 端口须落在端口范围（默认 **12000–12100**，`--visitor-ports` 可调）内，越界启动报错；绑定地址可配置 | P0  | 多条路由独立监听；端口 0 支持（测试豁免）；端口冲突/越界启动报错        |
| FR-02 | agent 注册与鉴权：agent 外连 control 端口，凭 **name + 预共享 token** 登录；token 错误或 name 非法拒绝并记日志                       | P0  | 错误 token / 非法 name 无法注册；正确者注册成功      |
| FR-03 | 会话配对转发：B 连入某路由的 visitor 端口后，server 通知**该路由对应 name 的 agent** 建立 work 连接，配对后双向透明转发字节流至该 A 的本地 sshd        | P0  | B 的 ssh 会话落到正确 A 的 sshd，交互正常         |
| FR-04 | 某路由对应 name 的 agent 不在线时，该路由的 visitor 连接立即关闭（不悬挂），不影响其他路由                                                | P0  | 连接被快速断开，ssh 客户端立刻报错而非卡死              |
| FR-05 | 心跳保活：每个 agent 每 30s 发 Ping，server 回 Pong；任一方 90s 读超时判死并清理该 agent 注册                                     | P0  | 静默断链（如 NAT 超时）能在 90s 内被发现            |
| FR-06 | agent 自动重连：指数退避 1s→30s 封顶 + 随机抖动；连接稳定存活 >60s 后退避复位                                                      | P0  | 杀掉 server/断网后 agent 持续重试并自动恢复        |
| FR-07 | 多会话并发：多个 B（或同一 B 多个终端）同时建立 SSH 会话互不干扰，可跨不同 A                                                            | P0  | ≥8 并发会话（含跨 A）集成测试通过                  |
| FR-08 | **同名**重复登录顶替：同一 name 的新控制连接登录成功后，旧连接被服务端主动关闭；**不同 name 互不影响**                                           | P1  | 旧连接不会残留导致新连接被误清理；他名 agent 不被误踢       |
| FR-09 | CLI 配置：参数 + 环境变量双通道；token 支持 `SSHRELAY_TOKEN` 环境变量注入（避免进 shell 历史与 ps）                                  | P0  | `--help` 完整；env 方式可用                 |
| FR-10 | 结构化日志：tracing 输出，`RUST_LOG` 可调级别；关键事件（登录、断开、重连、会话建立/结束、鉴权失败）必记，且**携带 agent name / 路由端口**便于多机排障          | P1  | 默认 info 级别可观测全部关键事件                  |
| FR-11 | 会话配对超时：visitor 挂起等待 work 连接最长 10s，超时关闭并清理                                                               | P0  | agent 失联时 visitor 不泄漏                |
| FR-12 | 多台 A 注册与路由：server 维护 `name→agent` 注册表与静态路由表；多个 agent 同时在线，visitor 按端口精确路由；已建立会话不依赖 control 连接存续         | P0  | 双 agent 双路由集成测试：各端口落到各自 A；一台掉线不影响另一台 |
| FR-13 | work 连接归属校验：`Work` 消息携带 name，server 校验其与 pending 会话的路由 name 一致；不一致拒绝且**不破坏原 pending 会话**                | P0  | 跨 name 的 work 被拒后，合法 agent 仍能完成配对    |
| FR-14 | 独立 WSS 套件与共存部署：新增独立二进制 `sshrelay-wss-server`（默认 0.0.0.0:443，支持原生 `--tls-cert/--tls-key` 直出 `wss://` 或明文 `ws://` 供反代，校验 `--ws-path` 不匹配返回 404）与 `sshrelay-wss-agent`（支持 `wss://`/`ws://` 与 `--ca-cert`，兼容无域名裸 VPS IP 的 SAN IP 自签证书，带 WS 协议层 Ping 保活）；配独立配置目录 `/etc/sshrelay-wss/` 与独立 systemd 单元，可与原 TCP 版 `sshrelay-server`（:7000）在同一 VPS 并行部署、互不干扰 | P0  | 自签 IP 证书 `wss://` 校验通过，未授信证书被拒；错误路径返回 404；WS 下半关闭与 1MiB 流量正常；双套件并行无端口/路径冲突 |
| FR-15 | HTTP `CONNECT` 代理穿透：`sshrelay-wss-agent` 支持 `--proxy` / `SSHRELAY_PROXY` 及自动读取 `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`（支持无认证与 Basic 认证，日志严格脱敏）；走代理时将目标主机名/IP 透传给代理避免内网无公网 DNS 问题 | P0  | 无认证与 Basic 认证代理下全链路打通；`407`/`403` 明确报错且进入重连退避；`NO_PROXY` 正确绕过 |

## 5. 非功能需求

| 类别   | 需求                                                                                                                                                                                             |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 安全   | token 为中继准入凭证（v1 全 A 共享），只存于 env 文件（chmod 600）不进仓库；name 字符集/长度受校验；work 归属校验防跨 A 劫持会话；SSH 端到端加密与 host key 校验语义不变（冒充注册会因 host key 不符被 B 发现）；server 以最小权限运行（systemd 加固）；visitor 端口安全性等同 SSH 本身暴露面 |
| 性能   | 转发面为纯字节 splice，无逐包解析；单会话吞吐接近裸 TCP 中继上限；每会话内存为 KiB 级固定缓冲；千级并发会话内存占用在数十 MB 量级；control 连接数 = A 机器数，开销可忽略                                                                                          |
| 可靠性  | 任一 A/VPS 进程重启、网络闪断后自动恢复且**故障隔离**（一台 A 的问题不影响其他 A）；systemd `Restart=always` 兜底进程崩溃；无单点状态残留（pending 会话有超时清理）                                                                                     |
| 可维护性 | 单 crate 双二进制；协议、server、agent 模块分离；协议层可独立单元测试；核心路径有进程内集成测试                                                                                                                                      |
| 可移植性 | 代码基于 tokio，跨 Linux/macOS/Windows 可编译；v1 部署物料面向 Ubuntu 22.04+                                                                                                                                   |

## 6. 约束与假设

1. 每台 A 可以**主动出网**访问 VPS 的控制端口（常规网络为 7000/tcp；受限网页网络可通过 443/tcp 直连或经 HTTP `CONNECT` 代理访问 `wss://`）。
2. 各 A 的 sshd 正常运行且监听 127.0.0.1:22（或可配置的其他本地地址）。
3. VPS 防火墙/云安全组放行控制端口（默认 7000/tcp 或 WSS 模式下的 443/tcp）与 **visitor 端口范围（默认 12000–12100，一次放行；新增路由无需变更）**。
4. B 端有标准 OpenSSH 客户端（Windows 10 1809+ / macOS 自带）。
5. 仅承载 TCP（SSH 即 TCP）；B 端认证由各 A 的 sshd 负责，中继不参与。
6. **name 在机器群内唯一**，字符集 `[A-Za-z0-9._-]`，长度 1~64；由运维者规划分配。
7. 路由表变更需重启 server；期间所有隧道短暂中断，agent 自动重连恢复。
8. 开发/构建环境需安装 Rust stable 工具链（rustup）。

## 7. 验收标准

1. `cargo test` 全绿：协议与传输层单元测试（9 个）+ 中继集成测试（14 个：涵盖 TCP 与 `ws://`/`wss://`、无域名 SAN IP 证书校验/拒绝、HTTP `CONNECT` 代理无认证/Basic/`407`/`403`、404 路径拦截、半关闭、多 A 路由、并发、1MiB 大流量、重连、同名顶替、端口范围校验）。
2. `cargo fmt --check`、`cargo clippy -- -D warnings` 通过。
3. 本地真实 SSH 冒烟：本机运行 server（路由 `12000=local`）+ agent（name=local，指向本机 sshd:22），`ssh -p 12000 <user>@127.0.0.1` 可达本机 sshd；`ssh-keyscan` 对比 12000 与 22 端口 host key 一致（证明端到端落到真实 sshd）。
4. 杀掉某台 agent 进程后重启，该隧道自动恢复，无需操作 server，其他 A 不受影响。
5. 按部署文档在真实 VPS/多台 A/B 环境走通：B 执行 `ssh -p <端口1> userA@VPS_IP` 与 `ssh -p <端口2> userA@VPS_IP` 登录后 `hostname` 分别为对应 A 机。

## 8. 术语表

| 术语           | 含义                                                            |
| ------------ | ------------------------------------------------------------- |
| server / 中继端 | 运行在 VPS 上的 `sshrelay-server`                                  |
| agent / 代理端  | 运行在某台 A 上的 `sshrelay-agent`                                   |
| name         | agent 的机器标识（机器群内唯一），注册与路由的键                                   |
| route / 路由表  | server 静态配置的 `visitor 端口 → name` 映射（可多条；端口限于配置范围，默认 12000–12100）                      |
| visitor      | B 端 ssh 客户端连入某路由 visitor 端口的连接                                |
| control 连接   | 某 agent ↔ server 7000 端口的长连接，走 framed 控制协议；每 agent 一条         |
| work 连接      | 每个 SSH 会话对应的一条 agent ↔ server 额外 TCP 连接，握手后为裸字节流              |
| session_id   | server 分配的会话编号（u64 全局递增），用于配对 visitor 与 work 连接               |
| 配对           | server 将 visitor 与携带相同 session_id 且 name 匹配的 work 连接拼接为透明字节管道 |
