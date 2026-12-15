# RustSSHRelay 总体方案设计

| 项目   | 内容                                                       |
| ---- | -------------------------------------------------------- |
| 版本   | v1.3                                                     |
| 日期   | 2026-12-15                                               |
| 状态   | 已实现                                                      |
| 变更   | v1.3：新增 `wss://`（WebSocket over TLS，支持无域名 IP SAN 自签证书）+ `HTTPS_PROXY`（HTTP `CONNECT`）传输层（§3.5）；v1.2：visitor 端口范围默认 12000–12100；v1.1：多 A 注册与端口路由（§3.4） |
| 关联文档 | [需求文档](01-requirements.md)、[详细设计](03-detailed-design.md) |

## 1. 需求回顾

多台 A（Ubuntu，各自 NAT 后）与多台 B（Windows/macOS，NAT 后）均无公网 IP，VPS（Ubuntu）有公网 IP。要求 B 用**标准 ssh 客户端、零额外软件** SSH 到**指定的任意一台 A**；SSH 端到端加密语义不变；断线自动恢复；多 A 注册与路由、多 B 并发、故障隔离（详见需求文档 FR-01~FR-13）。

## 2. 方案选型

| 方案                         | B 端要求                                                                               | A 端要求                                  | VPS 端要求               | 优点                                       | 缺点                                            |
| -------------------------- | ----------------------------------------------------------------------------------- | -------------------------------------- | --------------------- | ---------------------------------------- | --------------------------------------------- |
| OpenSSH `ssh -R` + autossh | 若 `-R` 默认绑 VPS 回环：B 需先有 **VPS 账号**做 ProxyJump；若开 `GatewayPorts`：B 直连但需改 VPS sshd 配置 | ssh 客户端 + 到 VPS 的密钥 + autossh（每台 A 一套） | 系统 sshd（改配置）          | 零代码                                      | B 可能要 VPS 账号；多 A 时隧道密钥/端口管理分散；sshd 配置侵入；可观测性差 |
| frp（frps/frpc）             | 标准 ssh                                                                              | frpc                                   | frps                  | 成熟稳定、功能全、多代理路由                           | 引入外部重型依赖，与仓库"Rust 自研"定位不符；功能远超需求              |
| WireGuard / Tailscale      | **需装 VPN 客户端**                                                                      | 需装客户端                                  | 需装客户端/ DERP           | 网络层打通后体验最好                               | 违反"B 零额外软件"硬约束；改变整网拓扑                         |
| **自研 Rust 中继（选定）**         | 标准 ssh，无需 VPS 账号，按端口选 A                                                             | 单个 agent 二进制（每台 A 一份，name 区分）          | 单个 server 二进制 + 静态路由表 | 完全契合仓库定位；代码量小、依赖面小、行为可控；token 统一鉴权；结构化日志 | 需自行实现与测试（本文档覆盖）                               |

**结论**：采用 frp-lite 思路自研——**control 连接 + 按需 work 连接**模型，内置**多 A 注册与静态端口路由**。不引入 yamux 等多路复用库：每个 SSH 会话由 agent 按需外拨一条 work TCP 连接，实现简单、NAT 行为与 control 连接一致（纯出方向），并发能力对 SSH 场景完全够用。

## 3. 系统架构

### 3.1 部署视图

```
 地区 B（NAT 后）                    公网 VPS (Ubuntu)                 地区 A（NAT 后，多台）
┌──────────────────┐         ┌──────────────────────────┐        ┌─────────────────────────┐
│ B1: Windows ssh  │──┐      │ sshrelay-server           │        │ A1: agent name=home-a   │
│ B2: macOS ssh    │──┼12000▶│  ├ visitor :12000→home-a  │◀─7000──│     （主动外连，穿透NAT）│
│ B3: ...          │──┼12001▶│  ├ visitor :12001→office-a│◀─7000──│ A2: agent name=office-a │
└──────────────────┘  │      │  ├ visitor :12002→a3 ...  │◀─7000──│ A3: agent name=a3  ...  │
                      └─────▶│  └ control :7000（共用）   │        │   各自 ▼                │
                             │  按路由配对后透明字节转发   │        │   sshd 127.0.0.1:22     │
                             └──────────────────────────┘        └─────────────────────────┘
```

- B → VPS:<路由端口>：标准 SSH 连接，**端口即目标 A**（B 视角等价于直连该 A 的 sshd）；visitor 端口默认限于 **12000–12100** 范围（见 §3.4）。
- 每台 A → VPS:7000：1 条 control 长连接（framed 控制协议，Login 携带 name）+ 每会话 1 条 work 连接（握手后裸流）。
- **所有连接均由 NAT 后一侧主动发起**，VPS 无需主动连 A/B，天然穿透 NAT；多台 A 可在同一 NAT 后。

### 3.2 组件职责

| 组件                     | 职责                                                                                                       | 不负责                     |
| ---------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------- |
| `sshrelay-server`（VPS） | control + 多 visitor 端口监听；agent 按 name+token 鉴权注册（同名顶替）；按路由表将 visitor↔work 配对（含 name 归属校验）；字节转发；心跳应答；超时清理 | 解析 SSH 协议、认证 B、加密解密     |
| `sshrelay-agent`（每台 A） | 以自身 name 外连注册；心跳；按 `NewWork` 指令拨本地 sshd 并建立 work 连接；字节转发；断线重连                                            | 监听任何端口（纯出方向）；感知其他 agent |
| A 的 sshd               | SSH 握手、认证 B、加密会话                                                                                         | —（系统组件，不改动）             |
| B 的 ssh 客户端            | 标准 SSH 客户端行为，校验目标 A 的 host key                                                                           | —（零改动）                  |

### 3.3 信任边界

```
不可信网络 ──▶ [VPS 转发面：只见 SSH 密文] ──▶ 不可信网络
信任锚点：① token（agent 准入，v1 全 A 共享）  ② SSH 自身认证与 host key（B ↔ A 端到端）
```

VPS 被攻破的最坏影响是**拒绝服务**（断开隧道），无法窃听会话内容、无法冒充 A（host key 校验会暴露）、无法冒充 agent（token）。共享 token 意味着"持有 token 的 A 彼此信任"，见 §7 威胁模型与 v2 演进。

### 3.4 路由设计（多 A）

**硬约束推导**：B 端零额外软件 ⇒ 路由信息只能编码在 B 发起连接的"目的地"中。SSH 无 SNI；解析/改写 SSH 用户名会破坏端到端透明性。因此**唯一透明手段是目的端口**：

- **选定：server 侧静态端口路由表**。启动参数 `--route <[绑定地址:]端口>=<name>`（可重复，至少一条），如 `--route 12000=home-a --route 12001=office-a`。每个路由绑定一个独立 visitor listener；visitor 到达即确定目标 name。
- 允许**多条路由指向同一 name**（如公网/内网不同入口）；绑定地址端口冲突在启动时报错退出。
- **visitor 端口范围**：默认 `12000–12100`（含端点，共 101 个），`--visitor-ports <MIN-MAX>` 可调；路由端口越界启动报错（**端口 0 为测试豁免**，绑临时端口）。收益：防火墙/安全组按范围一次放行，扩容在范围内选空闲端口即可，无需变更防火墙。
- name 字符集 `[A-Za-z0-9._-]`、长度 1~64，启动时与 Login 时双重校验。
- 备选方案对比：
  - 单端口 + ProxyJump：B 需 VPS 账号，违反零账号/零配置目标，弃。
  - 单端口 + 用户名前缀路由：需解析 SSH 协议或约定改写用户名，破坏透明性与 E2E 语义，弃。
  - agent 动态申请端口（frp 式）：需端口池/冲突/权限管理，复杂度不匹配 v1 规模，留 v2。
- **路由变更需重启 server**：所有 control 连接短暂中断，各 agent 指数退避自动重连（秒级恢复）；已建立的 SSH 会话随进程重启断开（SSH 本身无会话迁移）。

### 3.5 传输层扩展与双套件并行部署（`wss://` + `HTTPS_PROXY`，无域名兼容）

当部分 A 机位于仅放行网页流量的受限内网（封锁 7000 端口、对 443 做 TLS/HTTP 协议检测、或强制经 HTTP 代理出网）时，新增独立二进制 **`sshrelay-wss-server` + `sshrelay-wss-agent`**，可与已部署的经典 TCP 版 **`sshrelay-server`（:7000）在同一台 VPS 上并行运行、完全隔离**，且 **B 端依然零额外软件**：

- **零冲突双套件隔离**：
  - 经典 TCP 套件：`/usr/local/bin/sshrelay-{server,agent}`、`/etc/sshrelay/token.env`、`sshrelay-{server,agent}.service`、控制端口 `:7000`、路由如 `12000` / `12001`。
  - 新增 WSS 套件：`/usr/local/bin/sshrelay-wss-{server,agent}`、`/etc/sshrelay-wss/`（`token.env` + `server.pem` / `server.key` / `ca.pem`）、`sshrelay-wss-{server,agent}.service`、控制端口 `:443`、路由在已放行范围 `12000–12100` 内错开分配（如 `12050+`）。
- **传输层正交抽象（`src/transport.rs`）**：将连接抽象为统一的 `RelayStream`（实现 `AsyncRead + AsyncWrite`），两套二进制共用 `proto` / `server` / `agent` 核心库。
- **VPS 侧两种 TLS 形态**：
  1. **内建原生 TLS 直出 `wss://`（无域名场景首选）**：`sshrelay-wss-server` 绑定 `0.0.0.0:443`，加载 `deploy/gen-ip-cert.sh` 生成的私有 CA + 带 `SAN = IP:<VPS_IP>` 的服务端证书（无需域名、无需装 Nginx/Caddy）；A 端通过 `--ca-cert /etc/sshrelay-wss/ca.pem` 校验证书签名与 IP SAN（RFC 6066，裸 IP 连接不发无效 SNI）。
  2. **明文 `ws://` + Nginx/Caddy 反代（共用 443 场景）**：`sshrelay-wss-server` 监听 `127.0.0.1:7443`（不传 `--tls-*`），由反代在 443 终结 TLS 并将特定 `--ws-path` 转发给 server；非指定路径返回 `404 Not Found`。
- **A 端代理与保活**：
  - 按 `--proxy` / `SSHRELAY_PROXY` → `HTTPS_PROXY`/`HTTP_PROXY`（受 `NO_PROXY` 与 `--no-proxy` 控制）自动决定是否走 HTTP `CONNECT` 隧道（支持无认证与 Basic 认证），且将目标主机原样发给代理做远端 DNS 解析。
  - WS 适配器默认每 30s 发 WS 协议层 `Ping` 帧（对 SSH 密文完全透明），防止 Nginx/CDN/企业代理空闲超时掐断空闲 SSH work 连接；使用 0 字节 `Binary` 帧传递半关闭（half-close）信号，完整保留 TCP 语义。

## 4. 关键流程

### 4.1 agent 注册（每 name 独立）

```
agent(name=home-a)                     server
  │── TCP connect :7000 ──────────────▶│
  │── Login{name,token} ──────────────▶│ 校验 token 与 name 合法性
  │◀───────────────── LoginOk ─────────│ agents[name] 注册（仅顶替同名旧连接）
  │── Ping ───────────────────────────▶│
  │◀───────────────── Pong ────────────│  （每 30s 循环）
```

### 4.2 SSH 会话建立（核心时序，含路由）

```
B(ssh客户端)            server                      agent(home-a)        A1:sshd
   │── connect :12000 ───▶│ 路由表: 12000→home-a       │                     │
   │                      │ agents[home-a] 不在线?     │                     │
   │                      │   → 立即关闭               │                     │
   │                      │ 分配 session_id（全局递增） │                     │
   │                      │ pending[sid]={name,stream} │                     │
   │                      │── NewWork{sid} ───────────▶│                     │
   │                      │                            │── connect ─────────▶│ ①先拨本地
   │                      │◀── TCP connect :7000 ──────│                     │
   │                      │◀── Work{name,token,sid} ───│                     │
   │                      │ 校验 name==pending[sid].name│                    │
   │                      │ pending.remove(sid)        │                     │
   │                      │── WorkOk ─────────────────▶│                     │
   │◀═════════════════════╪═══ 裸字节双向转发 ══════════╪════════════════════▶│
   │        SSH 握手/认证/加密全部在 B ↔ A1:sshd 之间端到端进行，server 只 splice │
```

### 4.3 心跳与判活

- 每个 agent 每 30s 在各自 control 连接发 `Ping`，server 回 `Pong`。
- 双方对 control 连接设 **90s 读超时**：静默断链（NAT 表项过期、对端掉电）最迟 90s 被发现，仅清理该 name 的注册。
- work 连接不设应用层心跳——SSH 自身有 `ServerAliveInterval` 等机制，且 TCP 断开即会话结束，语义正确。
- **已建立会话独立于 control 连接**：control 断开/顶替不影响正在 splice 的 work↔visitor 管道，存量 SSH 会话不中断。

### 4.4 agent 断线重连

```
连接断开/超时 → 指数退避 sleep（1s,2s,4s,...,30s 封顶，×(1+U(0,0.5)) 抖动）
             → 重新 DNS 解析 → connect → Login{name,token} → 恢复服务
若上一次连接存活 >60s，退避复位为 1s（避免长期稳定后偶发断线还要等 30s）
```

### 4.5 顶替与清理（防竞态）

- 每次登录分配全局递增 **generation**；新登录仅将**同 name** 的旧 handle 标记 shutdown 并替换，不同 name 互不影响。
- 旧连接退出时的清理动作**仅当该 name 当前 generation 仍是自己**才生效，防止"旧连接迟到清理"误删同名新 agent。
- visitor 配对与 10s 超时清理竞争同一 `pending.remove(sid)`：Mutex 串行化，先到者得，后到者 no-op。
- 跨 name 的 Work 请求：**先按 sid 查 pending 并比对 name，不匹配则拒绝且不移除**，原会话仍可被合法 agent 配对。

## 5. 通信协议概要

- **帧格式**：`[u32 大端长度][JSON 载荷]`，长度上限 64KiB；仅用于 control 连接与 work 连接握手阶段。
- **消息集**（serde tagged enum，`type` 字段 snake_case）：

| 消息                       | 方向           | 载荷                          | 用途                                |
| ------------------------ | ------------ | --------------------------- | --------------------------------- |
| `login`                  | agent→server | **name**, token             | 按 name 注册                         |
| `login_ok` / `login_err` | server→agent | reason(err)                 | 注册结果                              |
| `new_work`               | server→agent | session_id                  | 通知有新 visitor（发给路由对应 name 的 agent） |
| `work`                   | agent→server | **name**, token, session_id | work 连接握手（name 用于归属校验）            |
| `work_ok` / `work_err`   | server→agent | reason(err)                 | 配对结果                              |
| `ping` / `pong`          | 双向           | —                           | 心跳                                |

- work 连接收到 `work_ok` 后**切换为裸字节流**，与 visitor 拼接；control 连接终身 framed。
- 详细字段、状态机与错误处理见详细设计 §1。

## 6. 并发与状态模型

- **运行时**：tokio 多线程 runtime；每连接一个 task，会话转发用 `tokio::io::copy_bidirectional`。
- **监听模型**：control + N 个路由 listener，**每个 listener 一个专职 accept task**（`JoinSet` 管理），避免 select! 分支数随路由数变化的问题；accept 瞬时错误记日志继续。
- **control 连接读写分离**：读 loop task + 专职写 task（mpsc 通道），避免心跳应答与 `new_work` 推送并发写交错。
- **共享状态**（`Arc<State>`，tokio `Mutex` 短临界区）：
  - `agents: Mutex<HashMap<name, (generation, AgentHandle)>>` —— 全部在线 agent 的发送通道与 shutdown 信号；
  - `pending: Mutex<HashMap<session_id, PendingVisitor{name, stream}>>` —— 等待配对的 visitor（记录归属 name）；
  - `next_session / generation: AtomicU64` —— 无锁递增。
- agent 侧无共享状态：读 loop 收到 `new_work` 即 spawn 独立 work task，互不阻塞。

## 7. 安全设计（威胁模型）

| 威胁                               | 对策                                                                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| 恶意者冒充 agent 接入，劫持 B 的会话          | token 鉴权（`SSHRELAY_TOKEN`，建议 `openssl rand -hex 32`）；token 错误立即拒绝并记 warn                                                  |
| 持 token 的某台 A 冒充**其他 name** 注册   | v1 共享 token 下无法在准入层阻止（信任模型：token 持有者互信）；但冒充者 sshd 的 **host key 与真 A 不符，B 端立即告警**，且 SSH 内容仍端到端加密；v2 支持按 name 配发独立 token 根治 |
| 持 token 的 A 猜测 session_id 跨机劫持会话 | `Work` 携带 name，server 校验与 pending 会话路由 name 一致，不一致拒绝且不动 pending（FR-13）                                                    |
| VPS 窃听会话内容                       | SSH 端到端加密，中继只见密文；B 校验 A 的 host key，VPS 无法中间人                                                                              |
| 恶意 visitor 扫描/爆破各路由端口            | 等同 SSH 直接暴露面：由各 A 的 sshd 认证兜底；建议密钥登录 + fail2ban（文档给出）                                                                     |
| token 泄漏（仓库/命令行/history）         | token 只放 env 文件（chmod 600）；CLI 支持 env 注入；`.gitignore` 排除 env 文件；文档明示不进仓库                                                  |
| 资源耗尽（半开连接堆积）                     | 握手 10s / 配对 10s / 心跳 90s 三重超时；路由无在线 agent 时 visitor 立即关闭                                                                  |
| server 进程被入侵后横向移动                | systemd 加固：DynamicUser、NoNewPrivileges、ProtectSystem=strict、ProtectHome、PrivateTmp                                        |

## 8. 可靠性设计

| 机制                              | 参数                    | 覆盖故障                         |
| ------------------------------- | --------------------- | ---------------------------- |
| 握手超时                            | 10s                   | 连上不发数据的僵尸连接                  |
| 配对超时                            | 10s                   | agent 收到 new_work 后失联/本地拨号失败 |
| 心跳 + 读超时                        | 30s / 90s             | NAT 表项过期、对端掉电等静默断链           |
| agent 指数退避重连                    | 1s→30s + 抖动，存活>60s 复位 | VPS 重启、网络闪断                  |
| 按 name 隔离的注册表 + generation 防误清理 | —                     | 单台 A 快速重启的新旧竞态；故障不扩散到他机      |
| 存量会话与 control 解耦                | —                     | control 顶替/重连不中断已建立 SSH 会话   |
| systemd Restart=always          | RestartSec=3          | 进程崩溃                         |
| accept 错误容忍                     | 记日志继续                 | EMFILE 等瞬时资源错误不杀死 server     |

## 9. 工程结构

```
RustSSHRelay/
├── Cargo.toml                  # 单 crate：rustsshrelay，MIT，edition 2021
├── src/
│   ├── lib.rs                  # pub mod proto / server / agent / transport
│   ├── proto.rs                # Message + framed 读写 + name 校验 + 单元测试
│   ├── transport.rs            # TCP/WS/WSS/HTTP CONNECT 代理 + WsByteStream + 单元测试
│   ├── server.rs               # bind/serve（多路由）、登录、配对、转发、清理
│   ├── agent.rs                # 重连循环、心跳、work 处理
│   └── bin/
│       ├── sshrelay-server.rs      # 经典 TCP 服务端 CLI（:7000）
│       ├── sshrelay-agent.rs       # 经典 TCP 代理端 CLI
│       ├── sshrelay-wss-server.rs  # 独立 WSS 服务端 CLI（默认 :443，支持原生 TLS/反代明文 WS）
│       └── sshrelay-wss-agent.rs   # 独立 WSS 代理端 CLI（ws:// / wss:// + HTTP CONNECT 代理）
├── tests/relay.rs              # 进程内集成测试（TCP + WS + 原生 WSS IP SAN + HTTP CONNECT 代理）
├── deploy/
│   ├── gen-ip-cert.sh              # 无域名自签 Root CA + SAN IP 证书生成脚本
│   ├── sshrelay-server.service     # 经典 TCP 服务端 systemd 单元
│   ├── sshrelay-agent.service      # 经典 TCP 代理端 systemd 单元
│   ├── token.env.example           # 经典 TCP 配置模板（/etc/sshrelay/token.env）
│   ├── sshrelay-wss-server.service # 独立 WSS 服务端 systemd 单元（与 TCP 版并行）
│   ├── sshrelay-wss-agent.service  # 独立 WSS 代理端 systemd 单元
│   └── token-wss.env.example       # 独立 WSS 配置模板（/etc/sshrelay-wss/token.env）
├── docs/                       # 本文档目录
└── README.md                   # 架构图、快速开始、部署（含 WSS/代理）、安全说明
```

模块依赖：`bin → {server, agent} → {proto, transport}`；`server` 与 `agent` 互不依赖，可独立测试。

## 10. 技术选型

| crate                                                    | 用途                                      | 选择理由                          |
| -------------------------------------------------------- | --------------------------------------- | ----------------------------- |
| tokio（rt-multi-thread, net, io-util, time, sync, macros） | 异步运行时、TCP、copy_bidirectional、超时、JoinSet | Rust 异步事实标准                   |
| tokio-tungstenite + futures-util + bytes                 | WebSocket 握手与 `WsByteStream` 零拷贝字节流适配   | 轻量异步 WS 栈，不引入 hyper/reqwest 全家桶 |
| tokio-rustls + rustls（ring）+ rustls-pki-types + rustls-native-certs + webpki-roots | TLS 1.2/1.3 服务端与客户端（原生 SAN IP 校验 + 系统/内置/自定义 CA） | 纯 Rust 栈无 OpenSSL 依赖，跨平台构建轻便 |
| url + base64 + percent-encoding                          | 解析 `ws://`/`wss://` 与代理 URL、Basic 鉴权编码  | 精准处理 IPv6 括号与密码 URL 编码        |
| serde + serde_json                                       | 控制消息序列化                                 | 成熟；JSON 便于抓包调试，控制面流量极小无需二进制编码 |
| clap（derive, env）                                        | CLI + 环境变量（--route 可重复、--name env 注入）   | 事实标准；env 特性满足 token 注入        |
| anyhow / thiserror                                       | 运行时错误 / 协议层类型化错误                        | 惯用组合                          |
| tracing + tracing-subscriber（env-filter）                 | 结构化日志、RUST_LOG                          | 惯用组合                          |
| rand                                                     | 重连抖动                                    | 避免惊群式同步重试                     |
| rcgen（dev-only）                                          | 集成测试期动态生成 CA 与 IP SAN 证书                | 测试私钥不进仓库                      |

**不引入** yamux/多路复用库（work-conn 模型已覆盖需求且保证存量会话与 control 解耦）、reqwest/hyper（HTTP `CONNECT` 握手仅 ~80 行可控代码）、openssl（避免系统动态库依赖）、uuid、toml。

## 11. 可扩展性（v2 展望，v1 不实现）

- **按 name 独立 token**：server 配置 `name→token` 表，Login/Work 按 name 取 token 校验，消除共享 token 的群内冒充面。
- **动态路由**：agent 在 Login 中申请端口（frp 式），server 维护端口池与准入策略，免重启扩容；或提供管理接口热更新路由。
- **通用 TCP 转发**：转发面本就是字节管道，agent 增加 `--local` 多映射即可复用。
- **可观测性**：会话级字节计数已具备（copy_bidirectional 返回值），可按 name/路由导出 metrics。

## 12. 风险与缓解

| 风险                 | 影响              | 缓解                                               |
| ------------------ | --------------- | ------------------------------------------------ |
| VPS 带宽/延迟成为瓶颈      | SSH 交互卡顿        | 选低延迟 VPS；转发面零解析开销；文档说明流量路径                       |
| A 侧出网限制 7000 端口 / 强制 HTTP 代理 | 无法注册            | 并行部署独立 `sshrelay-wss-server`（:443 原生 `wss://`，无域名用 `deploy/gen-ip-cert.sh` 自签 IP 证书）与 `sshrelay-wss-agent`（配 `--ca-cert` 与 `HTTPS_PROXY`），不影响原 `sshrelay-server` |
| 路由端口被扫描爆破          | 对应 A 的 sshd 承压  | 密钥登录 + fail2ban（可覆盖 12000–12100 整段）；不常用 A 的路由可绑内网地址             |
| 共享 token 下某台 A 被入侵 | 可冒充他名注册（DoS/钓鱼） | host key 校验使冒充可被 B 发现；入侵响应=全群换 token；v2 独立 token |
| 路由变更需重启 server     | 全部隧道秒级中断        | agent 自动重连；文档建议低峰期操作；v2 热更新                      |
| name/端口规划混乱        | 路由错配            | name 字符集校验 + 启动时端口冲突/越界检查；文档给出规划表模板                 |
