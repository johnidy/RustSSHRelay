# RustSSHRelay 详细设计方案

| 项目   | 内容                                                              |
| ---- | --------------------------------------------------------------- |
| 版本   | v1.3                                                            |
| 日期   | 2026-12-15                                                      |
| 状态   | 已实现                                                             |
| 变更   | v1.3：新增传输层 `src/transport.rs`（`wss://`/`ws://`、HTTP `CONNECT` 代理、无域名 IP SAN 证书与半关闭/Ping 保活）；v1.2：visitor 端口范围默认 12000–12100；v1.1：多 A 注册与路由 |
| 关联文档 | [需求文档](01-requirements.md)、[总体方案设计](02-architecture.md)         |

## 1. 协议详细设计

### 1.1 帧格式

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
├───────────────────────────────────────────────────────────────┤
│                    length (u32, big-endian)                   │
├───────────────────────────────────────────────────────────────┤
│              JSON payload (length bytes, UTF-8)               │
└───────────────────────────────────────────────────────────────┘
```

- `length > 65536`（64KiB）：读取方立即返回 `TooLarge` 错误并关闭连接（防内存放大攻击）。
- JSON 解析失败 / 零长度帧：返回 `Json` 错误并关闭连接。
- 帧仅用于 **control 连接全程** 与 **work 连接握手阶段**；work 连接在 `work_ok` 之后为裸字节流。

### 1.2 消息定义

```rust
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Login    { name: String, token: String },
    LoginOk,
    LoginErr { reason: String },
    NewWork  { session_id: u64 },
    Work     { name: String, token: String, session_id: u64 },
    WorkOk,
    WorkErr  { reason: String },
    Ping,
    Pong,
}
```

JSON 示例：

```json
{"type":"login","name":"home-a","token":"9f2c…"}
{"type":"login_ok"}
{"type":"login_err","reason":"invalid token"}
{"type":"new_work","session_id":42}
{"type":"work","name":"home-a","token":"9f2c…","session_id":42}
{"type":"work_ok"}
{"type":"work_err","reason":"session belongs to another agent"}
{"type":"ping"}
{"type":"pong"}
```

`login_err.reason` 取值：`invalid token` / `invalid name`。
`work_err.reason` 取值：`invalid token` / `unknown or expired session` / `session belongs to another agent`。

### 1.3 连接状态机

**control 连接（server 视角，7000 端口首消息分流）：**

```
Accept ──10s内首帧──▶ Login{name,token}
                        ├─ token 错 ─▶ LoginErr(invalid token) ─▶ close
                        ├─ name 非法 ─▶ LoginErr(invalid name) ─▶ close
                        └─ 通过 ─▶ LoginOk ─▶ Registered（agents[name]，仅顶替同名旧连接）
Registered: 循环 { Ping→Pong; 其他消息→close; 90s读超时→close; shutdown→close }
退出时: 若 agents[name] 的 generation 仍为本次登录 → 移除该表项

Accept ──10s内首帧──▶ Work{name,token,sid}      （即 work 连接，复用 7000 端口）
                        ├─ token 错 ─▶ WorkErr(invalid token) ─▶ close
                        ├─ pending 无 sid ─▶ WorkErr(unknown or expired session) ─▶ close
                        ├─ pending[sid].name ≠ name ─▶ WorkErr(session belongs to another agent)
                        │                              ─▶ close（pending 保留，合法 agent 仍可配对）
                        └─ 匹配 ─▶ pending.remove(sid) ─▶ WorkOk ─▶ RawSplice（至任一方 EOF）
```

**agent 视角：** 外连 → 发 Login{name,token} → 等 LoginOk（10s 超时）→ 心跳/读循环；收到 NewWork 即 spawn work 任务（先拨本地 sshd，再外连发 Work{name,token,sid}，等 WorkOk 后 splice）。

### 1.4 编号与命名

- `session_id`：server `AtomicU64` 从 1 递增，**全局**（跨 name）唯一，进程生命周期内不重复（重启后复用无碍：旧 visitor 已随进程消失）。
- `generation`：server `AtomicU64` 全局递增，标识每次登录（跨 name 唯一），用于防误清理（§3.5）。
- `name` 校验函数 `proto::valid_name(s)`：非空、`s.len() <= 64`、字符集 `[A-Za-z0-9._-]`。server 启动校验路由 name、Login 时校验；agent CLI 启动时校验，非法直接报错退出。

### 1.5 常量表

| 常量                      | 值        | 说明                       |
| ----------------------- | -------- | ------------------------ |
| `MAX_FRAME_LEN`         | 65536    | 帧载荷上限                    |
| `HANDSHAKE_TIMEOUT`     | 10s      | 首帧 / LoginOk / WorkOk 等待 |
| `PAIR_TIMEOUT`          | 10s      | visitor 等待 work 配对       |
| `HEARTBEAT_INTERVAL`    | 30s      | agent Ping 周期            |
| `CONTROL_READ_TIMEOUT`  | 90s      | control 连接读超时（双方）        |
| `BACKOFF_INITIAL / MAX` | 1s / 30s | agent 重连退避               |
| `BACKOFF_RESET_AFTER`   | 60s      | 连接存活超过此值则退避复位            |
| `VISITOR_PORT_MIN/MAX`  | 12000 / 12100 | visitor 端口范围默认值（含端点），`--visitor-ports` 可调 |
| `NAME_MAX_LEN`          | 64       | name 长度上限                |

### 1.6 路由规则

- server CLI `--route <[绑定地址:]端口>=<name>`，可重复，**至少一条**；左侧含 `:` 按 SocketAddr 解析，否则按 u16 端口解析并绑 `0.0.0.0`。
- **端口范围**：路由端口须落在 `visitor_ports`（默认 `12000–12100`，含端点）内；越界 → 报错退出；**端口 0 豁免**（测试/开发用临时端口）。
- 启动时校验：name 合法；端口在范围内（0 豁免）；**绑定地址:端口不得重复**（重复 → 报错退出；端口 0 的路由豁免重复检测，各自绑独立临时端口）；允许多条路由指向同一 name。
- 路由表启动后不可变；变更需重启 server。

## 2. 数据结构

```rust
// ---- server.rs ----
pub struct Route {
    pub addr: SocketAddr,   // visitor 监听地址（端口 0 表示测试用临时端口）
    pub name: String,       // 目标 agent name
}

pub struct ServerConfig {
    pub control_addr: SocketAddr,   // 默认 0.0.0.0:7000
    pub token: String,
    pub routes: Vec<Route>,         // 至少一条
    pub visitor_ports: (u16, u16),  // 默认 (12000, 12100)，含端点；端口 0 的路由豁免
}

pub struct Server {
    control_listener: TcpListener,
    route_listeners: Vec<(String, TcpListener)>,   // (name, listener)
    state: Arc<State>,
}

struct State {
    token: String,
    next_session: AtomicU64,
    generation: AtomicU64,
    agents: Mutex<HashMap<String, (u64, AgentHandle)>>,   // name → (generation, handle)
    pending: Mutex<HashMap<u64, PendingVisitor>>,         // session_id → 等待配对的 visitor
}

struct PendingVisitor {
    name: String,        // 该会话归属的 agent name（来自路由表）
    stream: TcpStream,
}

struct AgentHandle {
    tx: mpsc::Sender<Message>,        // → 专职写 task（容量 64）
    shutdown: watch::Sender<bool>,    // 顶替/清理时广播退出
}

// ---- agent.rs ----
#[derive(Clone)]
pub struct AgentConfig {
    pub name: String,     // 本机标识，机器群内唯一
    pub server: String,   // "host:port"，每次重连重新 DNS 解析
    pub token: String,
    pub local: String,    // 默认 "127.0.0.1:22"
}

// ---- proto.rs ----
pub fn valid_name(s: &str) -> bool;   // §1.4 规则

#[derive(Debug, Error)]
pub enum ProtoError {
    Io(#[from] std::io::Error),
    TooLarge(u32),
    Json(#[from] serde_json::Error),
}
```

## 3. server 端设计

### 3.1 `Server::bind(cfg) -> Result<Server>` / `serve(self)`

- `bind`：
  1. 校验 routes 非空、各 name 合法、端口在 `visitor_ports` 范围内（端口 0 豁免）、绑定地址端口无重复（`HashSet` 检测）；
  2. 绑定 control `TcpListener` 与每条路由的 `TcpListener`（均支持端口 0）；
  3. 暴露 `control_addr()` 与 `route_addrs() -> Vec<(String, SocketAddr)>`（name + 实际绑定地址，测试用）。
- `serve`：创建 `tokio::task::JoinSet`，为 control 与每个路由 listener 各 spawn 一个 **accept loop task**：
  
  ```
  accept_loop(listener, state, kind):
    loop {
      match listener.accept().await {
        Ok((stream, peer)) => spawn 处理 task（kind=Control → handle_control_conn；
                                            kind=Visitor(name) → handle_visitor(stream, name, state)）,
        Err(e) => warn!(e, "accept failed"), continue,   // 瞬时 EMFILE 不致命
      }
    }
  ```
  
  `while let Some(res) = set.join_next().await`：task 异常返回记 error（accept loop 设计上永不返回）。
- 二进制入口：`bind → 记 info 全部监听地址与路由表 → serve().await`。测试入口：`bind → spawn(serve())`。

### 3.2 `handle_control_conn(stream, state)`

```
timeout(HANDSHAKE_TIMEOUT, read_msg(&mut stream)) 读首帧
  ├─ Login{name,token} → handle_login(stream, name, token, state)
  ├─ Work{name,token,session_id} → handle_work(stream, name, token, sid, state)
  └─ 其他/超时/错误 → 关闭（debug 日志）
```

注意：此阶段**不 split**，直接以 `&mut TcpStream` 读写；仅 login 分支进入读写分离。

### 3.3 `handle_login(stream, name, token, state)`

1. token 不符 → `LoginErr{reason:"invalid token"}`；name 非法 → `LoginErr{reason:"invalid name"}` → 返回（warn 日志含对端地址与 name，**不打印 token**）。
2. `stream.into_split()` → `(rd, wr)`。
3. 建 `mpsc::channel::<Message>(64)` 与 `watch::channel(false)`；spawn **写 task**：
   
   ```
   loop select! {
       _ = shutdown_rx.changed() => break,
       m = rx.recv() => match m { Some(m) => write_msg(&mut wr, &m) 失败则 break, None => break }
   }
   ```
4. 注册：`gen = generation.fetch_add(1)`；`state.agents.lock()` 内 `insert(name, (gen, AgentHandle{tx, shutdown}))`；若取出**同名**旧 handle：`old.shutdown.send(true)` 后 drop（旧写 task 随通道关闭退出，旧读 loop 被 watch 唤醒退出）。不同 name 的表项不动。**注册完成后才经写 task 发送 `LoginOk`**（先注册后应答：客户端收到 LoginOk 即可立刻发起 visitor，消除注册竞态）。
5. **读 loop**：
   
   ```
   loop select! {
       _ = shutdown_rx.changed() => break,
       r = timeout(CONTROL_READ_TIMEOUT, read_msg(&mut rd)) => match r {
           Ok(Ok(Ping))  => tx.send(Pong) 失败则 break,
           Ok(Ok(Pong))  => 忽略,
           Ok(Ok(_))     => debug unexpected, break,
           Ok(Err(e))    => debug 断开原因, break,
           Err(_)        => info 心跳超时, break,
       }
   }
   ```
6. 清理：`state.agents.lock()`，**仅当 `agents[name]` 存在且其 generation == 本次 gen** 时移除该表项（防误删同名新 agent）；drop tx/shutdown → 写 task 退出 → socket 关闭。

### 3.4 `handle_work(stream, name, token, sid, state)` 与 `handle_visitor(stream, route_name, state)`

**handle_work：**

1. token 不符 → `WorkErr{reason:"invalid token"}` → 关闭。
2. `pending.lock()`，**先查后删**：
   - `get(&sid)` 为 None → `WorkErr{reason:"unknown or expired session"}` → 关闭；
   - `Some(v)` 且 `v.name != name` → `WorkErr{reason:"session belongs to another agent"}` → 关闭，**pending 表项保留**（合法 agent 仍可配对，超时兜底仍在）；
   - `Some(v)` 且 name 匹配 → `remove(&sid)` 取出 visitor → drop 锁 → `write_msg(WorkOk)` → `copy_bidirectional(&mut stream, &mut visitor)`，结束后 debug 记录 name/sid/双向字节数；错误（reset 等）属正常会话结束，debug 级。

**handle_visitor（route_name 来自该 listener 的路由配置）：**

1. `state.agents.lock()` 取 `agents[route_name]` 的 `tx.clone()`；**该 name 无在线 agent → 直接 return（drop stream 即关闭）**，debug 日志含路由端口与 name。
2. `sid = next_session.fetch_add(1)`；`pending.lock().insert(sid, PendingVisitor{name: route_name, stream})`。
3. spawn 超时 task：`sleep(PAIR_TIMEOUT)` 后 `pending.lock().remove(&sid)`，若命中则 debug "pair timeout" 并 drop（已配对则 remove 为 None，no-op）。
4. `tx.send(NewWork{sid})` 失败（agent 刚掉线）→ `pending.lock().remove(&sid)`，关闭。

### 3.5 竞态分析

| 竞态                               | 结论                                                                   |
| -------------------------------- | -------------------------------------------------------------------- |
| 配对成功 vs 10s 超时清理                 | 双方都走 `pending.remove(sid)`，Mutex 串行化，先到者得；后到者 None → no-op，不会误关已配对连接 |
| 旧 agent 迟到清理 vs 同名新 agent 已注册    | name+generation 双重比对：旧连接退出时发现自己已不是 current → 不动注册表                   |
| 不同 name 并发登录/断开                  | HashMap 表项独立，锁内短操作串行化，互不影响（故障隔离）                                     |
| 跨 name 的 Work（猜 sid 劫持）vs 合法配对   | 先 get 比对 name 再 remove：不匹配拒绝且 pending 保留，合法 agent 随后仍可配对成功           |
| 写 task 失败（对端 reset）vs 读 loop 阻塞  | 读 loop 最迟 90s 超时退出；常见对端关闭会立即 EOF，无需等满                                |
| visitor 到达 vs 该 name agent 正在被顶替 | 取 tx 与 send 之间旧通道可能关闭：send 失败 → 移除 pending 关闭 visitor；B 重试即落到新 agent |
| 同一 sid 的 work 连接重复到达             | 第一次 remove 后 pending 已空，第二条得到 WorkErr，无法劫持                           |
| control 顶替/断开 vs 存量会话            | work↔visitor splice 不依赖 control 连接，存量 SSH 会话不受影响                     |

## 4. agent 端设计

### 4.1 `run(cfg) -> Result<()>`（永不正常返回）

```
backoff = 1s
loop {
    started = Instant::now()
    match connect_and_serve(&cfg).await { Ok → info 正常断开, Err → warn 原因 }
    if started.elapsed() > BACKOFF_RESET_AFTER { backoff = 1s }
    sleep(backoff × (1 + U(0, 0.5)))          // rand 抖动
    backoff = min(backoff × 2, 30s)
}
```

token/name 错误（LoginErr）同样进入退避重试（运维可能随时修正配置），日志明确提示鉴权失败与 reason。

### 4.2 `connect_and_serve(cfg)`

1. `tokio::net::lookup_host(&cfg.server)` 重新解析 DNS → 取首个地址 connect；`set_nodelay(true)`。
2. `write_msg(Login{name: cfg.name, token: cfg.token})` → `timeout(HANDSHAKE_TIMEOUT, read_msg)`：
   - `LoginOk` → info!(name, "logged in")；`LoginErr{reason}` → `bail!`；其他 → `bail!("unexpected")`。
3. `into_split()`；**写半边 move 进心跳 task**（control 上 agent 只发 Ping，无需通道）：
   
   ```
   interval(30s).tick() 循环 write_msg(Ping)，写失败 break
   ```
4. **读 loop**：`timeout(90s, read_msg(&mut rd))`：
   - `NewWork{sid}` → spawn `handle_work(cfg.clone(), sid)`（失败 warn，不中断 control）；
   - `Pong` → 忽略（收到即证明链路活）；其他 → debug；
   - 超时/错误 → break 并返回 Err → 外层重连。
5. 心跳 task 由 `AbortOnDrop` 守卫持有：`connect_and_serve` 正常返回**或被取消**（进程退出/测试 abort）时守卫 drop 即 abort 心跳，确保整条 control socket 关闭、server 及时看到 EOF 并注销（否则心跳孤儿 task 会维持半开连接）。

### 4.3 `handle_work(cfg, sid)`

```
① local = TcpStream::connect(cfg.local)      // 先拨本地 sshd：失败直接返回 Err，
   set_nodelay(true)                          //   不建 work 连接，由 server 10s 超时关闭 visitor
② work = TcpStream::connect(解析后的 server)
   set_nodelay(true)
③ write_msg(Work{name: cfg.name, token: cfg.token, sid}) → timeout(10s, read_msg)
   WorkOk → 继续；WorkErr/其他 → bail!
④ (up, down) = copy_bidirectional(&mut local, &mut work)
   debug!(name, sid, up, down, "session closed")
```

## 4.5 传输层详细设计（`src/transport.rs`）

### 4.5.1 统一流抽象 `RelayStream`
- `RelayStream` 枚举包含 `Tcp(TcpStream)`、`Raw(BoxedIo)`（经代理隧道的裸 TCP）与 `Ws(Box<WsByteStream<BoxedIo>>)`，统一实现 `AsyncRead + AsyncWrite + Unpin + Send`。
- server 与 agent 在 control 连接上统一使用 `tokio::io::split(stream)` 做读写分离；work 连接直接传入 `tokio::io::copy_bidirectional`。

### 4.5.2 Agent 四段正交拨号流水线（`AgentConnector`）
在 `agent::run` 启动时一次性构造 `AgentConnector`（解析 endpoint/proxy、仅加载一次系统+内置+自定义 CA 根证书；配置错误启动即失败）：
1. **代理决策与 TCP 建连**：优先级 `--proxy`/`SSHRELAY_PROXY` > `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`（仅 `ws://`/`wss://` 自动探测且遵守 `NO_PROXY`/`no_proxy` 含域名后缀与 IP CIDR）> 直连；`--no-proxy` 强制直连。
2. **HTTP `CONNECT` 隧道**：连接代理（支持 `http://` 与 `https://` 代理），直接发送目标 `host:port`（域名不本地解析，交由代理做远端 DNS；IPv6 自动加方括号），可选附带 `Proxy-Authorization: Basic ...`（URL 解码后 Base64，日志脱敏）。逐字节读取响应头至 `\r\n\r\n`（上限 16 KiB，绝不预读后续 TLS 字节）；`200` 通过，`407`/`403` 返回明确诊断错误。
3. **TLS 握手（`wss://`）**：`tokio-rustls` + `ring` 后端；根证书合并 `webpki-roots` + `rustls-native-certs` + 可选 `--ca-cert` PEM；ALPN 强制设为 `["http/1.1"]`（防止协商 `h2` 破坏 HTTP/1.1 WebSocket Upgrade）；按 `url::Host` 构造 `ServerName::DnsName` 或 `ServerName::IpAddress`（裸 IP 时按 RFC 6066 不发 SNI，严格校验服务端证书 `SAN: IP`）。
4. **WebSocket Upgrade**：`client_async_with_config`（`max_message_size = 1 MiB`、`max_frame_size = 256 KiB`），包装为 `WsByteStream`。全连接过程受 `HANDSHAKE_TIMEOUT = 10s` 约束。

### 4.5.3 Server 接收流水线（`ControlAcceptor`）
- `Server::bind` 时一次性校验 `--ws-path`（须以 `/` 开头）并解析可选 `--tls-cert`/`--tls-key` 构造 `TlsAcceptor`（ALPN 同设 `["http/1.1"]`）。
- 每条接入控制端口的 TCP 连接，将「TLS 握手 + WS Upgrade（校验精确路径，不匹配返回 HTTP `404 Not Found`，提取 `X-Forwarded-For`/`X-Real-IP` 供日志）+ 读取首帧 JSON」整体包裹在 `HANDSHAKE_TIMEOUT = 10s` 内，防慢速连接耗尽资源。

### 4.5.4 `WsByteStream` 字节流适配细节
- **写切分**：`poll_write` 将字节封装为 `Message::Binary`（单帧上限 `32 KiB`）并尝试立即 flush，避免 SSH 交互按键滞留缓冲。
- **半关闭保真**：`poll_shutdown` 发送 **0 字节 `Message::Binary`** 作为写侧 EOF 信号而不破坏反向通道；收到对端 0 字节 `Binary` 或 `Message::Close` 均返回 EOF（0 字节）；仅当双方均 EOF 时发送 WS `Close` 帧。
- **传输层保活**：在 `poll_read` 中单任务驱动周期 `Message::Ping`（默认 30s，`--ws-ping-interval 0` 可关）并及时 flush 收到 `Ping` 后自动排队的 `Pong`，防止 Nginx/CDN/企业代理空闲超时掐断空闲 SSH work 会话。

## 5. CLI 与配置

仓库提供两套**互不冲突、可在同一 VPS 并行运行**的二进制：经典 TCP 版（`sshrelay-server` / `sshrelay-agent`）与 WebSocket over TLS 版（`sshrelay-wss-server` / `sshrelay-wss-agent`）。

### 5.1 经典 TCP 套件：`sshrelay-server` / `sshrelay-agent`

**`sshrelay-server`**（默认监听 `0.0.0.0:7000`，配置目录 `/etc/sshrelay/`）：

| 参数                            | 默认             | env              | 说明                                                               |
| ----------------------------- | -------------- | ---------------- | ---------------------------------------------------------------- |
| `--control-addr <SocketAddr>` | `0.0.0.0:7000` | —                | 全部 TCP agent 共用的接入端口                                             |
| `--visitor-ports <MIN-MAX>`   | `12000-12100`  | —                | visitor 端口范围（含端点，1≤MIN≤MAX≤65535）；路由端口须在范围内（端口 0 豁免） |
| `--route <[绑定地址:]端口>=<name>`  | 必填，**可重复**     | —                | 路由表，至少一条；如 `--route 12000=home-a --route 127.0.0.1:12001=office-a` |
| `--token <String>`            | 必填             | `SSHRELAY_TOKEN` | 预共享密钥（help 中隐藏 env 值）                                            |

**`sshrelay-agent`**（配置目录 `/etc/sshrelay/`）：

| 参数                     | 默认             | env               | 说明                                 |
| ---------------------- | -------------- | ----------------- | ---------------------------------- |
| `--name <String>`      | 必填             | `SSHRELAY_NAME`   | 本机标识，机器群内唯一，`[A-Za-z0-9._-]{1,64}` |
| `--server <host:port>` | 必填             | `SSHRELAY_SERVER` | VPS TCP control 地址                 |
| `--token <String>`     | 必填             | `SSHRELAY_TOKEN`  | 与 server 一致                        |
| `--local <host:port>`  | `127.0.0.1:22` | —                 | 本机 sshd 地址                         |

### 5.2 独立 WSS 套件：`sshrelay-wss-server` / `sshrelay-wss-agent`

**`sshrelay-wss-server`**（默认监听 `0.0.0.0:443`，配置目录 `/etc/sshrelay-wss/`，与 `sshrelay-server` 并行部署时只需错开 `--route` 端口）：

| 参数                            | 默认             | env                  | 说明                                                               |
| ----------------------------- | -------------- | -------------------- | ---------------------------------------------------------------- |
| `--control-addr <SocketAddr>` | `0.0.0.0:443`  | —                    | 全部 WSS agent 接入地址（反代明文 WS 时改为如 `127.0.0.1:7443`）               |
| `--ws-path <PATH>`            | `/ws`          | `SSHRELAY_WS_PATH`   | 精确匹配 HTTP Upgrade 路径，不匹配返回 404                                    |
| `--tls-cert <PATH>`           | 无              | `SSHRELAY_TLS_CERT`  | 可选 PEM 证书链（与 `--tls-key` 成对，提供即启用原生 `wss://`；不提供则明文 `ws://`）      |
| `--tls-key <PATH>`            | 无              | `SSHRELAY_TLS_KEY`   | 可选 PEM 私钥（systemd 下推荐通过 `LoadCredential` 传递）                       |
| `--ws-ping-interval <SECS>`   | `30`           | —                    | WS 协议层 Ping 保活间隔（秒，0 禁用）                                         |
| `--visitor-ports <MIN-MAX>`   | `12000-12100`  | —                    | visitor 端口范围（与 TCP 版共享已放行段，路由端口错开即可）                             |
| `--route <[绑定地址:]端口>=<name>`  | 必填，**可重复**     | —                    | 路由表，至少一条；如 `--route 12050=office-wss`（避开 TCP 版已用端口）               |
| `--token <String>`            | 必填             | `SSHRELAY_TOKEN`     | WSS 套件独立预共享密钥（存于 `/etc/sshrelay-wss/token.env`）                    |

启动校验：routes 非空、name 合法、端口在范围内（端口 0 豁免）、绑定地址端口不重复、`--tls-cert/--tls-key` 须成对、`--ws-path` 以 `/` 开头；任一失败 → 打印明确错误退出（非零码）。

**`sshrelay-wss-agent`**（配置目录 `/etc/sshrelay-wss/`）：

| 参数                          | 默认             | env                                | 说明                                               |
| --------------------------- | -------------- | ---------------------------------- | ------------------------------------------------ |
| `--name <String>`           | 必填             | `SSHRELAY_NAME`                    | 本机标识，机器群内唯一，`[A-Za-z0-9._-]{1,64}`               |
| `--server <WS_URL>`         | 必填             | `SSHRELAY_SERVER`                  | 必填 `wss://...` 或 `ws://...` URL（支持裸 VPS IP）     |
| `--token <String>`          | 必填             | `SSHRELAY_TOKEN`                   | 与 `sshrelay-wss-server` 一致                       |
| `--local <host:port>`       | `127.0.0.1:22` | —                                  | 本机 sshd 地址                                       |
| `--proxy <URL>`             | 自动探测           | `SSHRELAY_PROXY` / `HTTPS_PROXY` 等 | HTTP `CONNECT` 代理（支持 `http://[user:pass@]h:p`）   |
| `--no-proxy`                | `false`        | —                                  | 忽略环境中的系统代理配置，强制直连                                |
| `--ca-cert <PATH>`          | 无              | `SSHRELAY_CA_CERT`                 | 附加 PEM 根证书（`/etc/sshrelay-wss/ca.pem`）          |
| `--ws-ping-interval <SECS>` | `30`           | —                                  | WS 协议层 Ping 保活间隔（秒，0 禁用）                         |

### 5.3 日志初始化

两个二进制统一：`tracing_subscriber::fmt()` + `EnvFilter::try_from_default_env().unwrap_or("info")`，即 `RUST_LOG=debug` 可开调试。多机排障依赖日志字段：server 侧事件携带 `name`/路由端口/`sid`，agent 侧携带 `name`/`sid`。

## 6. 错误处理与日志

- **分层**：`proto.rs` 用 `thiserror` 定义 `ProtoError`（Io/TooLarge/Json）；server/agent 运行层用 `anyhow`（`Context` 附加语义）；CLI `main -> anyhow::Result<()>`。
- **原则**：单连接/单 agent 错误只结束该连接，绝不上抛杀死 accept loop / 重连 loop，绝不波及他名 agent；日志不打印 token 明文。

| 级别    | 事件                                                                     |
| ----- | ---------------------------------------------------------------------- |
| info  | 监听地址与路由表、agent 登录成功（含 name）、control 断开与重连等待、心跳超时                       |
| warn  | token/name 鉴权失败（含对端地址与 name）、work 任务失败、accept 瞬时错误                     |
| debug | 会话建立/结束字节数（含 name/sid）、配对超时、路由无在线 agent 拒绝 visitor、跨 name Work 拒绝、意外消息 |

## 7. 测试设计

### 7.1 单元测试（`src/proto.rs`，`#[tokio::test]` + `tokio::io::duplex`）

| 用例          | 断言                                                       |
| ----------- | -------------------------------------------------------- |
| roundtrip   | 全部 9 种消息（含 name 字段）write→read 相等                         |
| too_large   | 手工写入 length=70000 的帧头 → `TooLarge`                       |
| bad_json    | 合法帧头 + 非法 JSON → `Json`                                  |
| empty_frame | length=0 → `Json`                                        |
| valid_name  | 合法（`home-a`、`a.b_c-1`、64 字符）通过；非法（空、65 字符、含 `/`、空格、中文）拒绝 |

### 7.2 集成测试（`tests/relay.rs`，进程内真实 TCP）

测试基建：

- `start_echo(marker)`：临时端口 echo server（回显并可校验 marker）；
- `start_server(token, routes)`：control 与路由均用端口 0，spawn serve，返回实际控制地址与 `route_addrs()`；
- `start_agent(name, server, local, token)`：spawn run，返回 JoinHandle；
- `lazy_agent(name, server, token)`：测试自持的"懒惰 agent"——完成 Login 后**不响应 NewWork**，用于制造确定的 pending 会话与顶替场景；
- `wait_ready(visitor_addr)`：向 visitor 端口发探测字节等回显，50ms 重试，总时限 5s（同时验证全链路）。
- 每个用例外层 `timeout(15s)` 防挂死；每用例独立 server 实例（sid 从 1 开始，可精确断言）。

| 用例                             | 覆盖                                                                                                                                                                                     |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| route_port_validation          | FR-01：`Server::bind` 对范围外端口（如 2222）报错；端口 0 正常绑定                                                                                                                                    |
| echo_through_relay             | FR-03：单路由写读多轮往返一致                                                                                                                                                                      |
| concurrent_sessions            | FR-07：8 并发独立 payload 全部回显正确                                                                                                                                                            |
| large_payload                  | 转发面稳定性：1MiB 确定性图案全量回显比对                                                                                                                                                                |
| wrong_agent_token              | FR-02：错误 token 的 agent 注册不上，visitor 立即 EOF                                                                                                                                             |
| no_agent_closes_visitor        | FR-04：路由指向未注册 name 时 visitor 读到 EOF                                                                                                                                                    |
| agent_reconnect                | FR-06/08：abort agent task → 重启同名 agent → wait_ready 再次通过                                                                                                                               |
| multi_agent_routing            | FR-12：双 echo（不同 marker）+ 双 agent（a1/a2）+ 双路由；各端口回显各自 marker；a1 掉线后 a2 路由仍正常（故障隔离）                                                                                                      |
| cross_agent_work_rejected      | FR-13：lazy_agent(a1) 在线，visitor 连入 route1 → pending sid=1；测试冒充 a2 发 `Work{name:a2,sid:1}` → 收 `WorkErr(session belongs to another agent)`；随后以 a1 身份发 Work → WorkOk 且回显正常（pending 未被破坏） |
| replacement_closes_old_control | FR-08：lazy_agent(a1) 连接①在线，再建同名连接②登录 → 连接①读到 EOF；另一 name 的 lazy_agent(a2) 连接不受影响                                                                                                       |
| ws_multi_agent_routing_and_large_payload | FR-14：明文 `ws://` 下双 A 路由、1MiB 大流量（伴随高频 WS Ping 保活）、单机掉线故障隔离 |
| wss_native_tls_ip_san_end_to_end | FR-14：原生 `wss://127.0.0.1` + 自签 IP SAN 证书；无 CA 时 TLS 拒连，带 `--ca-cert` 通过并验证 TCP 半关闭保真 |
| wss_through_http_connect_proxy | FR-15：模拟 HTTP `CONNECT` 代理（无认证、Basic 认证 + URL 编码密码、`407` 缺凭据、`403` 拒绝）全链路穿过 `wss://` |
| ws_wrong_path_returns_404_and_invalid_ws_config_rejected | FR-14：非法 `--ws-path` 启动报错；错误 HTTP Upgrade 路径返回 `HTTP/1.1 404` |

### 7.3 手动冒烟（本机，sshd 已在 22 运行）

```bash
cargo build --release
SSHRELAY_TOKEN=testtoken ./target/release/sshrelay-server \
    --control-addr 127.0.0.1:7000 --route 12000=local &
SSHRELAY_TOKEN=testtoken ./target/release/sshrelay-agent \
    --name local --server 127.0.0.1:7000 --local 127.0.0.1:22 &
ssh-keyscan -p 12000 127.0.0.1 > /tmp/k12000  # host key 应与 22 端口一致
ssh-keyscan 127.0.0.1       > /tmp/k22
ssh -p 12000 -o BatchMode=yes pt@127.0.0.1   # 到达真实 sshd（认证结果取决于本机密钥）
kill %2 && sleep 2                            # 杀 agent → 观察自动重连日志
SSHRELAY_TOKEN=testtoken ./target/release/sshrelay-agent \
    --name local --server 127.0.0.1:7000 &
ssh-keyscan -p 12000 127.0.0.1                # 恢复
```

多 A 冒烟（可选）：再起一个 echo/第二 sshd 实例于 12001 路由 + name=local2 的 agent，验证两端口各自落地。

## 8. 部署设计（A / VPS 均 Ubuntu）

### 8.1 物料

- 二进制安装到 `/usr/local/bin/sshrelay-{server,agent}`（`cargo build --release` 后 scp；同架构 Ubuntu 可直接拷贝）。
- 密钥文件 `/etc/sshrelay/token.env`（chmod 600，root 属主；systemd 以 root 读取后再降权）：

```ini
# deploy/token.env.example
# 生成：openssl rand -hex 32
SSHRELAY_TOKEN=change-me-to-a-long-random-secret
# 以下两项仅 agent 使用；SSHRELAY_NAME 每台 A 各不相同
SSHRELAY_SERVER=203.0.113.10:7000
SSHRELAY_NAME=home-a
```

- 路由规划表（运维者维护，示例；端口在 12000–12100 范围内规划）：

| A 机器  | name     | visitor 端口 | B 端命令                  |
| ----- | -------- | ---------- | ---------------------- |
| 家里台式机 | home-a   | 12000      | `ssh -p 12000 user@VPS` |
| 办公室主机 | office-a | 12001      | `ssh -p 12001 user@VPS` |

### 8.2 systemd 单元

```ini
# deploy/sshrelay-server.service（VPS；--route 按实际机器群修改）
[Unit]
Description=RustSSHRelay server (VPS side)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/sshrelay/token.env
ExecStart=/usr/local/bin/sshrelay-server --control-addr 0.0.0.0:7000 --route 12000=home-a --route 12001=office-a
Restart=always
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

```ini
# deploy/sshrelay-agent.service（每台 A 通用，无需按机器修改）
[Unit]
Description=RustSSHRelay agent (machine A side)
After=network-online.target ssh.service
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/sshrelay/token.env
ExecStart=/usr/local/bin/sshrelay-agent --local 127.0.0.1:22
Restart=always
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

（`--name`/`--server`/`--token` 均由 EnvironmentFile 注入；每台 A 只需改各自 token.env 中的 `SSHRELAY_NAME`。）

### 8.3 防火墙与启用

```bash
# VPS：7000 + visitor 端口范围（一次放行，新增路由无需变更）
sudo ufw allow 7000/tcp && sudo ufw allow 12000:12100/tcp   # 云安全组同步放行
sudo systemctl enable --now sshrelay-server
# 每台 A
sudo systemctl enable --now sshrelay-agent
```

### 8.4 B 端使用（零安装，端口即目标机器）

```powershell
# Windows PowerShell / macOS 终端通用
ssh -p 12000 <A1用户名>@<VPS_IP>   # → home-a
ssh -p 12001 <A2用户名>@<VPS_IP>   # → office-a
```

`~/.ssh/config`（Windows 为 `C:\Users\<name>\.ssh\config`）：

```
Host home-a
    HostName <VPS_IP>
    Port 12000
    User <A1用户名>
    ServerAliveInterval 30

Host office-a
    HostName <VPS_IP>
    Port 12001
    User <A2用户名>
    ServerAliveInterval 30
```

之后 `ssh home-a` / `ssh office-a` 即可。首次连接确认的 host key 是**目标 A 的**（端到端），可与该 A 本机 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 比对；**不同端口 host key 不同是正常现象**（不同机器）。

### 8.5 新增一台 A 机器（扩容流程）

1. 规划 name 与 visitor 端口（更新路由规划表）；
2. VPS：编辑 server 单元追加 `--route <端口>=<name>`，`systemctl daemon-reload && restart sshrelay-server`（全部隧道秒级中断后自动恢复，建议低峰操作）；
3. VPS：新端口在已放行的 12000–12100 范围内则**无需变更防火墙**（若曾收窄范围则相应放行）；
4. 新 A：安装二进制与 token.env（`SSHRELAY_NAME=<新name>`），启用 agent 服务；
5. B 端验证：`ssh -p <新端口> user@VPS` 后 `hostname` 为新 A。

### 8.6 安全建议

各 A 的 sshd 禁用密码认证改用密钥；VPS 可对 12000–12100 整段配 fail2ban；token 泄漏时**全群**同步更换并重启（v1 共享 token）；不常用的路由可绑内网/特定地址（`--route <内网IP:端口>=<name>`）缩小暴露面。

## 9. 资源与性能估算

- 每 SSH 会话：server 2 task（visitor/work 各一，配对后合并为 1 个 splice task）+ agent 2 task；缓冲为 tokio 固定 KiB 级缓冲，**无随流量增长的内存**。
- control 连接数 = 在线 A 机器数（每 agent 1 条）；心跳流量 30s 一次几十字节/台，可忽略。
- 1000 并发会话 ≈ 数千 task + 数十 MB 内存，远低于 VPS 常规配置；瓶颈在 VPS 带宽而非中继逻辑。
- 时延：B→VPS→A 两跳 RTT 叠加；SSH 交互对 ~200ms 内 RTT 体验良好。

## 10. 实现顺序（与计划一致）

1. 安装 rustup（stable，minimal profile）；创建 Cargo.toml 与模块骨架。
2. `proto.rs`（含 name 字段与 valid_name）+ 单元测试。
3. `server.rs`（多路由 bind/serve，含端口范围校验 → login(name) → visitor/work 配对与归属校验 → 清理）。
4. `agent.rs`（重连循环 → 心跳 → work 处理，携带 name）。
5. `tests/relay.rs` 十个集成用例；`cargo fmt/clippy/test` 全绿。
6. 两个 CLI 二进制（--route 可重复 / --visitor-ports / --name）；本机真实 SSH 冒烟（§7.3）。
7. `deploy/` 物料 + README 重写（架构图、路由规划、快速开始、部署与扩容、安全）。
