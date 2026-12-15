# RustSSHRelay

Rust 实现的通过 VPS 中继 SSH —— 让没有公网 IP、藏在 NAT 后面的机器，也能被任何地方用**标准 ssh 客户端**登录。支持多台 A 机器注册与端口路由，B 端零额外软件。

```
 地区 B（NAT 后）                   公网 VPS (Ubuntu)                 地区 A（NAT 后，多台）
┌──────────────────┐         ┌─────────────────────────────┐        ┌─────────────────────────┐
│ B1: Windows ssh  │──┐      │ sshrelay-server              │        │ A1: agent name=home-a   │
│ B2: macOS ssh    │──┼12000▶│  ├ visitor :12000 → home-a  │◀─7000──│     （主动外连，穿透NAT）│
│ B3: ...          │──┼12001▶│  ├ visitor :12001 → office-a│◀─7000──│ A2: agent name=office-a │
└──────────────────┘  │      │  └ control :7000（共用）     │        │   各自 ▼                │
                      └─────▶│  按路由配对后透明字节转发     │        │   sshd 127.0.0.1:22     │
                             └─────────────────────────────┘        └─────────────────────────┘
```

**工作原理**：每台 A 上的 agent 主动外连 VPS 注册（穿透 NAT）；B 连入 VPS 上对应 A 的 visitor 端口时，server 通知该 A 的 agent 建立一条 work 连接，配对后双向透明转发。**SSH 的握手/认证/加密始终在 B ↔ A 的 sshd 之间端到端进行，VPS 只转发密文**，B 照常校验 A 的 host key。

**特性**：多 A 注册与静态端口路由（默认范围 12000–12100）· **`wss://`（WebSocket over TLS，支持无域名自签 IP 证书）+ `HTTPS_PROXY`（HTTP `CONNECT` 代理）穿透受限网页网络** · 多 B 并发 · token 鉴权 · 心跳保活（30s/90s + WS 传输层 Ping）· 断线指数退避自动重连 · 同名顶替/故障隔离 · 跨机 work 归属校验 · 结构化日志（`RUST_LOG`）。

设计文档：[需求](docs/01-requirements.md) · [总体方案](docs/02-architecture.md) · [详细设计](docs/03-detailed-design.md)

## 构建

```bash
cargo build --release
# 产物：target/release/sshrelay-server 与 sshrelay-agent（跨平台，Linux/macOS/Windows 可编译）
```

### 清理构建产物（clean）

```bash
cargo clean                            # 删除整个 target/ 目录（全部构建产物 + 依赖编译缓存）
cargo clean --release                  # 只清理 release 产物，保留 debug 产物与依赖缓存
cargo clean -p rustsshrelay            # 只清理本项目的产物，保留依赖缓存（重编译最快）
cargo clean && cargo build --release   # 完全干净重建（排查疑似缓存引起的构建异常时使用）
```

说明：

- `cargo clean` 只删除构建产物，**不影响源码、配置与 `Cargo.lock`**；`target/` 是磁盘占用大头，可用 `du -sh target` 查看。
- 全量清理后首次构建会重新编译所有依赖，耗时较长；日常迭代无需 clean，cargo 增量编译会自动处理变更。
- 部署拷贝走的是 `target/release/` 下的二进制，clean 前确认已拷出所需产物。

## 本地快速体验（单机回环）

```bash
export SSHRELAY_TOKEN=$(openssl rand -hex 32)
./target/release/sshrelay-server --control-addr 127.0.0.1:7000 --route 127.0.0.1:12000=local &
./target/release/sshrelay-agent --name local --server 127.0.0.1:7000 --local 127.0.0.1:22 &
ssh -p 12000 <本机用户名>@127.0.0.1     # 经中继落到本机 sshd
```

## 生产部署

### 1. VPS（server）

```bash
sudo cp sshrelay-server /usr/local/bin/
sudo mkdir -p /etc/sshrelay
sudo cp deploy/token.env.example /etc/sshrelay/token.env
sudo chmod 600 /etc/sshrelay/token.env        # 编辑：填入 openssl rand -hex 32 生成的 token
sudo cp deploy/sshrelay-server.service /etc/systemd/system/
# 编辑 ExecStart 的 --route，按机器群规划，如：
#   --route 12000=home-a --route 12001=office-a
sudo systemctl daemon-reload && sudo systemctl enable --now sshrelay-server
sudo ufw allow 7000/tcp && sudo ufw allow 12000:12100/tcp   # 云安全组同步放行；范围一次放行，扩容无需再改
```

### 2. 每台 A（agent）

```bash
sudo cp sshrelay-agent /usr/local/bin/
sudo mkdir -p /etc/sshrelay
sudo cp deploy/token.env.example /etc/sshrelay/token.env
sudo chmod 600 /etc/sshrelay/token.env        # 编辑：同一 token + SSHRELAY_SERVER=<VPS_IP>:7000 + SSHRELAY_NAME=<本机name>
sudo cp deploy/sshrelay-agent.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sshrelay-agent
```

### 3. B 端（Windows / macOS，零安装）

```powershell
ssh -p 12000 <A1用户名>@<VPS_IP>    # → home-a
ssh -p 12001 <A2用户名>@<VPS_IP>    # → office-a
```

`~/.ssh/config`（Windows 为 `C:\Users\<name>\.ssh\config`）配置别名后直接 `ssh home-a`：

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

首次连接确认的 host key 是**目标 A 的**，可与该 A 上 `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` 比对；不同端口 host key 不同属正常（不同机器）。

### 4. 新增一台 A

1. 规划 name 与端口（12000–12100 内选空闲）；
2. VPS：server 单元追加 `--route <端口>=<name>`，`daemon-reload && restart sshrelay-server`（全部隧道秒级中断后自动恢复，建议低峰操作）；
3. 端口在已放行范围内则无需动防火墙；
4. 新 A 按上面步骤部署 agent（`SSHRELAY_NAME=<新name>`）；
5. B 端 `ssh -p <新端口> user@VPS` 验证 `hostname`。

### 5. 受限网络（A 端仅允许网页 / HTTP 代理，无需域名）：`wss://` + `HTTPS_PROXY`

当 A 端防火墙封锁 7000 端口、仅放行 443 网页流量或强制走企业 HTTP 代理时，可将 **A ↔ VPS** 链路切换为 **`wss://`（WebSocket over TLS）**；**B 端完全不受影响**，仍用标准 `ssh -p <端口> user@VPS`。

#### 5.1 无域名推荐部署（VPS 原生 `wss://` 直听 443）

1. **在 VPS 生成私有 CA + 绑定 VPS 公网 IP 的 SAN 证书**（有效期默认 10 年）：
   ```bash
   sudo ./deploy/gen-ip-cert.sh <VPS_IP> /etc/sshrelay
   # 生成 /etc/sshrelay/server.pem、/etc/sshrelay/server.key（chmod 600）与 /etc/sshrelay/ca.pem
   ```
2. **VPS 启用 443 原生 WSS**（修改 `/etc/systemd/system/sshrelay-server.service`，取消其中 `AmbientCapabilities`、`LoadCredential` 与 443 `ExecStart` 三行的注释——`LoadCredential` 让 `DynamicUser` 安全读取 `chmod 600` 的 `server.key`）：
   ```bash
   sudo ufw allow 443/tcp && sudo ufw allow 12000:12100/tcp
   sudo systemctl daemon-reload && sudo systemctl restart sshrelay-server
   ```
3. **每台 A 机拷贝公钥 `ca.pem` 并配置 `wss://`（及可选代理）**：
   ```bash
   # 将 VPS 的 /etc/sshrelay/ca.pem（不含私钥）拷到每台 A 的 /etc/sshrelay/ca.pem
   # 编辑 A 的 /etc/sshrelay/token.env：
   SSHRELAY_TOKEN=<与 VPS 相同的 token>
   SSHRELAY_NAME=home-a
   SSHRELAY_SERVER=wss://<VPS_IP>/ws
   SSHRELAY_CA_CERT=/etc/sshrelay/ca.pem
   # 如 A 端通过 HTTP 代理上网则配置（直连可省略；特殊字符如 @ 需 URL 编码为 %40）：
   HTTPS_PROXY=http://proxy.local:8080
   # 随后重启 agent：
   sudo systemctl restart sshrelay-agent
   ```

#### 5.2 可选：VPS 443 已被 Nginx/Caddy 占用（反代明文 `ws://`）

`sshrelay-server` 监听 `127.0.0.1:7000 --control-transport ws --ws-path /relay-ws`（不传 `--tls-*`），由 Nginx 在 443 终结 TLS 并反代该路径：

```nginx
location = /relay-ws {
    proxy_pass http://127.0.0.1:7000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering off;
}
```

## CLI 参考

**sshrelay-server**

| 参数                               | 默认             | 说明                                          |
| -------------------------------- | -------------- | ------------------------------------------- |
| `--control-addr`                 | `0.0.0.0:7000` | 全部 agent 共用的接入地址（原生 WSS 推荐 `0.0.0.0:443`） |
| `--control-transport <tcp\|ws>`  | `tcp`          | 传输模式：`tcp`（默认）或 `ws`（WebSocket / 原生 WSS）；env `SSHRELAY_CONTROL_TRANSPORT` |
| `--ws-path`                      | `/ws`          | 仅 `ws` 模式生效，校验升级路径（不匹配返回 404）；env `SSHRELAY_WS_PATH` |
| `--tls-cert` / `--tls-key`       | 无              | 可选 PEM 证书链与私钥，成对启用原生 `wss://`；env `SSHRELAY_TLS_CERT` / `SSHRELAY_TLS_KEY` |
| `--ws-ping-interval`             | `30`           | WS 协议层保活 Ping 间隔秒数（`0` 禁用），防代理/CDN 空闲断连 |
| `--route <[绑定地址:]端口>=<name>`     | 必填，可重复         | 路由表；端口须在 visitor 范围内（端口 0 为测试豁免）；绑定地址冲突启动报错 |
| `--visitor-ports <MIN-MAX>`      | `12000-12100`  | visitor 端口范围（含端点）                           |
| `--token` / env `SSHRELAY_TOKEN` | 必填             | 预共享密钥（推荐 env，避免进 shell 历史/ps）               |

**sshrelay-agent**

| 参数                                 | 默认             | 说明                                    |
| ---------------------------------- | -------------- | ------------------------------------- |
| `--name` / env `SSHRELAY_NAME`     | 必填             | 本机标识，群内唯一，`[A-Za-z0-9._-]{1,64}`      |
| `--server` / env `SSHRELAY_SERVER` | 必填             | VPS control 地址：`host:port`、`tcp://...`、`ws://...` 或 `wss://...` |
| `--token` / env `SSHRELAY_TOKEN`   | 必填             | 与 server 一致                           |
| `--local`                          | `127.0.0.1:22` | 本机 sshd 地址                            |
| `--proxy` / env `SSHRELAY_PROXY`   | 自动探测           | HTTP `CONNECT` 代理（支持 Basic 认证）；`ws://`/`wss://` 下自动读取 `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` |
| `--no-proxy`                       | `false`        | 忽略系统代理环境变量，强制直连                       |
| `--ca-cert` / env `SSHRELAY_CA_CERT` | 无            | 附加 PEM 根证书（自签 VPS IP 证书或企业 CA）          |
| `--ws-ping-interval`               | `30`           | WS 协议层保活 Ping 间隔秒数（`0` 禁用）             |

日志级别：`RUST_LOG=debug`（默认 info）。

## 安全说明

- **token 是中继准入凭证**：只放 `/etc/sshrelay/token.env`（chmod 600），绝不进仓库（`.gitignore` 已排除）；v1 全部 A 共享一个 token，泄漏时全群同步更换。
- **VPS 只见密文**：SSH 端到端加密，host key 校验语义不变；即使 VPS 被攻破也无法窃听或冒充 A。
- 各 A 的 sshd 建议**密钥登录、禁用密码**；VPS 可对 12000–12100 整段配 fail2ban。
- 不常用的路由可绑内网/特定地址（`--route <内网IP:端口>=<name>`）缩小暴露面。
- systemd 单元已含加固：DynamicUser、NoNewPrivileges、ProtectSystem=strict、ProtectHome、PrivateTmp。

## 开发

```bash
cargo test                          # 9 单元 + 14 集成（涵盖 TCP + WS + 原生 WSS IP SAN + HTTP CONNECT 代理）
cargo clippy --all-targets -- -D warnings
cargo fmt
```

协议：`[u32 BE 长度][JSON]` 帧（≤64KiB），消息 `login / login_ok / login_err / new_work / work / work_ok / work_err / ping / pong`；work 连接握手后切换裸字节流。详见[详细设计](docs/03-detailed-design.md)。

## 版本与发布

- **版本单一来源**：`Cargo.toml` 的 `version` 字段，编译期嵌入二进制（`rustsshrelay::VERSION`）。
- **查看版本**：`sshrelay-server --version` / `sshrelay-agent --version`；两者启动日志第一行也带 `version=` 字段，便于运维确认线上跑的是哪个版本。
- **版本号规范**：[语义化版本](https://semver.org/lang/zh-CN/)——MAJOR：不兼容的协议/CLI 变更；MINOR：向下兼容的功能新增；PATCH：向下兼容的修复。0.x 阶段协议可能演进，server 与 agent 建议成对升级。
- **变更记录**：[CHANGELOG.md](CHANGELOG.md)（Keep a Changelog 格式），每次发布把 `[Unreleased]` 内容移入新版本小节。

**发布步骤**（以 0.2.0 为例）：

```bash
# 1. 改 Cargo.toml：version = "0.2.0"，然后同步 Cargo.lock
cargo check
# 2. 质量门禁全绿
cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test
# 3. 更新 CHANGELOG.md：[Unreleased] → ## [0.2.0] - <日期>
# 4. 提交并打附注标签
git commit -am "release: v0.2.0"
git tag -a v0.2.0 -m "v0.2.0"
git push origin main v0.2.0
# 5. 构建发布二进制并按「生产部署」升级 VPS 与各 A
cargo build --release
```

## License

[MIT](LICENSE)
