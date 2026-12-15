//! sshrelay-wss-agent: machine-A-side WebSocket / WSS agent with HTTP CONNECT
//! proxy support.
//!
//! Coexists cleanly alongside classic `sshrelay-agent` (separate binary name,
//! systemd unit, and `/etc/sshrelay-wss/` config directory).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use rustsshrelay::agent::{run, AgentConfig};
use rustsshrelay::proto::valid_name;
use rustsshrelay::transport::ServerEndpoint;
use rustsshrelay::VERSION;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "sshrelay-wss-agent",
    version,
    about = "RustSSHRelay WSS agent (machine A side): connects over ws:// or wss:// (with optional HTTP CONNECT proxy) and bridges SSH to the local sshd"
)]
struct Args {
    /// This machine's name, unique across the fleet ([A-Za-z0-9._-]{1,64})
    #[arg(long, env = "SSHRELAY_NAME")]
    name: String,

    /// Relay WebSocket URL: "wss://<VPS_IP_OR_HOST>[:443]/ws" or "ws://..."
    #[arg(long, env = "SSHRELAY_SERVER")]
    server: String,

    /// Pre-shared token; prefer the SSHRELAY_TOKEN env var over the command line
    #[arg(long, env = "SSHRELAY_TOKEN", hide_env_values = true)]
    token: String,

    /// Local sshd address
    #[arg(long, default_value = "127.0.0.1:22")]
    local: String,

    /// HTTP CONNECT proxy URL ("http://[user:pass@]host:port").
    /// When omitted, standard HTTPS_PROXY / HTTP_PROXY / NO_PROXY env vars apply
    #[arg(long, env = "SSHRELAY_PROXY", hide_env_values = true)]
    proxy: Option<String>,

    /// Ignore proxy environment variables (HTTPS_PROXY/HTTP_PROXY) and connect directly
    #[arg(long)]
    no_proxy: bool,

    /// Additional PEM-encoded CA certificate file (e.g. for self-signed VPS IP certificates or enterprise CAs)
    #[arg(long, env = "SSHRELAY_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// WebSocket protocol-level Ping interval in seconds (0 disables)
    #[arg(long, default_value_t = 30)]
    ws_ping_interval: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    if !valid_name(&args.name) {
        bail!(
            "invalid --name {:?}: must match [A-Za-z0-9._-]{{1,64}}",
            args.name
        );
    }
    let endpoint = ServerEndpoint::parse(&args.server)?;
    if !endpoint.is_ws() {
        bail!(
            "sshrelay-wss-agent requires a ws:// or wss:// --server URL (got {:?}); use sshrelay-agent for raw TCP",
            args.server
        );
    }
    let ca_cert_pem = match &args.ca_cert {
        Some(path) => Some(
            std::fs::read(path).with_context(|| format!("read --ca-cert {}", path.display()))?,
        ),
        None => None,
    };

    info!(
        version = VERSION,
        agent = %args.name,
        server = %args.server,
        local = %args.local,
        "sshrelay-wss-agent starting"
    );
    run(AgentConfig {
        name: args.name,
        server: args.server,
        token: args.token,
        local: args.local,
        proxy: args.proxy,
        no_proxy: args.no_proxy,
        ca_cert_pem,
        ws_ping_interval: (args.ws_ping_interval > 0)
            .then(|| Duration::from_secs(args.ws_ping_interval)),
    })
    .await
}
