//! sshrelay-wss-server: VPS-side WebSocket / native WSS relay.
//!
//! Designed to coexist side-by-side on the same VPS with the classic TCP
//! `sshrelay-server` (different binary name, default port 443, separate
//! systemd unit and `/etc/sshrelay-wss/` config directory).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use rustsshrelay::server::{Route, Server, ServerConfig};
use rustsshrelay::transport::{ServerControlTransport, ServerTlsConfig, DEFAULT_WS_PATH};
use rustsshrelay::VERSION;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "sshrelay-wss-server",
    version,
    about = "RustSSHRelay WSS server (VPS side): relays SSH over WebSocket / native TLS (wss://) alongside classic sshrelay-server"
)]
struct Args {
    /// Control address all WSS agents connect to (default 0.0.0.0:443 for native wss://;
    /// use e.g. 127.0.0.1:7443 when terminating TLS in Nginx/Caddy)
    #[arg(long, default_value = "0.0.0.0:443")]
    control_addr: SocketAddr,

    /// HTTP path required for WebSocket upgrades (non-matching paths receive HTTP 404)
    #[arg(long, default_value = DEFAULT_WS_PATH, env = "SSHRELAY_WS_PATH")]
    ws_path: String,

    /// PEM TLS certificate chain for native wss:// (omit together with --tls-key for plain ws:// behind Nginx/Caddy)
    #[arg(long, env = "SSHRELAY_TLS_CERT")]
    tls_cert: Option<PathBuf>,

    /// PEM TLS private key for native wss:// (must be paired with --tls-cert)
    #[arg(long, env = "SSHRELAY_TLS_KEY")]
    tls_key: Option<PathBuf>,

    /// WebSocket protocol-level Ping interval in seconds (0 disables)
    #[arg(long, default_value_t = 30)]
    ws_ping_interval: u64,

    /// Route "<[bind_addr:]port>=<agent_name>", repeatable, at least one.
    /// Pick ports that do not overlap with any co-located sshrelay-server.
    /// Example: --route 12050=office-wss
    #[arg(long = "route", value_name = "[ADDR:]PORT=NAME", required = true)]
    routes: Vec<String>,

    /// Allowed visitor port range, inclusive (route ports must fall inside;
    /// port 0 is exempt for tests/dev)
    #[arg(long, default_value = "12000-12100", value_name = "MIN-MAX")]
    visitor_ports: String,

    /// Pre-shared token; prefer the SSHRELAY_TOKEN env var over the command line
    #[arg(long, env = "SSHRELAY_TOKEN", hide_env_values = true)]
    token: String,
}

fn parse_route(s: &str) -> Result<Route> {
    let (left, name) = s
        .split_once('=')
        .with_context(|| format!("route must be PORT=NAME or ADDR:PORT=NAME: {s}"))?;
    let addr: SocketAddr = if left.contains(':') {
        left.parse()
            .with_context(|| format!("invalid route address: {left}"))?
    } else {
        let port: u16 = left
            .parse()
            .with_context(|| format!("invalid route port: {left}"))?;
        SocketAddr::from(([0, 0, 0, 0], port))
    };
    Ok(Route {
        addr,
        name: name.to_string(),
    })
}

fn parse_range(s: &str) -> Result<(u16, u16)> {
    let (a, b) = s.split_once('-').context("visitor ports must be MIN-MAX")?;
    let min: u16 = a.parse().context("invalid range min")?;
    let max: u16 = b.parse().context("invalid range max")?;
    if min == 0 || min > max {
        bail!("invalid visitor port range: {s}");
    }
    Ok((min, max))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let routes = args
        .routes
        .iter()
        .map(|s| parse_route(s))
        .collect::<Result<Vec<_>>>()?;
    let visitor_ports = parse_range(&args.visitor_ports)?;

    let tls = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => Some(ServerTlsConfig::from_files(cert, key)?),
        (None, None) => None,
        _ => bail!("--tls-cert and --tls-key must be provided together"),
    };

    let control_transport = ServerControlTransport::Ws {
        path: args.ws_path,
        tls,
        ping_interval: (args.ws_ping_interval > 0)
            .then(|| Duration::from_secs(args.ws_ping_interval)),
    };

    let server = Server::bind(ServerConfig {
        control_addr: args.control_addr,
        token: args.token,
        routes,
        visitor_ports,
        control_transport,
    })
    .await?;
    info!(
        version = VERSION,
        control = %server.control_addr(),
        transport = %server.control_transport_desc(),
        "sshrelay-wss-server listening"
    );
    for (name, addr) in server.route_addrs() {
        info!(route = %addr, agent = %name, "visitor route");
    }
    server.serve().await
}
