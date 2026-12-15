//! sshrelay-server: VPS-side relay (classic raw TCP mode). See docs/ for the design documents.

use std::net::SocketAddr;

use anyhow::{bail, Context, Result};
use clap::Parser;
use rustsshrelay::server::{Route, Server, ServerConfig};
use rustsshrelay::transport::ServerControlTransport;
use rustsshrelay::VERSION;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "sshrelay-server",
    version,
    about = "RustSSHRelay server (VPS side, TCP mode): relays SSH from visitors to registered agents"
)]
struct Args {
    /// Control address all agents connect to
    #[arg(long, default_value = "0.0.0.0:7000")]
    control_addr: SocketAddr,

    /// Route "<[bind_addr:]port>=<agent_name>", repeatable, at least one.
    /// Example: --route 12000=home-a --route 127.0.0.1:12001=office-a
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
    let server = Server::bind(ServerConfig {
        control_addr: args.control_addr,
        token: args.token,
        routes,
        visitor_ports,
        control_transport: ServerControlTransport::Tcp,
    })
    .await?;
    info!(version = VERSION, control = %server.control_addr(), "relay server listening");
    for (name, addr) in server.route_addrs() {
        info!(route = %addr, agent = %name, "visitor route");
    }
    server.serve().await
}
