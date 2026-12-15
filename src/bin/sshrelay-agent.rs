//! sshrelay-agent: machine-A-side agent (classic raw TCP mode). See docs/ for the design documents.

use anyhow::{bail, Result};
use clap::Parser;
use rustsshrelay::agent::{run, AgentConfig};
use rustsshrelay::proto::valid_name;
use rustsshrelay::VERSION;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "sshrelay-agent",
    version,
    about = "RustSSHRelay agent (machine A side, TCP mode): registers with the relay and bridges SSH to the local sshd"
)]
struct Args {
    /// This machine's name, unique across the fleet ([A-Za-z0-9._-]{1,64})
    #[arg(long, env = "SSHRELAY_NAME")]
    name: String,

    /// Relay control address (host:port)
    #[arg(long, env = "SSHRELAY_SERVER")]
    server: String,

    /// Pre-shared token; prefer the SSHRELAY_TOKEN env var over the command line
    #[arg(long, env = "SSHRELAY_TOKEN", hide_env_values = true)]
    token: String,

    /// Local sshd address
    #[arg(long, default_value = "127.0.0.1:22")]
    local: String,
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
    info!(version = VERSION, agent = %args.name, server = %args.server, local = %args.local, "sshrelay-agent starting");
    run(AgentConfig::new(
        args.name,
        args.server,
        args.token,
        args.local,
    ))
    .await
}
