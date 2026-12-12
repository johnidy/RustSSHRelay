//! Relay agent (machine A side).
//!
//! Dials out to the relay control port (NAT traversal), keeps the control
//! connection alive with heartbeats, reconnects with exponential backoff, and
//! for every `NewWork` bridges a fresh work connection to the local sshd.

use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rand::Rng;
use tokio::io::copy_bidirectional;
use tokio::net::tcp::OwnedReadHalf;
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::proto::{read_msg, write_msg, Message};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
pub const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(90);
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(30);
/// A connection that stayed up longer than this resets the backoff.
pub const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// This machine's name, unique across the fleet.
    pub name: String,
    /// Relay control address "host:port"; re-resolved on every reconnect.
    pub server: String,
    pub token: String,
    /// Local sshd address, default "127.0.0.1:22".
    pub local: String,
}

/// Aborts the wrapped task on drop so that cancelling `connect_and_serve`
/// (runtime shutdown, test abort) also tears down the heartbeat task — and
/// with it the whole control socket, letting the server see EOF promptly.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Run forever: connect, serve, reconnect with exponential backoff + jitter.
pub async fn run(cfg: AgentConfig) -> Result<()> {
    let mut backoff = BACKOFF_INITIAL;
    loop {
        let started = Instant::now();
        match connect_and_serve(&cfg).await {
            Ok(()) => info!(agent = %cfg.name, "control connection closed; reconnecting"),
            Err(e) => {
                warn!(agent = %cfg.name, error = %e, "control connection failed; reconnecting")
            }
        }
        if started.elapsed() > BACKOFF_RESET_AFTER {
            backoff = BACKOFF_INITIAL;
        }
        let jitter = rand::thread_rng().gen_range(0.0..0.5);
        let delay = backoff.mul_f64(1.0 + jitter);
        info!(agent = %cfg.name, delay_ms = delay.as_millis() as u64, "reconnect backoff");
        tokio::time::sleep(delay).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

async fn connect_and_serve(cfg: &AgentConfig) -> Result<()> {
    let addr = tokio::net::lookup_host(&cfg.server)
        .await
        .with_context(|| format!("resolve server {}", cfg.server))?
        .next()
        .context("server address resolved to nothing")?;
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("connect to relay {addr}"))?;
    stream.set_nodelay(true)?;

    write_msg(
        &mut stream,
        &Message::Login {
            name: cfg.name.clone(),
            token: cfg.token.clone(),
        },
    )
    .await?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_msg(&mut stream)).await {
        Ok(Ok(Message::LoginOk)) => {}
        Ok(Ok(Message::LoginErr { reason })) => bail!("login rejected: {reason}"),
        Ok(Ok(other)) => bail!("unexpected handshake reply: {other:?}"),
        Ok(Err(e)) => return Err(e).context("read login reply"),
        Err(_) => bail!("login reply timeout"),
    }
    info!(agent = %cfg.name, %addr, "logged in to relay");

    let (mut rd, mut wr) = stream.into_split();
    // On the control connection the agent only ever sends Ping, so the write
    // half can move into the heartbeat task without a channel.
    let heartbeat = tokio::spawn(async move {
        let mut interval = tokio::time::interval(HEARTBEAT_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            if write_msg(&mut wr, &Message::Ping).await.is_err() {
                break;
            }
        }
    });

    let _heartbeat_guard = AbortOnDrop(heartbeat);
    read_loop(cfg, &mut rd).await
}

async fn read_loop(cfg: &AgentConfig, rd: &mut OwnedReadHalf) -> Result<()> {
    loop {
        match tokio::time::timeout(CONTROL_READ_TIMEOUT, read_msg(rd)).await {
            Ok(Ok(Message::NewWork { session_id })) => {
                let cfg2 = cfg.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_work(&cfg2, session_id).await {
                        warn!(agent = %cfg2.name, sid = session_id, error = %e, "work session failed");
                    }
                });
            }
            Ok(Ok(Message::Pong)) => {}
            Ok(Ok(other)) => debug!(msg = ?other, "unexpected control message"),
            Ok(Err(e)) => return Err(e).context("control connection read"),
            Err(_) => bail!("control heartbeat timeout (no message for 90s)"),
        }
    }
}

async fn handle_work(cfg: &AgentConfig, sid: u64) -> Result<()> {
    // Dial the local sshd first: if it is down, do not open a work connection
    // at all; the server's pair timeout closes the visitor.
    let mut local = TcpStream::connect(&cfg.local)
        .await
        .with_context(|| format!("dial local service {}", cfg.local))?;
    local.set_nodelay(true)?;

    let addr = tokio::net::lookup_host(&cfg.server)
        .await
        .with_context(|| format!("resolve server {}", cfg.server))?
        .next()
        .context("server address resolved to nothing")?;
    let mut work = TcpStream::connect(addr)
        .await
        .with_context(|| format!("work connect to relay {addr}"))?;
    work.set_nodelay(true)?;

    write_msg(
        &mut work,
        &Message::Work {
            name: cfg.name.clone(),
            token: cfg.token.clone(),
            session_id: sid,
        },
    )
    .await?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_msg(&mut work)).await {
        Ok(Ok(Message::WorkOk)) => {}
        Ok(Ok(Message::WorkErr { reason })) => bail!("work rejected: {reason}"),
        Ok(Ok(other)) => bail!("unexpected work reply: {other:?}"),
        Ok(Err(e)) => return Err(e).context("read work reply"),
        Err(_) => bail!("work reply timeout"),
    }

    let (up, down) = copy_bidirectional(&mut local, &mut work)
        .await
        .with_context(|| format!("splice session {sid}"))?;
    debug!(agent = %cfg.name, sid, up, down, "session closed");
    Ok(())
}
