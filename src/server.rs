//! Relay server (VPS side).
//!
//! Listens on one control port shared by all agents plus one visitor port per
//! route (`port -> agent name`). Visitors are paired with work connections
//! dialed by the routed agent, then both sides are spliced byte-for-byte.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

use crate::proto::{read_msg, valid_name, write_msg, Message};
use crate::transport::{ControlAcceptor, RelayStream, ServerControlTransport};

/// Timeout for the first frame on a control-port connection and for
/// LoginOk/WorkOk replies.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a visitor waits for its work connection before being closed.
pub const PAIR_TIMEOUT: Duration = Duration::from_secs(10);
/// Control connection read timeout (heartbeat is every 30s).
pub const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(90);
/// Default inclusive visitor port range.
pub const DEFAULT_VISITOR_PORTS: (u16, u16) = (12000, 12100);

#[derive(Debug, Clone)]
pub struct Route {
    /// Visitor listen address; port 0 binds an ephemeral port (tests/dev) and
    /// is exempt from the visitor port range check.
    pub addr: SocketAddr,
    /// Target agent name.
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub control_addr: SocketAddr,
    pub token: String,
    /// At least one route is required.
    pub routes: Vec<Route>,
    /// Inclusive allowed visitor port range, default (12000, 12100).
    pub visitor_ports: (u16, u16),
    /// Control-port transport (default: raw TCP).
    pub control_transport: ServerControlTransport,
}

pub struct Server {
    control_listener: TcpListener,
    route_listeners: Vec<(String, TcpListener)>,
    state: Arc<State>,
}

struct State {
    token: String,
    acceptor: ControlAcceptor,
    next_session: AtomicU64,
    generation: AtomicU64,
    /// name -> (login generation, handle)
    agents: Mutex<HashMap<String, (u64, AgentHandle)>>,
    /// session_id -> visitor waiting for its work connection
    pending: Mutex<HashMap<u64, PendingVisitor>>,
}

struct PendingVisitor {
    /// Agent name this session belongs to (from the route table).
    name: String,
    stream: TcpStream,
}

struct AgentHandle {
    tx: mpsc::Sender<Message>,
    shutdown: watch::Sender<bool>,
}

impl Server {
    /// Validate the config and bind all listeners. Supports port 0 so tests
    /// can discover the actual addresses via [`Server::control_addr`] and
    /// [`Server::route_addrs`].
    pub async fn bind(cfg: ServerConfig) -> Result<Server> {
        if cfg.routes.is_empty() {
            bail!("at least one route is required");
        }
        let (min, max) = cfg.visitor_ports;
        if min == 0 || min > max {
            bail!("invalid visitor port range: {min}-{max}");
        }
        let mut seen = HashSet::new();
        for r in &cfg.routes {
            if !valid_name(&r.name) {
                bail!("invalid route name: {:?}", r.name);
            }
            let port = r.addr.port();
            if port != 0 && (port < min || port > max) {
                bail!(
                    "route port {port} out of visitor range {min}-{max} (agent {})",
                    r.name
                );
            }
            // Port 0 routes bind distinct ephemeral ports, so they never
            // conflict with each other.
            if r.addr.port() != 0 && !seen.insert(r.addr) {
                bail!("duplicate route bind address: {}", r.addr);
            }
        }

        let acceptor = ControlAcceptor::build(&cfg.control_transport)?;

        let control_listener = TcpListener::bind(cfg.control_addr)
            .await
            .with_context(|| format!("bind control address {}", cfg.control_addr))?;
        let mut route_listeners = Vec::new();
        for r in &cfg.routes {
            let listener = TcpListener::bind(r.addr)
                .await
                .with_context(|| format!("bind route {} (agent {})", r.addr, r.name))?;
            route_listeners.push((r.name.clone(), listener));
        }

        let state = Arc::new(State {
            token: cfg.token,
            acceptor,
            next_session: AtomicU64::new(1),
            generation: AtomicU64::new(1),
            agents: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        });
        Ok(Server {
            control_listener,
            route_listeners,
            state,
        })
    }

    pub fn control_addr(&self) -> SocketAddr {
        self.control_listener.local_addr().expect("bound listener")
    }

    pub fn control_transport_desc(&self) -> String {
        self.state.acceptor.describe()
    }

    /// (agent name, actual visitor address) for every route, in config order.
    pub fn route_addrs(&self) -> Vec<(String, SocketAddr)> {
        self.route_listeners
            .iter()
            .map(|(name, l)| (name.clone(), l.local_addr().expect("bound listener")))
            .collect()
    }

    /// Run all accept loops forever. One task per listener; transient accept
    /// errors are logged and do not kill the server.
    pub async fn serve(self) -> Result<()> {
        let Server {
            control_listener,
            route_listeners,
            state,
        } = self;
        let mut set = JoinSet::new();
        set.spawn(accept_loop(control_listener, state.clone(), None));
        for (name, listener) in route_listeners {
            set.spawn(accept_loop(listener, state.clone(), Some(name)));
        }
        while let Some(res) = set.join_next().await {
            if let Err(e) = res {
                warn!(error = %e, "accept loop task failed");
            }
        }
        Ok(())
    }
}

async fn accept_loop(listener: TcpListener, state: Arc<State>, route_name: Option<String>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                match &route_name {
                    None => {
                        tokio::spawn(handle_control_conn(stream, state.clone()));
                    }
                    Some(name) => {
                        debug!(%peer, agent = %name, "visitor connected");
                        tokio::spawn(handle_visitor(stream, name.clone(), state.clone()));
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "accept failed");
                // Avoid busy-spinning on persistent resource errors (EMFILE...).
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Upgrade the connection (TLS/WebSocket if configured) and read the first
/// frame on the control port to decide its kind: `Login` (agent control
/// connection) or `Work` (per-session work connection).
async fn handle_control_conn(stream: TcpStream, state: Arc<State>) {
    let peer = stream.peer_addr().ok();
    let handshake = async {
        let (mut stream, forwarded_for) = state.acceptor.accept(stream).await?;
        let first = read_msg(&mut stream).await?;
        Ok::<_, anyhow::Error>((stream, forwarded_for, first))
    };
    let (stream, forwarded_for, first) =
        match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                debug!(?peer, error = %e, "control handshake failed");
                return;
            }
            Err(_) => {
                debug!(?peer, "control handshake timeout");
                return;
            }
        };
    match first {
        Message::Login { name, token } => {
            handle_login(stream, peer, forwarded_for, name, token, state).await
        }
        Message::Work {
            name,
            token,
            session_id,
        } => handle_work(stream, name, token, session_id, state).await,
        other => debug!(?peer, msg = ?other, "unexpected first message on control port"),
    }
}

async fn handle_login(
    stream: RelayStream,
    peer: Option<SocketAddr>,
    forwarded_for: Option<String>,
    name: String,
    token: String,
    state: Arc<State>,
) {
    if token != state.token {
        warn!(?peer, ?forwarded_for, agent = %name, "login rejected: invalid token");
        let mut stream = stream;
        let _ = write_msg(
            &mut stream,
            &Message::LoginErr {
                reason: "invalid token".into(),
            },
        )
        .await;
        return;
    }
    if !valid_name(&name) {
        warn!(?peer, ?forwarded_for, agent = %name, "login rejected: invalid name");
        let mut stream = stream;
        let _ = write_msg(
            &mut stream,
            &Message::LoginErr {
                reason: "invalid name".into(),
            },
        )
        .await;
        return;
    }

    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<Message>(64);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Dedicated writer task: serializes Pong replies and NewWork pushes.
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                m = rx.recv() => match m {
                    Some(m) => {
                        if write_msg(&mut wr, &m).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
            }
        }
    });

    // Register BEFORE sending LoginOk so a client that acts on LoginOk
    // immediately is guaranteed to find this agent in the table.
    let gen = state.generation.fetch_add(1, Ordering::Relaxed);
    {
        let mut agents = state.agents.lock().await;
        let handle = AgentHandle {
            tx: tx.clone(),
            shutdown: shutdown_tx.clone(),
        };
        if let Some((_, old)) = agents.insert(name.clone(), (gen, handle)) {
            let _ = old.shutdown.send(true);
            info!(agent = %name, "replaced previous control connection (same name)");
        }
    }
    if tx.send(Message::LoginOk).await.is_err() {
        cleanup_agent(&state, &name, gen).await;
        return;
    }
    info!(agent = %name, ?peer, ?forwarded_for, gen, "agent logged in");

    let mut shutdown_rx2 = shutdown_tx.subscribe();
    loop {
        tokio::select! {
            changed = shutdown_rx2.changed() => {
                if changed.is_err() || *shutdown_rx2.borrow() {
                    break;
                }
            }
            r = tokio::time::timeout(CONTROL_READ_TIMEOUT, read_msg(&mut rd)) => match r {
                Ok(Ok(Message::Ping)) => {
                    if tx.send(Message::Pong).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(Message::Pong)) => {}
                Ok(Ok(other)) => {
                    debug!(agent = %name, msg = ?other, "unexpected control message");
                    break;
                }
                Ok(Err(e)) => {
                    debug!(agent = %name, error = %e, "control connection closed");
                    break;
                }
                Err(_) => {
                    info!(agent = %name, "control heartbeat timeout");
                    break;
                }
            },
        }
    }

    cleanup_agent(&state, &name, gen).await;
    let _ = shutdown_tx.send(true);
    drop(tx);
    info!(agent = %name, gen, "agent control connection ended");
}

/// Remove the registration only if it still belongs to this login
/// (generation match), so a late cleanup never evicts a newer agent.
async fn cleanup_agent(state: &State, name: &str, gen: u64) {
    let mut agents = state.agents.lock().await;
    if let Some((g, _)) = agents.get(name) {
        if *g == gen {
            agents.remove(name);
        }
    }
}

enum Pairing {
    Paired(TcpStream),
    Unknown,
    WrongName(String),
}

async fn handle_work(
    mut stream: RelayStream,
    name: String,
    token: String,
    sid: u64,
    state: Arc<State>,
) {
    if token != state.token {
        warn!(agent = %name, sid, "work rejected: invalid token");
        let _ = write_msg(
            &mut stream,
            &Message::WorkErr {
                reason: "invalid token".into(),
            },
        )
        .await;
        return;
    }

    // Check ownership and remove atomically under one lock; never hold the
    // lock across network writes. A wrong-name attempt leaves pending intact
    // so the rightful agent can still pair.
    let pairing = {
        let mut pending = state.pending.lock().await;
        let owner = pending.get(&sid).map(|v| v.name.clone());
        match owner {
            None => Pairing::Unknown,
            Some(owner) if owner != name => Pairing::WrongName(owner),
            Some(_) => Pairing::Paired(pending.remove(&sid).expect("checked under lock").stream),
        }
    };
    let mut visitor = match pairing {
        Pairing::Unknown => {
            let _ = write_msg(
                &mut stream,
                &Message::WorkErr {
                    reason: "unknown or expired session".into(),
                },
            )
            .await;
            return;
        }
        Pairing::WrongName(owner) => {
            warn!(agent = %name, sid, expected = %owner, "work rejected: session belongs to another agent");
            let _ = write_msg(
                &mut stream,
                &Message::WorkErr {
                    reason: "session belongs to another agent".into(),
                },
            )
            .await;
            return;
        }
        Pairing::Paired(v) => v,
    };

    if write_msg(&mut stream, &Message::WorkOk).await.is_err() {
        return;
    }
    debug!(agent = %name, sid, "session paired");
    match copy_bidirectional(&mut stream, &mut visitor).await {
        Ok((up, down)) => debug!(agent = %name, sid, up, down, "session closed"),
        Err(e) => debug!(agent = %name, sid, error = %e, "session ended with error"),
    }
}

async fn handle_visitor(stream: TcpStream, route_name: String, state: Arc<State>) {
    let tx = {
        let agents = state.agents.lock().await;
        agents.get(&route_name).map(|(_, h)| h.tx.clone())
    };
    let Some(tx) = tx else {
        debug!(agent = %route_name, "no agent online; closing visitor");
        return; // dropping the stream closes the connection
    };

    let sid = state.next_session.fetch_add(1, Ordering::Relaxed);
    state.pending.lock().await.insert(
        sid,
        PendingVisitor {
            name: route_name.clone(),
            stream,
        },
    );

    // Pairing timeout: whoever removes first wins (pairing or timeout);
    // the loser's remove is a no-op.
    {
        let state2 = state.clone();
        let name2 = route_name.clone();
        tokio::spawn(async move {
            tokio::time::sleep(PAIR_TIMEOUT).await;
            if state2.pending.lock().await.remove(&sid).is_some() {
                debug!(agent = %name2, sid, "pair timeout; visitor closed");
            }
        });
    }

    if tx.send(Message::NewWork { session_id: sid }).await.is_err() {
        debug!(agent = %route_name, sid, "agent channel closed; removing pending visitor");
        state.pending.lock().await.remove(&sid);
    }
}
