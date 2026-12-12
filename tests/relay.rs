//! In-process integration tests: real TCP through server + agent, with echo
//! servers standing in for sshd. Each test gets its own server instance so
//! session ids start at 1 and can be asserted exactly.

use std::net::SocketAddr;
use std::time::Duration;

use rustsshrelay::agent::{self, AgentConfig};
use rustsshrelay::proto::{read_msg, write_msg, Message};
use rustsshrelay::server::{Route, Server, ServerConfig, DEFAULT_VISITOR_PORTS};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const TOKEN: &str = "test-token";

/// Echo server that first sends `marker` (identifying the backend), then
/// echoes everything it receives.
async fn start_echo(marker: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if !marker.is_empty() {
                    let _ = s.write_all(marker).await;
                }
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// Server with ephemeral ports (0 is exempt from the visitor range check).
/// Returns (control addr, [(name, visitor addr)]).
async fn start_server(routes: Vec<(&str, u16)>) -> (SocketAddr, Vec<(String, SocketAddr)>) {
    let cfg = ServerConfig {
        control_addr: "127.0.0.1:0".parse().unwrap(),
        token: TOKEN.into(),
        routes: routes
            .into_iter()
            .map(|(name, port)| Route {
                addr: SocketAddr::from(([127, 0, 0, 1], port)),
                name: name.into(),
            })
            .collect(),
        visitor_ports: DEFAULT_VISITOR_PORTS,
    };
    let server = Server::bind(cfg).await.unwrap();
    let control = server.control_addr();
    let addrs = server.route_addrs();
    tokio::spawn(server.serve());
    (control, addrs)
}

fn route_addr(addrs: &[(String, SocketAddr)], name: &str) -> SocketAddr {
    addrs
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| panic!("no route {name}"))
        .1
}

fn start_agent(name: &str, server: SocketAddr, local: SocketAddr) -> JoinHandle<()> {
    let cfg = AgentConfig {
        name: name.into(),
        server: server.to_string(),
        token: TOKEN.into(),
        local: local.to_string(),
    };
    tokio::spawn(async move {
        let _ = agent::run(cfg).await;
    })
}

/// A test-held control connection that logs in but never answers NewWork,
/// used to create deterministic pending sessions and replacement scenarios.
async fn lazy_agent(name: &str, server: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(server).await.unwrap();
    write_msg(
        &mut s,
        &Message::Login {
            name: name.into(),
            token: TOKEN.into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(read_msg(&mut s).await.unwrap(), Message::LoginOk));
    s
}

/// Connect to a visitor port, verify the backend marker, and check one echo
/// roundtrip. Retries until the full path works or the deadline passes.
async fn wait_ready(addr: SocketAddr, marker: &[u8]) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        // Per-attempt timeout: a probe landing on a stale registration (agent
        // just died, work conn never comes) must not stall the loop until the
        // server's 10s pair timeout.
        let attempt = async {
            let mut s = TcpStream::connect(addr).await.ok()?;
            let mut m = vec![0u8; marker.len()];
            s.read_exact(&mut m).await.ok()?;
            if m != marker {
                return None;
            }
            s.write_all(b"probe").await.ok()?;
            let mut p = [0u8; 5];
            s.read_exact(&mut p).await.ok()?;
            (&p == b"probe").then_some(())
        };
        if tokio::time::timeout(Duration::from_secs(1), attempt)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("agent not ready at {addr}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Connect and consume the backend marker, leaving a clean echo channel.
async fn connect_visitor(addr: SocketAddr, marker: &[u8]) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut m = vec![0u8; marker.len()];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, marker);
    s
}

async fn roundtrip(s: &mut TcpStream, payload: &[u8]) {
    s.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_through_relay() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = start_echo(b"E").await;
        let (control, addrs) = start_server(vec![("a1", 0)]).await;
        let _agent = start_agent("a1", control, echo);
        let visitor_addr = route_addr(&addrs, "a1");
        wait_ready(visitor_addr, b"E").await;

        let mut s = connect_visitor(visitor_addr, b"E").await;
        roundtrip(&mut s, b"hello relay").await;
        roundtrip(&mut s, &[0u8, 255, 1, 254, 42]).await;
        roundtrip(&mut s, &vec![7u8; 4096]).await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_sessions() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = start_echo(b"E").await;
        let (control, addrs) = start_server(vec![("a1", 0)]).await;
        let _agent = start_agent("a1", control, echo);
        let visitor_addr = route_addr(&addrs, "a1");
        wait_ready(visitor_addr, b"E").await;

        let mut handles = Vec::new();
        for i in 0..8 {
            handles.push(tokio::spawn(async move {
                let mut s = connect_visitor(visitor_addr, b"E").await;
                let payload = format!("session-{i}-payload").into_bytes();
                roundtrip(&mut s, &payload).await;
                roundtrip(&mut s, &payload).await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_payload() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let echo = start_echo(b"E").await;
        let (control, addrs) = start_server(vec![("a1", 0)]).await;
        let _agent = start_agent("a1", control, echo);
        let visitor_addr = route_addr(&addrs, "a1");
        wait_ready(visitor_addr, b"E").await;

        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let s = connect_visitor(visitor_addr, b"E").await;
        let (mut r, mut w) = s.into_split();
        let expected = payload.clone();
        // Write and read concurrently: a sequential write-then-read of 1 MiB
        // would deadlock once TCP buffers fill.
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
        });
        let mut buf = vec![0u8; expected.len()];
        r.read_exact(&mut buf).await.unwrap();
        writer.await.unwrap();
        assert_eq!(buf, expected);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_agent_token() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = start_echo(b"E").await;
        let (control, addrs) = start_server(vec![("a1", 0)]).await;
        let cfg = AgentConfig {
            name: "a1".into(),
            server: control.to_string(),
            token: "wrong-token".into(),
            local: echo.to_string(),
        };
        let _agent = tokio::spawn(async move {
            let _ = agent::run(cfg).await;
        });
        // Give the agent time to attempt (and fail) login.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let visitor_addr = route_addr(&addrs, "a1");
        let mut s = TcpStream::connect(visitor_addr).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(s.read(&mut buf).await.unwrap(), 0, "visitor must get EOF");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_agent_closes_visitor() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (_control, addrs) = start_server(vec![("ghost", 0)]).await;
        let mut s = TcpStream::connect(route_addr(&addrs, "ghost"))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(s.read(&mut buf).await.unwrap(), 0, "visitor must get EOF");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_reconnect() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo = start_echo(b"E").await;
        let (control, addrs) = start_server(vec![("a1", 0)]).await;
        let visitor_addr = route_addr(&addrs, "a1");
        let agent1 = start_agent("a1", control, echo);
        wait_ready(visitor_addr, b"E").await;

        agent1.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _agent2 = start_agent("a1", control, echo);
        wait_ready(visitor_addr, b"E").await;
        let mut s = connect_visitor(visitor_addr, b"E").await;
        roundtrip(&mut s, b"after reconnect").await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_agent_routing() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let echo1 = start_echo(b"A1").await;
        let echo2 = start_echo(b"A2").await;
        let (control, addrs) = start_server(vec![("a1", 0), ("a2", 0)]).await;
        let r1 = route_addr(&addrs, "a1");
        let r2 = route_addr(&addrs, "a2");
        let agent1 = start_agent("a1", control, echo1);
        let _agent2 = start_agent("a2", control, echo2);
        wait_ready(r1, b"A1").await;
        wait_ready(r2, b"A2").await;

        // Each port lands on its own backend.
        let mut s1 = connect_visitor(r1, b"A1").await;
        let mut s2 = connect_visitor(r2, b"A2").await;
        roundtrip(&mut s1, b"to-a1").await;
        roundtrip(&mut s2, b"to-a2").await;

        // Fault isolation: a1 goes down, a2 keeps working.
        agent1.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut dead = TcpStream::connect(r1).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(dead.read(&mut buf).await.unwrap(), 0);
        roundtrip(&mut s2, b"a2-still-alive").await;
        let mut s2new = connect_visitor(r2, b"A2").await;
        roundtrip(&mut s2new, b"a2-new-session").await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_agent_work_rejected() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (control, addrs) = start_server(vec![("a1", 0), ("a2", 0)]).await;
        let r1 = route_addr(&addrs, "a1");
        let mut lazy = lazy_agent("a1", control).await;

        // Visitor creates pending session sid=1; the lazy agent ignores NewWork.
        let mut visitor = TcpStream::connect(r1).await.unwrap();
        let sid = match read_msg(&mut lazy).await.unwrap() {
            Message::NewWork { session_id } => session_id,
            other => panic!("expected NewWork, got {other:?}"),
        };
        assert_eq!(sid, 1);

        // Attacker holding the shared token claims another agent's name.
        let mut atk = TcpStream::connect(control).await.unwrap();
        write_msg(
            &mut atk,
            &Message::Work {
                name: "a2".into(),
                token: TOKEN.into(),
                session_id: sid,
            },
        )
        .await
        .unwrap();
        match read_msg(&mut atk).await.unwrap() {
            Message::WorkErr { reason } => {
                assert_eq!(reason, "session belongs to another agent");
            }
            other => panic!("expected WorkErr, got {other:?}"),
        }

        // The rightful agent can still pair: pending was left intact.
        let mut work = TcpStream::connect(control).await.unwrap();
        write_msg(
            &mut work,
            &Message::Work {
                name: "a1".into(),
                token: TOKEN.into(),
                session_id: sid,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_msg(&mut work).await.unwrap(),
            Message::WorkOk
        ));

        // Verify the splice in both directions (test plays the sshd side).
        visitor.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        work.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        work.write_all(b"world").await.unwrap();
        visitor.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacement_closes_old_control() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let (control, _addrs) = start_server(vec![("a1", 0), ("a2", 0)]).await;
        let mut old = lazy_agent("a1", control).await;
        let mut other = lazy_agent("a2", control).await;
        let mut new = lazy_agent("a1", control).await;

        // Same-name replacement closes the old control connection...
        let mut buf = [0u8; 1];
        assert!(matches!(old.read(&mut buf).await, Ok(0) | Err(_)));
        // ...while the new one and other names keep working.
        write_msg(&mut new, &Message::Ping).await.unwrap();
        assert!(matches!(read_msg(&mut new).await.unwrap(), Message::Pong));
        write_msg(&mut other, &Message::Ping).await.unwrap();
        assert!(matches!(read_msg(&mut other).await.unwrap(), Message::Pong));
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_port_validation() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let base = ServerConfig {
            control_addr: "127.0.0.1:0".parse().unwrap(),
            token: TOKEN.into(),
            routes: vec![],
            visitor_ports: DEFAULT_VISITOR_PORTS,
        };

        // Out-of-range port rejected.
        let mut cfg = base.clone();
        cfg.routes = vec![Route {
            addr: "127.0.0.1:2222".parse().unwrap(),
            name: "a1".into(),
        }];
        assert!(Server::bind(cfg).await.is_err());

        // Duplicate bind address rejected (checked before binding).
        let mut cfg = base.clone();
        cfg.routes = vec![
            Route {
                addr: "127.0.0.1:12000".parse().unwrap(),
                name: "a1".into(),
            },
            Route {
                addr: "127.0.0.1:12000".parse().unwrap(),
                name: "a2".into(),
            },
        ];
        assert!(Server::bind(cfg).await.is_err());

        // Port 0 is exempt.
        let mut cfg = base.clone();
        cfg.routes = vec![Route {
            addr: "127.0.0.1:0".parse().unwrap(),
            name: "a1".into(),
        }];
        assert!(Server::bind(cfg).await.is_ok());

        // A custom range makes 2222 legal.
        let mut cfg = base.clone();
        cfg.visitor_ports = (2222, 2222);
        cfg.routes = vec![Route {
            addr: "127.0.0.1:2222".parse().unwrap(),
            name: "a1".into(),
        }];
        assert!(Server::bind(cfg).await.is_ok());

        // Empty route table rejected.
        assert!(Server::bind(base).await.is_err());
    })
    .await
    .expect("test timed out");
}
