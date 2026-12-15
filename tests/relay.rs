//! In-process integration tests: real TCP through server + agent, with echo
//! servers standing in for sshd. Each test gets its own server instance so
//! session ids start at 1 and can be asserted exactly.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::Engine as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustsshrelay::agent::{self, AgentConfig};
use rustsshrelay::proto::{read_msg, write_msg, Message};
use rustsshrelay::server::{Route, Server, ServerConfig, DEFAULT_VISITOR_PORTS};
use rustsshrelay::transport::{ServerControlTransport, ServerTlsConfig};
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
    start_server_with_transport(routes, ServerControlTransport::Tcp).await
}

async fn start_server_with_transport(
    routes: Vec<(&str, u16)>,
    control_transport: ServerControlTransport,
) -> (SocketAddr, Vec<(String, SocketAddr)>) {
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
        control_transport,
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
    let cfg = AgentConfig::new(name, server.to_string(), TOKEN, local.to_string());
    start_agent_cfg(cfg)
}

fn start_agent_cfg(cfg: AgentConfig) -> JoinHandle<()> {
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
        let cfg = AgentConfig::new("a1", control.to_string(), "wrong-token", echo.to_string());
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
            control_transport: ServerControlTransport::Tcp,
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

// ---------------------------------------------------------------------------
// WebSocket (`ws://`), native TLS (`wss://`), and HTTP CONNECT proxy tests
// ---------------------------------------------------------------------------

/// Generate an in-memory self-signed CA + end-entity server certificate with
/// `SAN = IP:<ip>`, matching the no-domain VPS IP deployment workflow.
fn generate_ip_cert_bundle(ip: &str) -> (Vec<u8>, ServerTlsConfig) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "RustSSHRelay Test Root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);

    let mut ee_params = CertificateParams::new(vec![ip.to_string()]).unwrap();
    ee_params.is_ca = IsCa::ExplicitNoCa;
    ee_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    ee_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut ee_dn = DistinguishedName::new();
    ee_dn.push(DnType::CommonName, ip);
    ee_params.distinguished_name = ee_dn;
    let ee_key = KeyPair::generate().unwrap();
    let ee_cert = ee_params.signed_by(&ee_key, &issuer).unwrap();

    (
        ca_cert.pem().into_bytes(),
        ServerTlsConfig {
            cert_pem: ee_cert.pem().into_bytes(),
            key_pem: ee_key.serialize_pem().into_bytes(),
        },
    )
}

#[derive(Clone)]
enum MockProxyPolicy {
    AllowAll,
    RequireBasic { user: String, pass: String },
    RejectForbidden,
}

/// Minimal in-process HTTP `CONNECT` proxy for integration tests.
/// Records every requested CONNECT authority so tests can verify traffic went
/// through the proxy.
async fn start_mock_proxy(policy: MockProxyPolicy) -> (SocketAddr, Arc<StdMutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(StdMutex::new(Vec::<String>::new()));
    let seen_bg = seen.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let policy = policy.clone();
            let seen_conn = seen_bg.clone();
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut b = [0u8; 1];
                loop {
                    match client.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => {
                            req_buf.push(b[0]);
                            if req_buf.ends_with(b"\r\n\r\n") || req_buf.len() > 8192 {
                                break;
                            }
                        }
                    }
                }
                let text = String::from_utf8_lossy(&req_buf);
                let mut lines = text.lines();
                let first_line = lines.next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("").to_string();
                if method != "CONNECT" || target.is_empty() {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                }
                seen_conn.lock().unwrap().push(target.clone());

                match &policy {
                    MockProxyPolicy::RejectForbidden => {
                        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                        return;
                    }
                    MockProxyPolicy::RequireBasic { user, pass } => {
                        let expected = format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD
                                .encode(format!("{user}:{pass}"))
                        );
                        let authed = lines.any(|line| {
                            line.split_once(':').is_some_and(|(k, v)| {
                                k.eq_ignore_ascii_case("proxy-authorization")
                                    && v.trim() == expected
                            })
                        });
                        if !authed {
                            let _ = client
                                .write_all(
                                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\n\r\n",
                                )
                                .await;
                            return;
                        }
                    }
                    MockProxyPolicy::AllowAll => {}
                }

                let Ok(mut upstream) = TcpStream::connect(&target).await else {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = upstream.set_nodelay(true);
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_multi_agent_routing_and_large_payload() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let echo1 = start_echo(b"W1").await;
        let echo2 = start_echo(b"W2").await;
        let (control, addrs) = start_server_with_transport(
            vec![("a1", 0), ("a2", 0)],
            ServerControlTransport::Ws {
                path: "/relay".into(),
                tls: None,
                ping_interval: Some(Duration::from_millis(50)),
            },
        )
        .await;
        let r1 = route_addr(&addrs, "a1");
        let r2 = route_addr(&addrs, "a2");
        let ws_url = format!("ws://{control}/relay");

        let mut cfg1 = AgentConfig::new("a1", ws_url.clone(), TOKEN, echo1.to_string());
        cfg1.no_proxy = true;
        cfg1.ws_ping_interval = Some(Duration::from_millis(50));
        let mut cfg2 = AgentConfig::new("a2", ws_url, TOKEN, echo2.to_string());
        cfg2.no_proxy = true;
        cfg2.ws_ping_interval = Some(Duration::from_millis(50));

        let agent1 = start_agent_cfg(cfg1);
        let _agent2 = start_agent_cfg(cfg2);
        wait_ready(r1, b"W1").await;
        wait_ready(r2, b"W2").await;

        // 1 MiB transfer through ws:// while periodic WS Pings are firing.
        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let s1 = connect_visitor(r1, b"W1").await;
        let (mut r, mut w) = s1.into_split();
        let expected = payload.clone();
        let writer = tokio::spawn(async move {
            w.write_all(&payload).await.unwrap();
        });
        let mut buf = vec![0u8; expected.len()];
        r.read_exact(&mut buf).await.unwrap();
        writer.await.unwrap();
        assert_eq!(buf, expected);

        // Fault isolation across agents over ws://.
        agent1.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut dead = TcpStream::connect(r1).await.unwrap();
        let mut z = [0u8; 8];
        assert_eq!(dead.read(&mut z).await.unwrap(), 0);
        let mut s2 = connect_visitor(r2, b"W2").await;
        roundtrip(&mut s2, b"ws-a2-alive").await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wss_native_tls_ip_san_end_to_end() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (ca_pem, server_tls) = generate_ip_cert_bundle("127.0.0.1");
        let echo = start_echo(b"T").await;
        let (control, addrs) = start_server_with_transport(
            vec![("ip-a", 0)],
            ServerControlTransport::Ws {
                path: "/ws".into(),
                tls: Some(server_tls),
                ping_interval: Some(Duration::from_secs(30)),
            },
        )
        .await;
        let visitor_addr = route_addr(&addrs, "ip-a");
        let wss_url = format!("wss://{control}/ws");

        // 1. Without matching CA cert, agent MUST fail TLS verification.
        let mut untrusted_cfg = AgentConfig::new("ip-a", wss_url.clone(), TOKEN, echo.to_string());
        untrusted_cfg.no_proxy = true;
        let bad_agent = start_agent_cfg(untrusted_cfg);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut probe = TcpStream::connect(visitor_addr).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            probe.read(&mut buf).await.unwrap(),
            0,
            "untrusted self-signed IP cert must not register"
        );
        bad_agent.abort();

        // 2. With matching CA cert (IP SAN verification), full relay works.
        let mut trusted_cfg = AgentConfig::new("ip-a", wss_url, TOKEN, echo.to_string());
        trusted_cfg.no_proxy = true;
        trusted_cfg.ca_cert_pem = Some(ca_pem);
        let _good_agent = start_agent_cfg(trusted_cfg);
        wait_ready(visitor_addr, b"T").await;

        let mut s = connect_visitor(visitor_addr, b"T").await;
        roundtrip(&mut s, b"hello wss ip san").await;

        // Verify TCP half-close works cleanly over wss:// without truncating echo reply.
        let mut hc = connect_visitor(visitor_addr, b"T").await;
        hc.write_all(b"half-close-payload").await.unwrap();
        hc.shutdown().await.unwrap();
        let mut reply = Vec::new();
        hc.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"half-close-payload");
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wss_through_http_connect_proxy() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (ca_pem, server_tls) = generate_ip_cert_bundle("127.0.0.1");
        let echo = start_echo(b"P").await;
        let (control, addrs) = start_server_with_transport(
            vec![("corp-a", 0)],
            ServerControlTransport::Ws {
                path: "/tunnel".into(),
                tls: Some(server_tls),
                ping_interval: Some(Duration::from_secs(30)),
            },
        )
        .await;
        let visitor_addr = route_addr(&addrs, "corp-a");
        let wss_url = format!("wss://{control}/tunnel");

        // 0. Open (no-auth) HTTP CONNECT proxy -> succeeds and records CONNECT traffic.
        let (open_proxy_addr, open_seen) = start_mock_proxy(MockProxyPolicy::AllowAll).await;
        let mut open_cfg = AgentConfig::new("corp-a", wss_url.clone(), TOKEN, echo.to_string());
        open_cfg.proxy = Some(format!("http://{open_proxy_addr}"));
        open_cfg.ca_cert_pem = Some(ca_pem.clone());
        let open_agent = start_agent_cfg(open_cfg);
        wait_ready(visitor_addr, b"P").await;
        let mut s0 = connect_visitor(visitor_addr, b"P").await;
        roundtrip(&mut s0, b"via-open-proxy").await;
        assert!(
            open_seen
                .lock()
                .unwrap()
                .iter()
                .filter(|t| *t == &control.to_string())
                .count()
                >= 2
        );
        open_agent.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 1. Proxy with Basic auth: missing credentials -> 407 -> agent cannot register.
        let (auth_proxy_addr, auth_seen) = start_mock_proxy(MockProxyPolicy::RequireBasic {
            user: "alice".into(),
            pass: "p@ss".into(),
        })
        .await;
        let mut no_cred = AgentConfig::new("corp-a", wss_url.clone(), TOKEN, echo.to_string());
        no_cred.proxy = Some(format!("http://{auth_proxy_addr}"));
        no_cred.ca_cert_pem = Some(ca_pem.clone());
        let bad_agent = start_agent_cfg(no_cred);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut probe = TcpStream::connect(visitor_addr).await.unwrap();
        let mut b = [0u8; 8];
        assert_eq!(probe.read(&mut b).await.unwrap(), 0);
        assert!(
            !auth_seen.lock().unwrap().is_empty(),
            "agent must have contacted proxy"
        );
        bad_agent.abort();

        // 2. Proxy with Basic auth + URL-encoded password -> succeeds!
        let mut authed = AgentConfig::new("corp-a", wss_url.clone(), TOKEN, echo.to_string());
        authed.proxy = Some(format!("http://alice:p%40ss@{auth_proxy_addr}"));
        authed.ca_cert_pem = Some(ca_pem.clone());
        let good_agent = start_agent_cfg(authed);
        wait_ready(visitor_addr, b"P").await;

        let mut s = connect_visitor(visitor_addr, b"P").await;
        roundtrip(&mut s, b"via-basic-auth-proxy").await;
        // Both control and work connections must have gone through CONNECT.
        let targets = auth_seen.lock().unwrap().clone();
        assert!(
            targets
                .iter()
                .filter(|t| *t == &control.to_string())
                .count()
                >= 2,
            "expected control + work CONNECT targets, got {targets:?}"
        );
        good_agent.abort();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 3. Proxy returning 403 Forbidden -> cleanly rejected.
        let (forbid_addr, forbid_seen) = start_mock_proxy(MockProxyPolicy::RejectForbidden).await;
        let mut forbid_cfg = AgentConfig::new("corp-a", wss_url, TOKEN, echo.to_string());
        forbid_cfg.proxy = Some(format!("http://{forbid_addr}"));
        forbid_cfg.ca_cert_pem = Some(ca_pem);
        let _forbid_agent = start_agent_cfg(forbid_cfg);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut probe2 = TcpStream::connect(visitor_addr).await.unwrap();
        assert_eq!(probe2.read(&mut b).await.unwrap(), 0);
        assert!(!forbid_seen.lock().unwrap().is_empty());
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_wrong_path_returns_404_and_invalid_ws_config_rejected() {
    tokio::time::timeout(Duration::from_secs(15), async {
        // Invalid ws_path (missing leading '/') rejected at bind time.
        let bad_path_cfg = ServerConfig {
            control_addr: "127.0.0.1:0".parse().unwrap(),
            token: TOKEN.into(),
            routes: vec![Route {
                addr: "127.0.0.1:0".parse().unwrap(),
                name: "a1".into(),
            }],
            visitor_ports: DEFAULT_VISITOR_PORTS,
            control_transport: ServerControlTransport::Ws {
                path: "ws".into(),
                tls: None,
                ping_interval: None,
            },
        };
        assert!(Server::bind(bad_path_cfg).await.is_err());

        // Valid ws server on /secret-ws rejects /wrong with HTTP 404.
        let (control, _addrs) = start_server_with_transport(
            vec![("a1", 0)],
            ServerControlTransport::Ws {
                path: "/secret-ws".into(),
                tls: None,
                ping_interval: None,
            },
        )
        .await;
        let mut raw = TcpStream::connect(control).await.unwrap();
        raw.write_all(
            b"GET /wrong HTTP/1.1\r\n\
              Host: 127.0.0.1\r\n\
              Upgrade: websocket\r\n\
              Connection: Upgrade\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              Sec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 256];
        let n = raw.read(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp[..n]);
        assert!(
            resp_str.starts_with("HTTP/1.1 404"),
            "expected HTTP 404 for wrong WS path, got: {resp_str:?}"
        );
    })
    .await
    .expect("test timed out");
}
