//! Pluggable control/work transport layer: raw TCP, WebSocket (`ws://`),
//! WebSocket over TLS (`wss://`), and HTTP `CONNECT` proxy tunneling.
//!
//! Both sides expose a uniform [`RelayStream`] implementing `AsyncRead + AsyncWrite`,
//! so the framed control protocol ([`crate::proto`]) and `copy_bidirectional`
//! splicing work identically across all transports.

use std::fmt;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use base64::Engine as _;
use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
use percent_encoding::percent_decode_str;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{client, server, TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::error::ProtocolError;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::http::StatusCode;
use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::WebSocketStream;
use tracing::debug;
use url::{Host, Url};

/// Maximum single WebSocket message size accepted (1 MiB).
pub const MAX_WS_MESSAGE_SIZE: usize = 1024 * 1024;
/// Maximum single WebSocket frame size accepted (256 KiB).
pub const MAX_WS_FRAME_SIZE: usize = 256 * 1024;
/// Maximum bytes written per WebSocket Binary message (32 KiB).
pub const MAX_WS_WRITE_CHUNK: usize = 32 * 1024;
/// Default WebSocket upgrade path on the server.
pub const DEFAULT_WS_PATH: &str = "/ws";
/// Default WebSocket protocol-level Ping interval to keep idle tunnels alive
/// behind reverse proxies, CDNs, and corporate HTTP proxies.
pub const DEFAULT_WS_PING_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound on HTTP `CONNECT` proxy response headers (16 KiB).
const MAX_PROXY_HEADER_LEN: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Configuration types
// ---------------------------------------------------------------------------

/// PEM-encoded TLS certificate chain and private key for the relay server.
#[derive(Clone)]
pub struct ServerTlsConfig {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl fmt::Debug for ServerTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTlsConfig")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

impl ServerTlsConfig {
    /// Load certificate chain and private key PEM files from disk.
    pub fn from_files(cert_path: impl AsRef<Path>, key_path: impl AsRef<Path>) -> Result<Self> {
        let cert_path = cert_path.as_ref();
        let key_path = key_path.as_ref();
        let cert_pem = std::fs::read(cert_path)
            .with_context(|| format!("read TLS cert {}", cert_path.display()))?;
        let key_pem = std::fs::read(key_path)
            .with_context(|| format!("read TLS key {}", key_path.display()))?;
        Ok(Self { cert_pem, key_pem })
    }
}

/// Control-port transport configured on the relay server.
#[derive(Debug, Clone, Default)]
pub enum ServerControlTransport {
    /// Classic raw TCP framed protocol (default, backward compatible).
    #[default]
    Tcp,
    /// WebSocket transport (`ws://` when `tls` is `None`, native `wss://` when `Some`).
    Ws {
        /// Exact HTTP upgrade path (must start with `/`, e.g. `"/ws"`).
        path: String,
        /// Optional server-side TLS termination.
        tls: Option<ServerTlsConfig>,
        /// Periodic WebSocket protocol-level Ping interval (`None` disables).
        ping_interval: Option<Duration>,
    },
}

/// Host component of a relay or proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    Domain(String),
    Ip(IpAddr),
}

impl TargetHost {
    /// Format `host:port` suitable for HTTP `CONNECT` and `Host` headers
    /// (wrapping IPv6 literals in brackets).
    pub fn authority(&self, port: u16) -> String {
        match self {
            TargetHost::Domain(d) => format!("{d}:{port}"),
            TargetHost::Ip(IpAddr::V4(ip)) => format!("{ip}:{port}"),
            TargetHost::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{port}"),
        }
    }

    fn to_server_name(&self) -> Result<ServerName<'static>> {
        match self {
            TargetHost::Domain(d) => ServerName::try_from(d.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server DNS name: {d:?}")),
            TargetHost::Ip(ip) => Ok(ServerName::IpAddress((*ip).into())),
        }
    }
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetHost::Domain(d) => f.write_str(d),
            TargetHost::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Parsed relay endpoint for the agent (`--server`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerEndpoint {
    Tcp {
        addr: String,
    },
    Ws {
        tls: bool,
        host: TargetHost,
        port: u16,
        url: String,
    },
}

impl ServerEndpoint {
    /// Parse `"host:port"`, `"tcp://host:port"`, `"ws://..."`, or `"wss://..."`.
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            bail!("server address must not be empty");
        }
        if s.starts_with("ws://") || s.starts_with("wss://") {
            let url =
                Url::parse(s).with_context(|| format!("invalid WebSocket server URL: {s}"))?;
            let tls = url.scheme() == "wss";
            if !url.username().is_empty() || url.password().is_some() {
                bail!("server URL must not contain credentials");
            }
            let host = match url.host() {
                Some(Host::Domain(d)) if !d.is_empty() => TargetHost::Domain(d.to_string()),
                Some(Host::Ipv4(ip)) => TargetHost::Ip(IpAddr::V4(ip)),
                Some(Host::Ipv6(ip)) => TargetHost::Ip(IpAddr::V6(ip)),
                _ => bail!("server URL missing host: {s}"),
            };
            let port = url
                .port_or_known_default()
                .context("server URL missing port")?;
            Ok(ServerEndpoint::Ws {
                tls,
                host,
                port,
                url: url.to_string(),
            })
        } else if let Some(rest) = s.strip_prefix("tcp://") {
            if rest.is_empty() || !rest.contains(':') {
                bail!("invalid tcp:// server address (expected tcp://host:port): {s}");
            }
            Ok(ServerEndpoint::Tcp {
                addr: rest.to_string(),
            })
        } else if s.contains("://") {
            bail!("unsupported server scheme (expected tcp://, ws://, or wss://): {s}");
        } else {
            if !s.contains(':') {
                bail!("invalid server address (expected host:port or ws:// / wss:// URL): {s}");
            }
            Ok(ServerEndpoint::Tcp {
                addr: s.to_string(),
            })
        }
    }

    pub fn is_ws(&self) -> bool {
        matches!(self, ServerEndpoint::Ws { .. })
    }
}

/// Parsed HTTP `CONNECT` proxy endpoint (`http://` or `https://`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    pub tls: bool,
    pub host: TargetHost,
    pub port: u16,
    /// Pre-formatted `Basic <base64>` header value when credentials are present.
    pub basic_auth: Option<String>,
}

impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEndpoint")
            .field("tls", &self.tls)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.basic_auth.is_some())
            .finish()
    }
}

impl ProxyEndpoint {
    /// Display proxy URL without leaking credentials.
    pub fn redacted(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let auth = if self.basic_auth.is_some() {
            "***@"
        } else {
            ""
        };
        format!("{scheme}://{auth}{}", self.host.authority(self.port))
    }

    /// Parse `http://[user:pass@]host[:port]`, `https://...`, or bare `host:port`.
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("proxy URL must not be empty");
        }
        let normalized = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("http://{trimmed}")
        };
        let url = Url::parse(&normalized).context("invalid proxy URL")?;
        let tls = match url.scheme() {
            "http" => false,
            "https" => true,
            other => bail!(
                "unsupported proxy scheme {other:?} (only http:// and https:// are supported)"
            ),
        };
        let host = match url.host() {
            Some(Host::Domain(d)) if !d.is_empty() => TargetHost::Domain(d.to_string()),
            Some(Host::Ipv4(ip)) => TargetHost::Ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => TargetHost::Ip(IpAddr::V6(ip)),
            _ => bail!("proxy URL missing host"),
        };
        let port = url
            .port_or_known_default()
            .context("proxy URL missing port")?;
        let basic_auth = if !url.username().is_empty() || url.password().is_some() {
            let user = percent_decode_str(url.username()).decode_utf8_lossy();
            let pass = url
                .password()
                .map(|p| percent_decode_str(p).decode_utf8_lossy())
                .unwrap_or_default();
            let raw_cred = format!("{user}:{pass}");
            let encoded = base64::engine::general_purpose::STANDARD.encode(raw_cred.as_bytes());
            Some(format!("Basic {encoded}"))
        } else {
            None
        };
        Ok(Self {
            tls,
            host,
            port,
            basic_auth,
        })
    }
}

/// Evaluate a comma-separated `NO_PROXY` list against a target host and port.
pub fn should_bypass_proxy(target: &TargetHost, port: u16, no_proxy: &str) -> bool {
    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if matches_no_proxy_entry(target, port, entry) {
            return true;
        }
    }
    false
}

fn matches_no_proxy_entry(target: &TargetHost, port: u16, entry: &str) -> bool {
    // Handle CIDR notation for IP targets (e.g. 127.0.0.0/8, 10.0.0.0/8, ::1/128).
    if let Some((net_str, prefix_str)) = entry.split_once('/') {
        if let (TargetHost::Ip(target_ip), Ok(net_ip), Ok(prefix)) = (
            target,
            net_str.trim_matches(['[', ']']).parse::<IpAddr>(),
            prefix_str.parse::<u32>(),
        ) {
            return ip_in_cidr(*target_ip, net_ip, prefix);
        }
        return false;
    }

    // Split optional `:port`, respecting bracketed IPv6 (`[::1]:443`).
    let (host_part, port_part) = if let Some(rest) = entry.strip_prefix('[') {
        if let Some((ip_str, after)) = rest.split_once(']') {
            let p = after.strip_prefix(':');
            (ip_str, p)
        } else {
            return false;
        }
    } else if entry.matches(':').count() == 1 {
        let (h, p) = entry.split_once(':').unwrap();
        (h, Some(p))
    } else {
        (entry, None)
    };

    if let Some(p_str) = port_part {
        match p_str.parse::<u16>() {
            Ok(p) if p == port => {}
            _ => return false,
        }
    }

    match target {
        TargetHost::Ip(target_ip) => host_part
            .parse::<IpAddr>()
            .map(|ip| ip == *target_ip)
            .unwrap_or(false),
        TargetHost::Domain(domain) => {
            let domain = domain.to_ascii_lowercase();
            let pattern = host_part.trim_start_matches('.').to_ascii_lowercase();
            if pattern.is_empty() {
                return false;
            }
            domain == pattern
                || (domain.len() > pattern.len()
                    && domain.ends_with(&pattern)
                    && domain.as_bytes()[domain.len() - pattern.len() - 1] == b'.')
        }
    }
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u32) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

/// Resolve the effective proxy for a target endpoint, checking explicit config
/// first and then standard environment variables (`HTTPS_PROXY`, `HTTP_PROXY`,
/// `NO_PROXY`).
pub fn resolve_proxy_from_env(
    endpoint: &ServerEndpoint,
    explicit_proxy: Option<&str>,
    no_proxy_flag: bool,
) -> Result<Option<ProxyEndpoint>> {
    if no_proxy_flag {
        return Ok(None);
    }
    if let Some(raw) = explicit_proxy {
        return Ok(Some(ProxyEndpoint::parse(raw)?));
    }
    let ServerEndpoint::Ws {
        tls, host, port, ..
    } = endpoint
    else {
        // Classic raw TCP mode does not auto-pick HTTP_PROXY unless explicitly
        // configured via `--proxy`.
        return Ok(None);
    };

    let no_proxy_val = std::env::var("NO_PROXY")
        .ok()
        .or_else(|| std::env::var("no_proxy").ok())
        .unwrap_or_default();
    if !no_proxy_val.is_empty() && should_bypass_proxy(host, *port, &no_proxy_val) {
        return Ok(None);
    }

    let env_keys: &[&str] = if *tls {
        &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
    } else {
        &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
    };
    for key in env_keys {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return Ok(Some(ProxyEndpoint::parse(&val)?));
            }
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// TLS helpers
// ---------------------------------------------------------------------------

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_MESSAGE_SIZE))
        .max_frame_size(Some(MAX_WS_FRAME_SIZE))
}

/// Build the rustls `ring` crypto provider. We intentionally prefer `ring`
/// over `aws-lc-rs` so cross-platform builds (Linux/macOS/Windows) stay light
/// and free of cmake/nasm toolchains.
#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn build_tls_acceptor(tls: &ServerTlsConfig) -> Result<TlsAcceptor> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&tls.cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse server TLS certificate PEM")?;
    if certs.is_empty() {
        bail!("no certificates found in server TLS certificate PEM");
    }
    let key = PrivateKeyDer::from_pem_slice(&tls.key_pem)
        .context("parse server TLS private key PEM (expected PKCS#8, PKCS#1, or SEC1)")?;

    let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("configure server TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid server TLS certificate or private key")?;
    // WebSocket Upgrade requires HTTP/1.1; explicitly negotiate http/1.1.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn build_tls_connector(ca_cert_pem: Option<&[u8]>) -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    // Baseline Mozilla roots (reliable in minimal containers without ca-certificates).
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // OS root store (picks up enterprise/corporate CAs installed on the host).
    let native = rustls_native_certs::load_native_certs();
    if !native.errors.is_empty() {
        debug!(
            count = native.errors.len(),
            "some native root certificates failed to load"
        );
    }
    let _ = roots.add_parsable_certificates(native.certs);
    // Optional user-supplied CA PEM (self-signed VPS IP CA or private CA).
    if let Some(pem) = ca_cert_pem {
        let extra: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parse CA certificate PEM")?;
        if extra.is_empty() {
            bail!("no certificates found in CA certificate PEM");
        }
        for cert in extra {
            roots
                .add(cert)
                .context("add CA certificate to TLS root store")?;
        }
    }

    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("configure client TLS protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // Force HTTP/1.1 ALPN so proxies/servers never negotiate h2 before WS Upgrade.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

// ---------------------------------------------------------------------------
// Server-side acceptor & Agent-side connector
// ---------------------------------------------------------------------------

/// Pre-validated server-side transport acceptor (built once in `Server::bind`).
#[derive(Clone)]
pub enum ControlAcceptor {
    Tcp,
    Ws {
        path: String,
        tls: Option<TlsAcceptor>,
        ping_interval: Option<Duration>,
    },
}

impl ControlAcceptor {
    pub fn build(cfg: &ServerControlTransport) -> Result<Self> {
        match cfg {
            ServerControlTransport::Tcp => Ok(ControlAcceptor::Tcp),
            ServerControlTransport::Ws {
                path,
                tls,
                ping_interval,
            } => {
                if !path.starts_with('/') {
                    bail!("WebSocket path must start with '/': {path:?}");
                }
                let tls = match tls {
                    Some(t) => Some(build_tls_acceptor(t)?),
                    None => None,
                };
                let ping_interval = ping_interval.filter(|d| !d.is_zero());
                Ok(ControlAcceptor::Ws {
                    path: path.clone(),
                    tls,
                    ping_interval,
                })
            }
        }
    }

    pub fn describe(&self) -> String {
        match self {
            ControlAcceptor::Tcp => "tcp".to_string(),
            ControlAcceptor::Ws { path, tls, .. } => {
                if tls.is_some() {
                    format!("wss (native TLS, path={path})")
                } else {
                    format!("ws (plain, path={path})")
                }
            }
        }
    }

    /// Upgrade an accepted TCP stream according to the configured transport.
    /// Returns `(RelayStream, optional_forwarded_for_header)`.
    pub async fn accept(&self, stream: TcpStream) -> Result<(RelayStream, Option<String>)> {
        match self {
            ControlAcceptor::Tcp => Ok((RelayStream::Tcp(stream), None)),
            ControlAcceptor::Ws {
                path,
                tls,
                ping_interval,
            } => {
                let io: BoxedIo = match tls {
                    Some(acceptor) => {
                        let tls_stream = acceptor
                            .accept(stream)
                            .await
                            .context("TLS server handshake")?;
                        Box::new(tls_stream)
                    }
                    None => Box::new(stream),
                };

                let expected_path = path.clone();
                let mut forwarded_for: Option<String> = None;
                let ws = tokio_tungstenite::accept_hdr_async_with_config(
                    io,
                    |req: &Request,
                     resp: Response|
                     -> std::result::Result<Response, ErrorResponse> {
                        if req.uri().path() != expected_path {
                            let err_resp = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Some("Not Found".to_string()))
                                .expect("valid 404 response");
                            return Err(err_resp);
                        }
                        if let Some(val) = req
                            .headers()
                            .get("x-forwarded-for")
                            .or_else(|| req.headers().get("x-real-ip"))
                            .and_then(|v| v.to_str().ok())
                        {
                            let clipped: String = val.chars().take(128).collect();
                            forwarded_for = Some(clipped);
                        }
                        Ok(resp)
                    },
                    Some(ws_config()),
                )
                .await
                .context("WebSocket server handshake")?;

                Ok((
                    RelayStream::Ws(Box::new(WsByteStream::new(ws, *ping_interval))),
                    forwarded_for,
                ))
            }
        }
    }
}

/// Pre-validated agent-side dialer (loads root certificates once).
#[derive(Clone)]
pub struct AgentConnector {
    endpoint: ServerEndpoint,
    proxy: Option<ProxyEndpoint>,
    tls: Option<TlsConnector>,
    ping_interval: Option<Duration>,
}

impl AgentConnector {
    pub fn build(
        server: &str,
        explicit_proxy: Option<&str>,
        no_proxy: bool,
        ca_cert_pem: Option<&[u8]>,
        ws_ping_interval: Option<Duration>,
    ) -> Result<Self> {
        let endpoint = ServerEndpoint::parse(server)?;
        let proxy = resolve_proxy_from_env(&endpoint, explicit_proxy, no_proxy)?;
        let needs_tls = matches!(endpoint, ServerEndpoint::Ws { tls: true, .. })
            || proxy.as_ref().is_some_and(|p| p.tls);
        let tls = if needs_tls {
            Some(build_tls_connector(ca_cert_pem)?)
        } else {
            None
        };
        Ok(Self {
            endpoint,
            proxy,
            tls,
            ping_interval: ws_ping_interval.filter(|d| !d.is_zero()),
        })
    }

    pub fn endpoint(&self) -> &ServerEndpoint {
        &self.endpoint
    }

    pub fn proxy_redacted(&self) -> Option<String> {
        self.proxy.as_ref().map(ProxyEndpoint::redacted)
    }

    /// Dial the relay server over the configured transport (TCP, WS, or WSS,
    /// optionally tunneled through an HTTP `CONNECT` proxy).
    pub async fn connect(&self) -> Result<RelayStream> {
        match &self.endpoint {
            ServerEndpoint::Tcp { addr } => {
                if let Some(proxy) = &self.proxy {
                    let (host, port) = split_host_port(addr)?;
                    let io = dial_via_proxy(proxy, &host, port, self.tls.as_ref()).await?;
                    // Proxy tunnel can be plain TCP or TLS-to-proxy; wrap uniformly.
                    return Ok(RelayStream::Raw(io));
                }
                let stream = TcpStream::connect(addr)
                    .await
                    .with_context(|| format!("connect to relay {addr}"))?;
                let _ = stream.set_nodelay(true);
                Ok(RelayStream::Tcp(stream))
            }
            ServerEndpoint::Ws {
                tls,
                host,
                port,
                url,
            } => {
                let mut io: BoxedIo = match &self.proxy {
                    Some(proxy) => dial_via_proxy(proxy, host, *port, self.tls.as_ref()).await?,
                    None => {
                        let tcp = connect_tcp_host(host, *port).await?;
                        Box::new(tcp)
                    }
                };
                if *tls {
                    let connector = self.tls.as_ref().context("TLS connector not initialized")?;
                    let server_name = host.to_server_name()?;
                    let tls_stream: client::TlsStream<BoxedIo> = connector
                        .connect(server_name, io)
                        .await
                        .with_context(|| format!("TLS handshake with {host}:{port}"))?;
                    io = Box::new(tls_stream);
                }
                let (ws, _resp) = tokio_tungstenite::client_async_with_config(
                    url.as_str(),
                    io,
                    Some(ws_config()),
                )
                .await
                .with_context(|| format!("WebSocket handshake with {url}"))?;
                Ok(RelayStream::Ws(Box::new(WsByteStream::new(
                    ws,
                    self.ping_interval,
                ))))
            }
        }
    }
}

async fn connect_tcp_host(host: &TargetHost, port: u16) -> Result<TcpStream> {
    let stream = match host {
        TargetHost::Domain(d) => TcpStream::connect((d.as_str(), port))
            .await
            .with_context(|| format!("TCP connect to {d}:{port}"))?,
        TargetHost::Ip(ip) => {
            let addr = SocketAddr::new(*ip, port);
            TcpStream::connect(addr)
                .await
                .with_context(|| format!("TCP connect to {addr}"))?
        }
    };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn split_host_port(addr: &str) -> Result<(TargetHost, u16)> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok((TargetHost::Ip(sock.ip()), sock.port()));
    }
    let (host_str, port_str) = addr
        .rsplit_once(':')
        .with_context(|| format!("missing port in address: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .with_context(|| format!("invalid port in address: {addr}"))?;
    let clean = host_str.trim_matches(['[', ']']);
    let host = match clean.parse::<IpAddr>() {
        Ok(ip) => TargetHost::Ip(ip),
        Err(_) => TargetHost::Domain(clean.to_string()),
    };
    Ok((host, port))
}

/// Open an HTTP `CONNECT` tunnel through `proxy` to `target_host:target_port`.
/// Deliberately sends the domain name (not a locally resolved IP) so the proxy
/// performs DNS resolution when the agent sits in an isolated intranet.
async fn dial_via_proxy(
    proxy: &ProxyEndpoint,
    target_host: &TargetHost,
    target_port: u16,
    tls_connector: Option<&TlsConnector>,
) -> Result<BoxedIo> {
    let tcp = connect_tcp_host(&proxy.host, proxy.port)
        .await
        .with_context(|| format!("connect to proxy {}", proxy.redacted()))?;
    let mut io: BoxedIo = if proxy.tls {
        let connector = tls_connector.context("TLS connector required for https:// proxy")?;
        let sni = proxy.host.to_server_name()?;
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .with_context(|| format!("TLS handshake with proxy {}", proxy.redacted()))?;
        Box::new(tls_stream)
    } else {
        Box::new(tcp)
    };

    let authority = target_host.authority(target_port);
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
    );
    if let Some(auth) = &proxy.basic_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    io.write_all(req.as_bytes())
        .await
        .context("write proxy CONNECT request")?;
    io.flush().await.context("flush proxy CONNECT request")?;

    // Read strictly up to `\r\n\r\n` without over-reading so any immediately
    // following TLS ServerHello / WS bytes remain intact on the stream.
    let mut resp_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = io
            .read(&mut byte)
            .await
            .context("read proxy CONNECT response")?;
        if n == 0 {
            bail!("proxy closed connection during CONNECT handshake");
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if resp_buf.len() >= MAX_PROXY_HEADER_LEN {
            bail!("proxy CONNECT response headers exceeded {MAX_PROXY_HEADER_LEN} bytes");
        }
    }

    let status_line_end = resp_buf
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(resp_buf.len());
    let status_line = String::from_utf8_lossy(&resp_buf[..status_line_end]);
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        bail!("invalid proxy CONNECT response: {status_line}");
    }
    let status: u16 = code_str
        .parse()
        .with_context(|| format!("invalid proxy status code in: {status_line}"))?;

    match status {
        200 => Ok(io),
        407 => bail!(
            "proxy requires authentication (HTTP 407): configure http://user:pass@host:port in --proxy / HTTPS_PROXY"
        ),
        403 => bail!(
            "proxy rejected CONNECT to {authority} (HTTP 403 Forbidden): {status_line}"
        ),
        _ => bail!("proxy CONNECT to {authority} failed: {status_line}"),
    }
}

// ---------------------------------------------------------------------------
// Unified byte stream (TCP / Raw / WebSocket)
// ---------------------------------------------------------------------------

pub trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}
type BoxedIo = Box<dyn AsyncIo>;

/// Uniform byte stream used by both control and work connections across
/// raw TCP, proxied TCP, `ws://`, and `wss://`.
pub enum RelayStream {
    Tcp(TcpStream),
    Raw(BoxedIo),
    Ws(Box<WsByteStream<BoxedIo>>),
}

impl RelayStream {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            RelayStream::Tcp(s) => s.peer_addr().ok(),
            RelayStream::Raw(_) | RelayStream::Ws(_) => None,
        }
    }
}

impl AsyncRead for RelayStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            RelayStream::Raw(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            RelayStream::Ws(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            RelayStream::Raw(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            RelayStream::Ws(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => Pin::new(s).poll_flush(cx),
            RelayStream::Raw(s) => Pin::new(s.as_mut()).poll_flush(cx),
            RelayStream::Ws(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RelayStream::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            RelayStream::Raw(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            RelayStream::Ws(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocket <-> AsyncRead + AsyncWrite adapter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShutdownState {
    Open,
    SendingEof,
    Closing,
    Done,
}

/// Adapts a `WebSocketStream<S>` into a TCP-like `AsyncRead + AsyncWrite` byte
/// stream:
/// - Non-empty `Message::Binary` frames carry stream bytes.
/// - An empty `Message::Binary` frame signals write-side half-close (EOF)
///   without tearing down the reverse direction.
/// - `Message::Close` also terminates the read half cleanly.
/// - Incoming `Message::Ping` frames are flushed promptly with `Pong`, and
///   optional periodic `Message::Ping` frames keep idle tunnels alive through
///   reverse proxies / CDNs.
pub struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Bytes,
    read_eof: bool,
    shutdown_state: ShutdownState,
    needs_flush: bool,
    ping_interval: Option<Duration>,
    next_ping: Option<Pin<Box<tokio::time::Sleep>>>,
    ping_due: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsByteStream<S> {
    pub fn new(ws: WebSocketStream<S>, ping_interval: Option<Duration>) -> Self {
        let ping_interval = ping_interval.filter(|d| !d.is_zero());
        let next_ping = ping_interval.map(|d| Box::pin(tokio::time::sleep(d)));
        Self {
            ws,
            read_buf: Bytes::new(),
            read_eof: false,
            shutdown_state: ShutdownState::Open,
            needs_flush: false,
            ping_interval,
            next_ping,
            ping_due: false,
        }
    }

    /// Drive periodic outgoing WebSocket `Ping` frames and flush any pending
    /// `Pong`/`Ping` control frames. Only invoked from `poll_read` so timer
    /// waker ownership stays single-task and never stalls.
    fn drive_keepalive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.shutdown_state == ShutdownState::Open {
            if !self.ping_due {
                if let Some(sleep) = self.next_ping.as_mut() {
                    if sleep.as_mut().poll(cx).is_ready() {
                        self.ping_due = true;
                    }
                }
            }
            if self.ping_due {
                match self.ws.poll_ready_unpin(cx) {
                    Poll::Ready(Ok(())) => {
                        self.ping_due = false;
                        self.ws
                            .start_send_unpin(Message::Ping(Bytes::new()))
                            .map_err(ws_err_to_io)?;
                        self.needs_flush = true;
                        if let (Some(dur), Some(sleep)) =
                            (self.ping_interval, self.next_ping.as_mut())
                        {
                            sleep.as_mut().reset(tokio::time::Instant::now() + dur);
                            // Arm timer waker on the current reader task.
                            let _ = sleep.as_mut().poll(cx);
                        }
                    }
                    Poll::Ready(Err(e)) => return Err(ws_err_to_io(e)),
                    Poll::Pending => {}
                }
            }
        }
        if self.needs_flush {
            match self.ws.poll_flush_unpin(cx) {
                Poll::Ready(Ok(())) => self.needs_flush = false,
                Poll::Ready(Err(e)) => return Err(ws_err_to_io(e)),
                Poll::Pending => {}
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf[..n]);
            this.read_buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        if this.read_eof {
            return Poll::Ready(Ok(()));
        }

        if let Err(e) = this.drive_keepalive(cx) {
            return Poll::Ready(Err(e));
        }

        loop {
            match this.ws.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.is_empty() {
                        // Empty Binary frame marks clean write-side half-close.
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let n = data.len().min(buf.remaining());
                    buf.put_slice(&data[..n]);
                    if n < data.len() {
                        this.read_buf = data.slice(n..);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_)))) => {
                    // tungstenite auto-queues Pong; flush it promptly so idle
                    // read-only connections answer gateway pings on time.
                    this.needs_flush = true;
                    match this.ws.poll_flush_unpin(cx) {
                        Poll::Ready(Ok(())) => this.needs_flush = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(ws_err_to_io(e))),
                        Poll::Pending => {}
                    }
                }
                Poll::Ready(Some(Ok(Message::Pong(_))))
                | Poll::Ready(Some(Ok(Message::Frame(_)))) => {}
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    this.read_eof = true;
                    let _ = this.ws.poll_flush_unpin(cx);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    return Poll::Ready(Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "unexpected text WebSocket frame",
                    )));
                }
                Poll::Ready(Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)))
                | Poll::Ready(None) => {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(ws_err_to_io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown_state != ShutdownState::Open {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "WebSocket write half already shut down",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        ready!(this.ws.poll_ready_unpin(cx).map_err(ws_err_to_io))?;
        let n = buf.len().min(MAX_WS_WRITE_CHUNK);
        this.ws
            .start_send_unpin(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
            .map_err(ws_err_to_io)?;
        this.needs_flush = true;
        // Opportunistically push the frame out immediately so interactive SSH
        // keystrokes do not wait for a separate flush call.
        match this.ws.poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => this.needs_flush = false,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(ws_err_to_io(e))),
            Poll::Pending => {}
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.ws.poll_flush_unpin(cx).map_err(ws_err_to_io))?;
        this.needs_flush = false;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match this.shutdown_state {
                ShutdownState::Open => {
                    ready!(this.ws.poll_ready_unpin(cx).map_err(ws_err_to_io))?;
                    match this.ws.start_send_unpin(Message::Binary(Bytes::new())) {
                        Ok(()) => {
                            this.needs_flush = true;
                            this.shutdown_state = ShutdownState::SendingEof;
                        }
                        Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                            this.shutdown_state = ShutdownState::Done;
                            return Poll::Ready(Ok(()));
                        }
                        Err(e) => return Poll::Ready(Err(ws_err_to_io(e))),
                    }
                }
                ShutdownState::SendingEof => {
                    ready!(this.ws.poll_flush_unpin(cx).map_err(ws_err_to_io))?;
                    this.needs_flush = false;
                    if this.read_eof {
                        this.shutdown_state = ShutdownState::Closing;
                    } else {
                        this.shutdown_state = ShutdownState::Done;
                        return Poll::Ready(Ok(()));
                    }
                }
                ShutdownState::Closing => match ready!(this.ws.poll_close_unpin(cx)) {
                    Ok(()) | Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                        this.shutdown_state = ShutdownState::Done;
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) => return Poll::Ready(Err(ws_err_to_io(e))),
                },
                ShutdownState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

fn ws_err_to_io(e: WsError) -> io::Error {
    match e {
        WsError::Io(io_err) => io_err,
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::new(ErrorKind::BrokenPipe, "WebSocket closed")
        }
        WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            io::Error::new(ErrorKind::ConnectionReset, e.to_string())
        }
        other => io::Error::other(other.to_string()),
    }
}

// Keep unused server::TlsStream import clean by verifying type usability in tests/code.
#[allow(dead_code)]
fn _assert_tls_stream_send(_: server::TlsStream<TcpStream>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[test]
    fn parse_server_endpoints() {
        assert_eq!(
            ServerEndpoint::parse("203.0.113.10:7000").unwrap(),
            ServerEndpoint::Tcp {
                addr: "203.0.113.10:7000".into()
            }
        );
        assert_eq!(
            ServerEndpoint::parse("tcp://relay.example.com:7000").unwrap(),
            ServerEndpoint::Tcp {
                addr: "relay.example.com:7000".into()
            }
        );
        assert_eq!(
            ServerEndpoint::parse("wss://203.0.113.10/ws").unwrap(),
            ServerEndpoint::Ws {
                tls: true,
                host: TargetHost::Ip("203.0.113.10".parse().unwrap()),
                port: 443,
                url: "wss://203.0.113.10/ws".into(),
            }
        );
        assert_eq!(
            ServerEndpoint::parse("wss://[2001:db8::1]:8443/relay").unwrap(),
            ServerEndpoint::Ws {
                tls: true,
                host: TargetHost::Ip("2001:db8::1".parse().unwrap()),
                port: 8443,
                url: "wss://[2001:db8::1]:8443/relay".into(),
            }
        );
        assert_eq!(
            ServerEndpoint::parse("ws://relay.example.com/ws").unwrap(),
            ServerEndpoint::Ws {
                tls: false,
                host: TargetHost::Domain("relay.example.com".into()),
                port: 80,
                url: "ws://relay.example.com/ws".into(),
            }
        );
        assert!(ServerEndpoint::parse("http://example.com").is_err());
        assert!(ServerEndpoint::parse("justhost").is_err());
        assert!(ServerEndpoint::parse("wss://user:pass@1.2.3.4/ws").is_err());
    }

    #[test]
    fn parse_proxy_endpoints_and_redaction() {
        let p = ProxyEndpoint::parse("http://proxy.local:8080").unwrap();
        assert!(!p.tls);
        assert_eq!(p.host, TargetHost::Domain("proxy.local".into()));
        assert_eq!(p.port, 8080);
        assert!(p.basic_auth.is_none());
        assert_eq!(p.redacted(), "http://proxy.local:8080");

        let bare = ProxyEndpoint::parse("10.0.0.1:3128").unwrap();
        assert_eq!(bare.host, TargetHost::Ip("10.0.0.1".parse().unwrap()));
        assert_eq!(bare.port, 3128);

        let auth = ProxyEndpoint::parse("http://alice:p%40ss@proxy.local:8080").unwrap();
        assert_eq!(
            auth.basic_auth.as_deref(),
            Some("Basic YWxpY2U6cEBzcw==") // base64("alice:p@ss")
        );
        assert_eq!(auth.redacted(), "http://***@proxy.local:8080");
        assert!(!format!("{auth:?}").contains("YWxpY2U"));

        assert!(ProxyEndpoint::parse("socks5://127.0.0.1:1080").is_err());
    }

    #[test]
    fn no_proxy_matching() {
        let dom = TargetHost::Domain("sub.example.com".into());
        let ip = TargetHost::Ip("10.1.2.3".parse().unwrap());
        let lo = TargetHost::Ip("127.0.0.1".parse().unwrap());
        let v6 = TargetHost::Ip("::1".parse().unwrap());

        assert!(should_bypass_proxy(&dom, 443, "*"));
        assert!(should_bypass_proxy(&dom, 443, "example.com"));
        assert!(should_bypass_proxy(&dom, 443, ".example.com"));
        assert!(should_bypass_proxy(
            &dom,
            443,
            "foo.bar, sub.example.com:443"
        ));
        assert!(!should_bypass_proxy(&dom, 8443, "sub.example.com:443"));
        assert!(!should_bypass_proxy(&dom, 443, "badexample.com"));

        assert!(should_bypass_proxy(&ip, 443, "10.0.0.0/8"));
        assert!(!should_bypass_proxy(&ip, 443, "192.168.0.0/16"));
        assert!(should_bypass_proxy(&lo, 7000, "127.0.0.1"));
        assert!(should_bypass_proxy(&v6, 443, "[::1]:443"));
        assert!(should_bypass_proxy(&v6, 443, "::1"));
    }

    #[tokio::test]
    async fn ws_byte_stream_half_close_and_ping_transparent() {
        let (a, b) = duplex(64 * 1024);
        let ws_a = WebSocketStream::from_raw_socket(a, Role::Client, Some(ws_config())).await;
        let ws_b = WebSocketStream::from_raw_socket(b, Role::Server, Some(ws_config())).await;
        let mut s_a = WsByteStream::new(ws_a, Some(Duration::from_millis(25)));
        let mut s_b = WsByteStream::new(ws_b, Some(Duration::from_millis(25)));

        // Let periodic WS Pings fire on both sides before data flows.
        let server_task = tokio::spawn(async move {
            let mut got = Vec::new();
            s_b.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"hello after ping");
            // After receiving client half-close, server can still write back!
            s_b.write_all(b"reply after half-close").await.unwrap();
            s_b.shutdown().await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        s_a.write_all(b"hello ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        s_a.write_all(b"after ping").await.unwrap();
        s_a.shutdown().await.unwrap();

        let mut reply = Vec::new();
        s_a.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply after half-close");
        server_task.await.unwrap();
    }
}
