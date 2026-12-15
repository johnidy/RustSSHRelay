//! RustSSHRelay: relay SSH through a public VPS so machines behind NAT can be
//! reached with a standard SSH client.
//!
//! - [`server`] runs on the VPS: one control port for agents plus one visitor
//!   port per route (`port -> agent name`).
//! - [`agent`] runs on each machine A: dials out to the relay (NAT traversal)
//!   and bridges work connections to the local sshd.
//! - [`proto`] is the framed JSON control protocol shared by both sides.
//!
//! SSH itself stays end-to-end between B and A's sshd; the relay only splices
//! ciphertext.

/// Crate version. Single source of truth: the `version` field in Cargo.toml,
/// embedded at compile time and shown by `--version` and startup logs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod agent;
pub mod proto;
pub mod server;
pub mod transport;
