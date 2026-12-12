//! Framed control protocol: `[u32 big-endian length][JSON payload]`.
//!
//! Used for the whole life of a control connection and for the handshake
//! phase of a work connection; after `WorkOk` a work connection becomes a raw
//! byte stream.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum JSON payload size of one frame (64 KiB).
pub const MAX_FRAME_LEN: usize = 64 * 1024;
/// Maximum length of an agent name.
pub const NAME_MAX_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    Login {
        name: String,
        token: String,
    },
    LoginOk,
    LoginErr {
        reason: String,
    },
    NewWork {
        session_id: u64,
    },
    Work {
        name: String,
        token: String,
        session_id: u64,
    },
    WorkOk,
    WorkErr {
        reason: String,
    },
    Ping,
    Pong,
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large: {0} bytes (max {MAX_FRAME_LEN})")]
    TooLarge(u32),
    #[error("invalid json frame: {0}")]
    Json(#[from] serde_json::Error),
}

/// Agent names must be non-empty, at most 64 bytes, and limited to
/// `[A-Za-z0-9._-]` so they are safe in logs, CLI values and route tables.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= NAME_MAX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Read one length-prefixed JSON message.
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Message, ProtoError> {
    let len = r.read_u32().await?;
    if len as usize > MAX_FRAME_LEN {
        return Err(ProtoError::TooLarge(len));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

/// Write one length-prefixed JSON message and flush.
pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, msg: &Message) -> Result<(), ProtoError> {
    let buf = serde_json::to_vec(msg)?;
    if buf.len() > MAX_FRAME_LEN {
        return Err(ProtoError::TooLarge(buf.len() as u32));
    }
    w.write_u32(buf.len() as u32).await?;
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip() {
        let msgs = vec![
            Message::Login {
                name: "home-a".into(),
                token: "t".into(),
            },
            Message::LoginOk,
            Message::LoginErr {
                reason: "invalid token".into(),
            },
            Message::NewWork { session_id: 42 },
            Message::Work {
                name: "home-a".into(),
                token: "t".into(),
                session_id: 42,
            },
            Message::WorkOk,
            Message::WorkErr {
                reason: "unknown or expired session".into(),
            },
            Message::Ping,
            Message::Pong,
        ];
        let (mut a, mut b) = duplex(1024);
        for m in &msgs {
            write_msg(&mut a, m).await.unwrap();
            assert_eq!(&read_msg(&mut b).await.unwrap(), m);
        }
    }

    #[tokio::test]
    async fn too_large() {
        let (mut a, mut b) = duplex(64);
        a.write_u32(70_000).await.unwrap();
        assert!(matches!(
            read_msg(&mut b).await.unwrap_err(),
            ProtoError::TooLarge(70_000)
        ));
    }

    #[tokio::test]
    async fn bad_json() {
        let (mut a, mut b) = duplex(64);
        let payload = b"not json";
        a.write_u32(payload.len() as u32).await.unwrap();
        a.write_all(payload).await.unwrap();
        assert!(matches!(
            read_msg(&mut b).await.unwrap_err(),
            ProtoError::Json(_)
        ));
    }

    #[tokio::test]
    async fn empty_frame() {
        let (mut a, mut b) = duplex(64);
        a.write_u32(0).await.unwrap();
        assert!(matches!(
            read_msg(&mut b).await.unwrap_err(),
            ProtoError::Json(_)
        ));
    }

    #[test]
    fn name_validation() {
        assert!(valid_name("home-a"));
        assert!(valid_name("a.b_c-1"));
        assert!(valid_name(&"x".repeat(64)));
        assert!(!valid_name(""));
        assert!(!valid_name(&"x".repeat(65)));
        assert!(!valid_name("a/b"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("中文"));
    }
}
