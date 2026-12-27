//! Length-prefixed `postcard` frame codec (`b"CHOF" || len_le_u32 || payload`) for `cho`
//! Unix Domain Socket (`/run/cho/cho.sock`) and mTLS HTTP/2 fast-path RPC channels.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 4-byte frame magic identifying native `cho` `postcard` fast-path frames.
pub const FAST_FRAME_MAGIC: [u8; 4] = *b"CHOF";

/// 8-byte header size (`4B` magic + `4B` little-endian `u32` payload length).
pub const FAST_HEADER_LEN: usize = 8;

/// Default maximum fast-path frame payload (`32 MiB`, accommodating streaming snapshots).
pub const DEFAULT_MAX_FAST_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// HTTP/2 `:path` for unary `postcard` fast-path RPC calls over `:2379` mTLS.
pub const FAST_RPC_CALL_PATH: &str = "/cho.v1.Fast/Call";

/// HTTP/2 `:path` for server-streaming `postcard` `Watch` subscriptions over `:2379` mTLS.
pub const FAST_RPC_WATCH_PATH: &str = "/cho.v1.Fast/Watch";

/// Fast-path framing and `postcard` serialization error.
#[derive(Debug, thiserror::Error)]
pub enum FastRpcError {
    /// Frame did not begin with [`FAST_FRAME_MAGIC`].
    #[error("invalid fast-rpc frame magic")]
    BadMagic,
    /// Declared payload length exceeded configured limit.
    #[error("fast-rpc frame size {len} exceeds maximum {max}")]
    FrameTooLarge {
        /// Declared length.
        len: usize,
        /// Configured cap.
        max: usize,
    },
    /// Buffer did not contain an exact complete frame.
    #[error("truncated fast-rpc frame")]
    Truncated,
    /// `postcard` encode/decode error.
    #[error("postcard codec error: {0}")]
    Postcard(#[from] postcard::Error),
    /// Underlying socket I/O error.
    #[error("fast-rpc I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Encodes `msg` into a length-prefixed `postcard` frame (`b"CHOF" || len_u32_le || payload`).
///
/// # Errors
///
/// Returns [`FastRpcError`] if serialization fails or exceeds `max_bytes`.
pub fn encode_fast_frame<T: Serialize>(msg: &T, max_bytes: usize) -> Result<Bytes, FastRpcError> {
    let payload = postcard::to_stdvec(msg)?;
    if payload.len() > max_bytes {
        return Err(FastRpcError::FrameTooLarge {
            len: payload.len(),
            max: max_bytes,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| FastRpcError::FrameTooLarge {
        len: payload.len(),
        max: max_bytes,
    })?;
    let mut out = BytesMut::with_capacity(FAST_HEADER_LEN + payload.len());
    out.extend_from_slice(&FAST_FRAME_MAGIC);
    out.put_u32_le(len_u32);
    out.extend_from_slice(&payload);
    Ok(out.freeze())
}

/// Decodes a single complete fast-path frame into `T`.
///
/// # Errors
///
/// Returns [`FastRpcError`] on magic mismatch, length violation, truncation, or `postcard` error.
pub fn decode_fast_frame<T: DeserializeOwned>(
    buf: &[u8],
    max_bytes: usize,
) -> Result<T, FastRpcError> {
    if buf.len() < FAST_HEADER_LEN {
        return Err(FastRpcError::Truncated);
    }
    if buf[..4] != FAST_FRAME_MAGIC {
        return Err(FastRpcError::BadMagic);
    }
    let len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if len > max_bytes {
        return Err(FastRpcError::FrameTooLarge {
            len,
            max: max_bytes,
        });
    }
    if buf.len() != FAST_HEADER_LEN + len {
        return Err(FastRpcError::Truncated);
    }
    Ok(postcard::from_bytes(&buf[FAST_HEADER_LEN..])?)
}

/// Writes a length-prefixed `postcard` frame to an async stream (such as a `UnixStream`).
///
/// # Errors
///
/// Returns [`FastRpcError`] on serialization or write failure.
pub async fn write_fast_frame<W, T>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
) -> Result<(), FastRpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize + Sync,
{
    let frame = encode_fast_frame(msg, max_bytes)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads the next length-prefixed `postcard` frame from an async stream, returning `Ok(None)` on
/// clean EOF before any header byte is read.
///
/// # Errors
///
/// Returns [`FastRpcError`] on mid-frame EOF, magic mismatch, oversized payload, or decode failure.
pub async fn read_fast_frame<R, T>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<T>, FastRpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut hdr = [0u8; FAST_HEADER_LEN];
    let first = reader.read(&mut hdr[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut hdr[1..]).await?;
    if hdr[..4] != FAST_FRAME_MAGIC {
        return Err(FastRpcError::BadMagic);
    }
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if len > max_bytes {
        return Err(FastRpcError::FrameTooLarge {
            len,
            max: max_bytes,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    let decoded = postcard::from_bytes(&payload)?;
    Ok(Some(decoded))
}

/// Incremental streaming `postcard` frame decoder for HTTP/2 `Watch` bodies.
#[derive(Debug)]
pub struct FastFrameDecoder {
    buf: BytesMut,
    max_bytes: usize,
}

impl FastFrameDecoder {
    /// Creates a new streaming decoder capped at `max_bytes` per frame.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max_bytes,
        }
    }

    /// Appends incoming bytes into the frame buffer.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.buf.extend_from_slice(chunk);
    }

    /// Attempts to decode the next complete `T` frame from the buffer.
    ///
    /// # Errors
    ///
    /// Returns [`FastRpcError`] on bad magic, oversized payload, or `postcard` decode error.
    pub fn next_frame<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FastRpcError> {
        if self.buf.len() < FAST_HEADER_LEN {
            return Ok(None);
        }
        if self.buf[..4] != FAST_FRAME_MAGIC {
            return Err(FastRpcError::BadMagic);
        }
        let len = u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;
        if len > self.max_bytes {
            return Err(FastRpcError::FrameTooLarge {
                len,
                max: self.max_bytes,
            });
        }
        if self.buf.len() < FAST_HEADER_LEN + len {
            return Ok(None);
        }
        self.buf.advance(FAST_HEADER_LEN);
        let payload = self.buf.split_to(len);
        let decoded = postcard::from_bytes(&payload)?;
        Ok(Some(decoded))
    }
}
