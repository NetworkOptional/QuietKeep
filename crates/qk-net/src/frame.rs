//! Length-prefixed frames on a TLS stream. One leading type byte, then a big-endian u32
//! length, then payload. Type 0 is a JSON control message, type 1 is a raw binary chunk
//! such as streaming command output.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use thiserror::Error;

pub const MAX_FRAME: usize = 16 * 1024 * 1024;
pub const TYPE_JSON: u8 = 0;
pub const TYPE_BINARY: u8 = 1;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("frame exceeded {MAX_FRAME} bytes")]
    TooLarge,
    #[error("unknown frame type {0}")]
    UnknownType(u8),
}

pub type Result<T> = std::result::Result<T, FrameError>;

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    w.write_u8(kind).await?;
    w.write_u32(payload.len() as u32).await?;
    w.write_all(payload).await?;
    w.flush().await?;
    Ok(())
}

pub async fn write_json<W: AsyncWrite + Unpin, T: serde::Serialize>(w: &mut W, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value).map_err(|e| FrameError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    write_frame(w, TYPE_JSON, &bytes).await
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let kind = r.read_u8().await?;
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge);
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok((kind, buf))
}

pub async fn read_json<R: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(r: &mut R) -> Result<T> {
    let (kind, buf) = read_frame(r).await?;
    if kind != TYPE_JSON {
        return Err(FrameError::UnknownType(kind));
    }
    serde_json::from_slice(&buf).map_err(|e| FrameError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))
}
