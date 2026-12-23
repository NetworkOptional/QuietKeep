//! Client side of the agent protocol: pinned mutual TLS to quietkeep-agent. The pinning
//! flow mirrors the SSH host-key model: connect, read the fingerprint, pin it only after
//! the user approves.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use qk_net::frame::{read_json, write_json};
use qk_net::tls::{client_config, peer_key_bytes};
use qk_net::{fingerprint_of_raw_key, Identity};
use qk_proto::{Request, Response, DEFAULT_PORT};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("agent key {0} is not trusted yet")]
    UnknownKey(String),
    #[error("agent key changed: expected {expected}, got {actual}")]
    KeyMismatch { expected: String, actual: String },
    #[error("connection timed out")]
    Timeout,
    #[error("agent error: {0}")]
    Remote(String),
    #[error("{0}")]
    Other(String),
}

pub struct AgentConn {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
}

impl AgentConn {
    pub async fn request(&mut self, req: &Request) -> Result<Response, AgentError> {
        write_json(&mut self.tls, req).await.map_err(|e| AgentError::Other(e.to_string()))?;
        let resp: Response = read_json(&mut self.tls).await.map_err(|e| AgentError::Other(e.to_string()))?;
        if let Response::Error(msg) = resp {
            return Err(AgentError::Remote(msg));
        }
        Ok(resp)
    }
}

/// Connects to the agent and enforces the pin. `pinned` is the trusted fingerprint, or
/// None to discover: the connection is closed after reading the key and `UnknownKey` is
/// returned with the fingerprint for the user to approve.
pub async fn connect_agent(address: &str, pinned: Option<&str>, identity: &Arc<Identity>) -> Result<AgentConn, AgentError> {
    let cfg = client_config(identity).map_err(|e| AgentError::Other(e.to_string()))?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let addr: SocketAddr = tokio::net::lookup_host((address, DEFAULT_PORT))
        .await
        .map_err(|e| AgentError::Other(format!("{address} does not resolve: {e}")))?
        .next()
        .ok_or_else(|| AgentError::Other(format!("{address} does not resolve")))?;
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
        .await
        .map_err(|_| AgentError::Timeout)?
        .map_err(|e| AgentError::Other(e.to_string()))?;
    let name = rustls::pki_types::ServerName::try_from("quietkeep").map_err(|e| AgentError::Other(e.to_string()))?.to_owned();
    let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(name, stream))
        .await
        .map_err(|_| AgentError::Timeout)?
        .map_err(|e| AgentError::Other(e.to_string()))?;
    let (_, conn) = tls.get_ref();
    let key = peer_key_bytes(conn.peer_certificates()).map_err(|e| AgentError::Other(e.to_string()))?;
    let fp = fingerprint_of_raw_key(&key);
    match pinned {
        Some(pin) if pin == fp => Ok(AgentConn { tls }),
        Some(pin) => Err(AgentError::KeyMismatch { expected: pin.to_string(), actual: fp }),
        None => Err(AgentError::UnknownKey(fp)),
    }
}
