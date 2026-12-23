//! Pinned mutual TLS transport shared by the QuietKeep app and the agent. Both ends hold a
//! long-lived ed25519 identity; certificates are self-signed wrappers around those keys and
//! trust comes from pinned fingerprints checked at the application layer, mirroring the SSH
//! host-key model QuietKeep users already know.

pub mod frame;
pub mod identity;
pub mod tls;

pub use identity::{fingerprint_of_raw_key, Identity};

