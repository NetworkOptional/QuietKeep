//! Ed25519 identities. The fingerprint is `SHA256:` plus base64 of the key hash, the same
//! format SSH uses, so the verify experience in the app stays consistent.

use std::fs;
use std::path::Path;

use base64::Engine;
use sha2::Digest;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("key generation failed: {0}")]
    Generate(String),
    #[error("stored key is not valid PKCS#8 ed25519")]
    InvalidKey,
}

pub type Result<T> = std::result::Result<T, IdentityError>;

/// An ed25519 keypair identifying one end of a connection.
pub struct Identity {
    pub key: rcgen::KeyPair,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(|e| IdentityError::Generate(e.to_string()))?;
        Ok(Self { key })
    }

    /// `SHA256:` fingerprint of the public key, matching the SSH display format.
    pub fn fingerprint(&self) -> String {
        fingerprint_of_raw_key(self.key.public_key_raw())
    }

    /// PKCS#8 private key bytes, for storage.
    pub fn secret_der(&self) -> Vec<u8> {
        self.key.serialize_der()
    }

    pub fn load(path: &Path) -> Result<Self> {
        let der = fs::read(path)?;
        Self::from_secret_der(&der)
    }

    pub fn from_secret_der(der: &[u8]) -> Result<Self> {
        let pkcs8 = rustls::pki_types::PrivatePkcs8KeyDer::from(der.to_vec());
        let key = rcgen::KeyPair::from_der_and_sign_algo(&rustls::pki_types::PrivateKeyDer::Pkcs8(pkcs8), &rcgen::PKCS_ED25519).map_err(|_| IdentityError::InvalidKey)?;
        Ok(Self { key })
    }

    /// Writes the private key with owner-only permissions, creating parent directories.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut der = self.secret_der();
        write_private(path, &der)?;
        der.zeroize();
        Ok(())
    }
}

use zeroize::Zeroize;

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut f = opts.open(path)?;
    use std::io::Write;
    f.write_all(bytes)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    Ok(())
}

/// `SHA256:` fingerprint of a raw ed25519 public key, matching the SSH display format.
pub fn fingerprint_of_raw_key(raw: &[u8]) -> String {
    let hash = sha2::Sha256::digest(raw);
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_format() {
        let id = Identity::generate().unwrap();
        assert!(id.fingerprint().starts_with("SHA256:"));
        assert_eq!(id.fingerprint().len(), "SHA256:".len() + 43);
    }

    #[test]
    fn roundtrip() {
        let id = Identity::generate().unwrap();
        let fp = id.fingerprint();
        let back = Identity::from_secret_der(&id.secret_der()).unwrap();
        assert_eq!(fp, back.fingerprint());
    }
}
