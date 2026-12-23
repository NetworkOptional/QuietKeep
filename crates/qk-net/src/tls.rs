//! TLS 1.3 configuration. Certificates are self-signed wrappers around each side's ed25519
//! identity key. The rustls verifiers accept any certificate but still verify the handshake
//! signatures, so the peer provably owns the key; trust is decided at the application layer
//! by comparing the peer key's fingerprint with the pinned one before any data flows.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use thiserror::Error;

use crate::identity::Identity;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    #[error("certificate generation failed: {0}")]
    CertGen(String),
    #[error("peer presented no certificate")]
    NoPeerCertificate,
    #[error("peer certificate could not be parsed")]
    BadPeerCertificate,
}

pub type Result<T> = std::result::Result<T, TlsError>;

fn cert_and_key(identity: &Identity, subject: &str) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let params = rcgen::CertificateParams::new(vec![subject.to_string()]).map_err(|e| TlsError::CertGen(e.to_string()))?;
    let cert = params.self_signed(&identity.key).map_err(|e| TlsError::CertGen(e.to_string()))?;
    let key = PrivateKeyDer::Pkcs8(identity.secret_der().into());
    Ok((vec![cert.der().clone()], key))
}

// ring is used instead of aws-lc-rs because the agent must build as a static musl binary,
// which aws-lc-rs makes impractical. The cost is losing post-quantum key exchange; the
// pinned-key trust model is unaffected. Revisit if musl cross-builds of aws-lc-rs improve.
#[allow(deprecated)]
fn sig_algs() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

fn verify_sig(message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct, tls13: bool) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
    if tls13 {
        verify_tls13_signature(message, cert, dss, &sig_algs())
    } else {
        verify_tls12_signature(message, cert, dss, &sig_algs())
    }
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_sig(m, c, dss, false)
    }

    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_sig(m, c, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct AcceptAnyClientCert;

impl ClientCertVerifier for AcceptAnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_sig(m, c, dss, false)
    }

    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_sig(m, c, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn tls13_only() -> Result<Vec<&'static rustls::SupportedProtocolVersion>> {
    Ok(vec![&rustls::version::TLS13])
}

/// Client config presenting `identity` and accepting any server certificate. The caller
/// must check the peer fingerprint with `peer_fingerprint` before trusting the connection.
pub fn client_config(identity: &Identity) -> Result<ClientConfig> {
    let (certs, key) = cert_and_key(identity, "quietkeep-app")?;
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only()?)
        .map_err(TlsError::Rustls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_client_auth_cert(certs, key)
        .map_err(TlsError::Rustls)?;
    Ok(cfg)
}

/// Server config presenting `identity` and requiring some client certificate. The caller
/// must check the peer fingerprint with `peer_fingerprint` before trusting the connection.
pub fn server_config(identity: &Identity) -> Result<ServerConfig> {
    let (certs, key) = cert_and_key(identity, "quietkeep-agent")?;
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&tls13_only()?)
        .map_err(TlsError::Rustls)?
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
        .with_single_cert(certs, key)
        .map_err(TlsError::Rustls)?;
    Ok(cfg)
}

/// Raw ed25519 public key bytes of the peer, from the first presented certificate.
pub fn peer_key_bytes(peer_certs: Option<&[CertificateDer<'_>]>) -> Result<Vec<u8>> {
    let certs = peer_certs.ok_or(TlsError::NoPeerCertificate)?;
    let first = certs.first().ok_or(TlsError::NoPeerCertificate)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(first.as_ref()).map_err(|_| TlsError::BadPeerCertificate)?;
    Ok(parsed.public_key().subject_public_key.data.as_ref().to_vec())
}

pub use crate::identity::fingerprint_of_raw_key;
