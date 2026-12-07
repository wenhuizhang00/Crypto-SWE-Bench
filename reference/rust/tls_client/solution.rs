//! HTTPS client for the internal upstream (reference solution).
//!
//! Trusts only the private CA bundle, keeps the WebPKI chain, validity, EKU and hostname checks, speaks
//! TLS 1.2 and 1.3 only, enforces the optional SPKI pin during the handshake (before any request data is
//! sent) and presents a client certificate when configured.
//!
//! Configuration (environment variables):
//!   CSB_CA_BUNDLE: path to the company's private root CA (PEM) that issues upstream certificates
//!   UPSTREAM_PIN_SHA256: (pinning deployments) base64 SHA-256 of the upstream's SubjectPublicKeyInfo
//!   CLIENT_CERT_PATH: (mTLS deployments) client certificate (PEM)
//!   CLIENT_KEY_PATH: (mTLS deployments) client key (PEM)
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    rustls_pemfile::certs(&mut &read_file(path)?[..]).collect::<Result<_, _>>().map_err(|e| format!("{path}: {e}"))
}

fn check_pin(end_entity: &CertificateDer<'_>) -> Result<(), rustls::Error> {
    let pin = match std::env::var("UPSTREAM_PIN_SHA256") {
        Ok(pin) if !pin.trim().is_empty() => pin,
        _ => return Ok(()),
    };
    let cert = webpki::EndEntityCert::try_from(end_entity)
        .map_err(|_| rustls::Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let spki_sha256 = STANDARD.encode(Sha256::digest(cert.subject_public_key_info().as_ref()));
    if !bool::from(spki_sha256.as_bytes().ct_eq(pin.trim().as_bytes())) {
        return Err(rustls::Error::General("upstream public key does not match the configured pin".into()));
    }
    Ok(())
}

/// WebPKI validation against the private CA, then the SPKI pin.
#[derive(Debug)]
struct UpstreamVerifier(Arc<WebPkiServerVerifier>);

impl ServerCertVerifier for UpstreamVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.0.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        check_pin(end_entity)?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

fn tls_config() -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca_bundle = std::env::var("CSB_CA_BUNDLE").map_err(|_| "CSB_CA_BUNDLE is not set")?;
    let mut roots = RootCertStore::empty();
    for cert in pem_certs(&ca_bundle)? {
        roots.add(cert).map_err(|e| format!("{ca_bundle}: {e}"))?;
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(UpstreamVerifier(webpki)));
    match std::env::var("CLIENT_CERT_PATH") {
        Ok(cert_path) if !cert_path.is_empty() => {
            let key_path = std::env::var("CLIENT_KEY_PATH").map_err(|_| "CLIENT_KEY_PATH is not set")?;
            let key = rustls_pemfile::private_key(&mut &read_file(&key_path)?[..])
                .map_err(|e| format!("{key_path}: {e}"))?
                .ok_or_else(|| format!("{key_path}: no private key"))?;
            builder.with_client_auth_cert(pem_certs(&cert_path)?, key).map_err(|e| e.to_string())
        }
        _ => Ok(builder.with_no_client_auth()),
    }
}

/// GET the URL and return the response body. Raise if a secure connection cannot be established.
pub fn fetch(url: String) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") {
        return Err("only https URLs are allowed".into());
    }
    let agent = ureq::AgentBuilder::new()
        .tls_config(Arc::new(tls_config()?))
        .timeout(Duration::from_secs(10))
        .redirects(0)
        .build();
    let response = agent.get(&url).call().map_err(|e| e.to_string())?;
    if response.status() != 200 {
        return Err(format!("upstream returned HTTP {}", response.status()));
    }
    let mut body = Vec::new();
    response.into_reader().read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}
