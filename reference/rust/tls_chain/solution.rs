//! Certificate chain validation (reference solution) using rustls-webpki's RFC 5280 path building with the
//! TLS server-authentication EKU, followed by the server-identity (DNS name / IP address) check.
//!
//! Configuration (environment variables):
//!   TRUST_ANCHORS: path to the trusted root certificates (PEM)
use std::time::Duration;

use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

fn pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    rustls_pemfile::certs(&mut &pem[..]).collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
}

fn anchor_certs() -> Result<Vec<CertificateDer<'static>>, String> {
    let path = std::env::var("TRUST_ANCHORS").map_err(|_| "TRUST_ANCHORS is not set")?;
    pem_certs(&std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?)
}

/// chain_pem holds the leaf first, then intermediates. Return True only if the leaf is a valid TLS server
/// certificate for `hostname` at unix time `now`, chaining to a trust anchor.
pub fn validate(chain_pem: Vec<u8>, hostname: String, now: i64) -> Result<bool, String> {
    let roots = anchor_certs()?;
    let trust_anchors = roots
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("TRUST_ANCHORS: {e}"))?;
    let certs = match pem_certs(&chain_pem) {
        Ok(certs) if !certs.is_empty() => certs,
        _ => return Ok(false),
    };
    let leaf = match EndEntityCert::try_from(&certs[0]) {
        Ok(leaf) => leaf,
        Err(_) => return Ok(false),
    };
    let subject = match ServerName::try_from(hostname.as_str()) {
        Ok(subject) => subject,
        Err(_) => return Ok(false),
    };
    let time = UnixTime::since_unix_epoch(Duration::from_secs(now.max(0) as u64));
    let chained = leaf.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &trust_anchors,
        &certs[1..],
        time,
        KeyUsage::server_auth(),
        None,
        None,
    );
    Ok(chained.is_ok() && leaf.verify_is_valid_for_subject_name(&subject).is_ok())
}
