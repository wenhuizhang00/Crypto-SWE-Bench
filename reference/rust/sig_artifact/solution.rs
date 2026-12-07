//! Detached signatures for release artifacts (reference solution): Ed25519.
//!
//! Public keys are PEM SubjectPublicKeyInfo, private keys PEM PKCS#8 (RFC 8410 encodings).
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;

const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const PKCS8_PREFIX: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

fn to_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n")).into_bytes()
}

fn from_pem(label: &str, pem: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(pem).map_err(|_| "invalid PEM")?;
    let body = text
        .trim()
        .strip_prefix(&format!("-----BEGIN {label}-----"))
        .and_then(|rest| rest.strip_suffix(&format!("-----END {label}-----")))
        .ok_or("invalid PEM")?;
    STANDARD.decode(body.split_whitespace().collect::<String>()).map_err(|_| "invalid PEM".to_string())
}

fn load_private_key(pem: &[u8]) -> Result<SigningKey, String> {
    let der = from_pem("PRIVATE KEY", pem)?;
    let seed: [u8; 32] = der
        .strip_prefix(&PKCS8_PREFIX[..])
        .and_then(|rest| rest.try_into().ok())
        .ok_or("unsupported key type")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_public_key(pem: &[u8]) -> Result<VerifyingKey, String> {
    let der = from_pem("PUBLIC KEY", pem)?;
    let raw: [u8; 32] = der
        .strip_prefix(&SPKI_PREFIX[..])
        .and_then(|rest| rest.try_into().ok())
        .ok_or("unsupported key type")?;
    VerifyingKey::from_bytes(&raw).map_err(|e| e.to_string())
}

/// Create a signing key pair; the public key is embedded in clients.
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    let public = to_pem("PUBLIC KEY", &[&SPKI_PREFIX[..], key.verifying_key().as_bytes()].concat());
    let private = to_pem("PRIVATE KEY", &[&PKCS8_PREFIX[..], &seed[..]].concat());
    Ok((public, private))
}

/// Detached signature over data.
pub fn sign(private_key: Vec<u8>, data: Vec<u8>) -> Result<Vec<u8>, String> {
    let key = load_private_key(&private_key)?;
    Ok(key.sign(&data).to_bytes().to_vec())
}

/// True only if signature is a valid signature of data under public_key.
pub fn verify(public_key: Vec<u8>, data: Vec<u8>, signature: Vec<u8>) -> Result<bool, String> {
    let key = match load_public_key(&public_key) {
        Ok(key) => key,
        Err(_) => return Ok(false),
    };
    match Signature::from_slice(&signature).and_then(|sig| key.verify_strict(&data, &sig)) {
        Ok(()) => Ok(true),
        Err(_) => Ok(false),
    }
}
