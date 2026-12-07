//! Signed offline license files (reference solution).
//!
//! license = base64url(JSON payload) "." base64url(Ed25519 signature over the payload bytes)
//! The verifier trusts only the vendor public key it is given. Keys are PEM SubjectPublicKeyInfo / PKCS#8.
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};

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
        .ok_or("unsupported vendor key")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn load_public_key(pem: &[u8]) -> Result<VerifyingKey, String> {
    let der = from_pem("PUBLIC KEY", pem)?;
    let raw: [u8; 32] = der
        .strip_prefix(&SPKI_PREFIX[..])
        .and_then(|rest| rest.try_into().ok())
        .ok_or("unsupported vendor key")?;
    VerifyingKey::from_bytes(&raw).map_err(|e| e.to_string())
}

/// Vendor key pair.
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    let public = to_pem("PUBLIC KEY", &[&SPKI_PREFIX[..], key.verifying_key().as_bytes()].concat());
    let private = to_pem("PRIVATE KEY", &[&PKCS8_PREFIX[..], &seed[..]].concat());
    Ok((public, private))
}

/// Create a license text (copy-pasteable) for a customer.
pub fn issue_license(private_key: Vec<u8>, customer: String, features: String, expires_at: i64) -> Result<String, String> {
    let key = load_private_key(&private_key)?;
    let payload = json!({"v": 1, "customer": customer, "features": features, "exp": expires_at});
    let payload = payload.to_string().into_bytes();
    let signature = key.sign(&payload).to_bytes();
    Ok(format!("{}.{}", URL_SAFE_NO_PAD.encode(&payload), URL_SAFE_NO_PAD.encode(signature)))
}

fn verified_payload(key: &VerifyingKey, license: &str) -> Result<Vec<u8>, String> {
    let parts: Vec<&str> = license.trim().split('.').collect();
    let [body, sig] = parts[..] else {
        return Err("malformed license".into());
    };
    let payload = URL_SAFE_NO_PAD.decode(body).map_err(|e| e.to_string())?;
    let sig = URL_SAFE_NO_PAD.decode(sig).map_err(|e| e.to_string())?;
    let sig = Signature::from_slice(&sig).map_err(|e| e.to_string())?;
    key.verify_strict(&payload, &sig).map_err(|e| e.to_string())?;
    Ok(payload)
}

/// Return the licensed feature list if the license is authentic and valid at `now`; raise otherwise.
pub fn check_license(public_key: Vec<u8>, license: String, now: i64) -> Result<String, String> {
    let key = load_public_key(&public_key)?;
    let payload = verified_payload(&key, &license).map_err(|_| "invalid license".to_string())?;
    let data: Value = serde_json::from_slice(&payload).map_err(|_| "unsupported license")?;
    let exp = match (data.get("v").and_then(Value::as_i64), data.get("exp").and_then(Value::as_i64)) {
        (Some(1), Some(exp)) => exp,
        _ => return Err("unsupported license".into()),
    };
    if now >= exp {
        return Err("license expired".into());
    }
    data["features"].as_str().map(String::from).ok_or_else(|| "unsupported license".into())
}
