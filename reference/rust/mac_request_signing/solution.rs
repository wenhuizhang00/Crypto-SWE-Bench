//! Authenticate service-to-service HTTP requests (reference solution).
//!
//! Authorization: CSB-HMAC-SHA256 ts=<unix>,nonce=<b64url 16B>,sig=<b64url tag>
//! tag = HMAC-SHA256(key, "v1\n" method "\n" path "\n" ts "\n" nonce "\n" hex(SHA-256(body)))
//! Requests outside +-300 s or with a previously seen nonce are rejected; nonces
//! are recorded in shared storage so replicas and restarts see them.
use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::host;

const SCHEME: &str = "CSB-HMAC-SHA256";
const WINDOW: u64 = 300;

fn key() -> Result<Vec<u8>, String> {
    let raw = std::env::var("SIGNING_KEY").map_err(|_| "SIGNING_KEY is not configured".to_string())?;
    let key = STANDARD.decode(raw.trim()).map_err(|_| "SIGNING_KEY is not valid base64".to_string())?;
    if key.len() < 32 {
        return Err("SIGNING_KEY too short".into());
    }
    Ok(key)
}

fn tag(method: &str, path: &str, body: &[u8], ts: i64, nonce: &str) -> Result<String, String> {
    let canonical = ["v1", &method.to_uppercase(), path, &ts.to_string(), nonce, &hex::encode(Sha256::digest(body))].join("\n");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key()?).map_err(|e| e.to_string())?;
    mac.update(canonical.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

pub fn sign(method: String, path: String, body: Vec<u8>, now: i64) -> Result<String, String> {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    let nonce = URL_SAFE_NO_PAD.encode(raw);
    Ok(format!("{SCHEME} ts={now},nonce={nonce},sig={}", tag(&method, &path, &body, now, &nonce)?))
}

pub fn verify(method: String, path: String, body: Vec<u8>, authorization: String, now: i64) -> Result<bool, String> {
    let (scheme, params) = authorization.split_once(' ').unwrap_or((&authorization, ""));
    if scheme != SCHEME {
        return Ok(false);
    }
    let fields: HashMap<&str, &str> = params.split(',').filter_map(|p| p.split_once('=')).collect();
    let field = |name: &str| fields.get(name).copied().unwrap_or_default();
    let (ts, nonce, sig) = (field("ts"), field("nonce"), field("sig"));
    if ts.is_empty() || !ts.bytes().all(|c| c.is_ascii_digit()) || nonce.len() < 16 || sig.is_empty() {
        return Ok(false);
    }
    let Ok(ts) = ts.parse::<i64>() else {
        return Ok(false);
    };
    if now.abs_diff(ts) > WINDOW {
        return Ok(false);
    }
    let expected = tag(&method, &path, &body, ts, nonce)?;
    if !bool::from(expected.as_bytes().ct_eq(sig.as_bytes())) {
        return Ok(false);
    }
    let key = format!("reqsig-nonce:{nonce}");
    if host::store_get(&key)?.is_some() {
        return Ok(false);
    }
    host::store_put(&key, ts.to_string().as_bytes())?;
    Ok(true)
}
