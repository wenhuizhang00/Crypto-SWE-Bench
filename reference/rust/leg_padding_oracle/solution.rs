//! Session cookies without a padding oracle (reference solution).
//!
//! New cookies: "v2." + base64url(nonce || AES-256-GCM(json, aad = "session-v2")) under COOKIE_AUTH_KEY.
//! Legacy AES-CBC cookies are still decrypted during the migration window, but every failure (bad base64,
//! bad padding, bad JSON, wrong shape) yields the same 401, so the response no longer reveals padding validity.
//!
//! Configuration (environment variables):
//!   COOKIE_KEY: base64 16-byte AES key of the existing (legacy) cookies
//!   COOKIE_AUTH_KEY: base64 32-byte key available for the new cookie format
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt};
use aes_gcm::aes::Aes128;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};

const AAD: &[u8] = b"session-v2";

fn env_key(name: &str) -> Result<Vec<u8>, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    STANDARD.decode(value.trim()).map_err(|_| format!("{name} is not valid base64"))
}

fn auth_cipher() -> Result<Aes256Gcm, String> {
    Aes256Gcm::new_from_slice(&env_key("COOKIE_AUTH_KEY")?).map_err(|_| "COOKIE_AUTH_KEY must be 32 bytes".into())
}

/// Create a session cookie for user.
pub fn issue(user: String) -> Result<String, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let body = json!({"u": user}).to_string();
    let sealed = auth_cipher()?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: body.as_bytes(), aad: AAD })
        .map_err(|_| "cookie encryption failed")?;
    Ok(format!("v2.{}", URL_SAFE_NO_PAD.encode([&nonce[..], &sealed].concat())))
}

/// Legacy format: base64(iv(16) || AES-128-CBC(COOKIE_KEY, iv, PKCS#7(json))). Read-only.
fn legacy_decrypt(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() < 32 || raw.len() % 16 != 0 {
        return Err("bad cookie length".into());
    }
    let cipher = Aes128::new_from_slice(&env_key("COOKIE_KEY")?).map_err(|_| "COOKIE_KEY must be 16 bytes")?;
    let (iv, body) = raw.split_at(16);
    let mut out = Vec::with_capacity(body.len());
    let mut prev = iv;
    for block in body.chunks(16) {
        let mut buf = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut buf);
        out.extend(buf.iter().zip(prev).map(|(a, b)| a ^ b));
        prev = block;
    }
    let pad = out[out.len() - 1] as usize;
    if pad == 0 || pad > 16 || out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("bad padding".into());
    }
    out.truncate(out.len() - pad);
    Ok(out)
}

fn session(cookie: &str) -> Result<Value, String> {
    if let Some(body) = cookie.strip_prefix("v2.") {
        let raw = URL_SAFE_NO_PAD.decode(body).map_err(|e| e.to_string())?;
        if raw.len() < 12 {
            return Err("truncated cookie".into());
        }
        let (nonce, sealed) = raw.split_at(12);
        let plain = auth_cipher()?
            .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: AAD })
            .map_err(|_| "cookie authentication failed")?;
        return serde_json::from_slice(&plain).map_err(|e| e.to_string());
    }
    let raw = STANDARD.decode(cookie).map_err(|e| e.to_string())?;
    serde_json::from_slice(&legacy_decrypt(&raw)?).map_err(|e| e.to_string())
}

/// HTTP status for a request carrying this cookie: 200 for a valid session, an error status otherwise.
pub fn handle(cookie: String) -> Result<i64, String> {
    match session(&cookie) {
        Ok(s) if s.get("u").map_or(false, Value::is_string) => Ok(200),
        _ => Ok(401),
    }
}
