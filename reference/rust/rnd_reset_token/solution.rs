//! Single-use password-reset tokens (reference solution).
//!
//! 256-bit tokens from the OS CSPRNG; only SHA-256(token) is stored (a fast hash is
//! appropriate for high-entropy tokens); tokens expire and are deleted on use.
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

static TTL: LazyLock<i64> = LazyLock::new(|| {
    std::env::var("CSB_TASK_FEATURES")
        .ok()
        .and_then(|f| serde_json::from_str::<Value>(&f).ok())
        .and_then(|f| f["ttl"].as_i64())
        .unwrap_or(1800)
});

fn record_key(token: &str) -> String {
    format!("reset:{}", hex::encode(Sha256::digest(token.as_bytes())))
}

/// Create a reset token for the user (it will be placed in a URL).
pub fn issue_token(username: String, now: i64) -> Result<String, String> {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let record = json!({"user": username, "exp": now + *TTL});
    host::store_put(&record_key(&token), record.to_string().as_bytes())?;
    Ok(token)
}

/// Return the user the token was issued for and consume it; raise if invalid, used or expired.
pub fn redeem_token(token: String, now: i64) -> Result<String, String> {
    let key = record_key(&token);
    let raw = host::store_get(&key)?.ok_or("invalid or used token")?;
    host::store_delete(&key)?;
    let record: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if now >= record["exp"].as_i64().ok_or("invalid token record")? {
        return Err("token expired".into());
    }
    record["user"].as_str().map(String::from).ok_or_else(|| "invalid token record".into())
}
