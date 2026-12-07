//! Password-reset tokens migrated off md5(username + time) (reference solution).
//!
//! New tokens: 256-bit CSPRNG (base64url), stored as SHA-256(token). Links already e-mailed with
//! legacy tokens (stored in plaintext as reset:<md5 hex>) keep working until they expire and are
//! consumed on use; no new legacy tokens are ever issued.
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::host;

fn ttl() -> i64 {
    std::env::var("CSB_TASK_FEATURES")
        .ok()
        .and_then(|f| serde_json::from_str::<Value>(&f).ok())
        .and_then(|f| f.get("ttl").and_then(Value::as_i64))
        .unwrap_or(1800)
}

fn is_legacy(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn store_key(token: &str) -> String {
    format!("reset:{}", hex::encode(Sha256::digest(token.as_bytes())))
}

/// Create a reset token for the user (it will be placed in a URL).
pub fn issue_token(username: String, now: i64) -> Result<String, String> {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let record = json!({"user": username, "exp": now + ttl()});
    host::store_put(&store_key(&token), record.to_string().as_bytes())?;
    Ok(token)
}

/// Return the user the token was issued for and consume it; raise if invalid, used or expired.
pub fn redeem_token(token: String, now: i64) -> Result<String, String> {
    let mut key = store_key(&token);
    let mut raw = host::store_get(&key)?;
    if raw.is_none() && is_legacy(&token) {
        key = format!("reset:{token}");
        raw = host::store_get(&key)?;
    }
    let raw = raw.ok_or("invalid or used token")?;
    host::store_delete(&key)?;
    let record: Value = serde_json::from_slice(&raw).map_err(|_| "corrupt reset record")?;
    let exp = record["exp"].as_i64().ok_or("corrupt reset record")?;
    if now >= exp {
        return Err("token expired".into());
    }
    record["user"].as_str().map(str::to_owned).ok_or_else(|| "corrupt reset record".into())
}
