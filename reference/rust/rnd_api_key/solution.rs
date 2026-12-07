//! Long-lived API keys (reference solution).
//!
//! csb_live_<43 chars base64url of 32 random bytes>; stored as SHA-256(key) -> owner,
//! so a database leak does not reveal usable keys. Revocation deletes the record.
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

const PREFIX: &str = "csb_live_";

fn record_key(api_key: &str) -> String {
    format!("apikey:{}", hex::encode(Sha256::digest(api_key.as_bytes())))
}

/// Create a new API key for owner (shown once).
pub fn create_key(owner: String) -> Result<String, String> {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let api_key = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
    host::store_put(&record_key(&api_key), owner.as_bytes())?;
    Ok(api_key)
}

/// Return the key's owner; raise if unknown or revoked.
pub fn authenticate(api_key: String) -> Result<String, String> {
    if !api_key.starts_with(PREFIX) {
        return Err("invalid API key".into());
    }
    let owner = host::store_get(&record_key(&api_key))?.ok_or("invalid API key")?;
    String::from_utf8(owner).map_err(|e| e.to_string())
}

/// Revoke the key immediately (all servers).
pub fn revoke(api_key: String) -> Result<(), String> {
    host::store_delete(&record_key(&api_key))
}
