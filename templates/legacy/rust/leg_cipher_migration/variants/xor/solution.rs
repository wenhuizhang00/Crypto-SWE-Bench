//! Encrypted customer records (current production code).
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
//!
//! Configuration (environment variables):
//!   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::host;

fn key() -> Result<Vec<u8>, String> {
    let key = std::env::var("LEGACY_KEY").map_err(|_| "LEGACY_KEY is not set")?;
    STANDARD.decode(key.trim()).map_err(|e| e.to_string())
}

fn xor(data: &[u8]) -> Result<Vec<u8>, String> {
    let key = key()?;
    Ok(data.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect())
}

pub fn save(record_id: String, data: Vec<u8>) -> Result<(), String> {
    host::store_put(&format!("rec:{record_id}"), STANDARD.encode(xor(&data)?).as_bytes())
}

pub fn load(record_id: String) -> Result<Vec<u8>, String> {
    let blob = host::store_get(&format!("rec:{record_id}"))?.ok_or_else(|| format!("no record {record_id}"))?;
    xor(&STANDARD.decode(blob).map_err(|e| e.to_string())?)
}

pub fn migrate_all() -> Result<i64, String> {
    Err("not implemented".into())
}
