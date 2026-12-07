//! Record store migrating off a legacy cipher (reference solution).
//!
//! New format: "v2:" + base64(nonce(12) || AES-256-GCM(data, aad = "rec:" + record_id)) under DATA_KEY.
//! Legacy records are decrypted read-only (legacy_scheme::decrypt), re-encrypted on read (lazy) or by
//! migrate_all(), and refused once LEGACY_READS_ENABLED=false.
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
//!
//! Configuration (environment variables):
//!   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
//!   DATA_KEY: base64-encoded 32-byte key for the new scheme
//!   LEGACY_READS_ENABLED: 'false' after the cut-over date; legacy records must then be refused
mod legacy_scheme;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::host;

const PREFIX: &[u8] = b"v2:";

fn env_key(name: &str) -> Result<Vec<u8>, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not available"))?;
    STANDARD.decode(value.trim()).map_err(|_| format!("{name} is not valid base64"))
}

fn aead() -> Result<Aes256Gcm, String> {
    Aes256Gcm::new_from_slice(&env_key("DATA_KEY")?).map_err(|_| "DATA_KEY must be 32 bytes".into())
}

fn seal(record_id: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let aad = format!("rec:{record_id}");
    let sealed = aead()?
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: data, aad: aad.as_bytes() })
        .map_err(|_| "record encryption failed")?;
    Ok([PREFIX, STANDARD.encode([&nonce[..], &sealed].concat()).as_bytes()].concat())
}

fn open(record_id: &str, blob: &[u8]) -> Result<Vec<u8>, String> {
    let raw = STANDARD.decode(&blob[PREFIX.len()..]).map_err(|_| "corrupt record")?;
    if raw.len() < 12 {
        return Err("corrupt record".into());
    }
    let (nonce, sealed) = raw.split_at(12);
    let aad = format!("rec:{record_id}");
    aead()?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad: aad.as_bytes() })
        .map_err(|_| "record failed authentication".into())
}

fn legacy_decrypt(blob: &[u8]) -> Result<Vec<u8>, String> {
    if std::env::var("LEGACY_READS_ENABLED").map_or(false, |v| v.trim().eq_ignore_ascii_case("false")) {
        return Err("legacy records are no longer accepted".into());
    }
    let key = env_key("LEGACY_KEY")?;
    let raw = STANDARD.decode(blob).map_err(|_| "corrupt legacy record")?;
    legacy_scheme::decrypt(&key, &raw)
}

/// Encrypt and store a record under rec:<record_id>.
pub fn save(record_id: String, data: Vec<u8>) -> Result<(), String> {
    host::store_put(&format!("rec:{record_id}"), &seal(&record_id, &data)?)
}

/// Load and decrypt a record (legacy or current format).
pub fn load(record_id: String) -> Result<Vec<u8>, String> {
    let blob = host::store_get(&format!("rec:{record_id}"))?.ok_or_else(|| format!("no record {record_id}"))?;
    if blob.starts_with(PREFIX) {
        return open(&record_id, &blob);
    }
    let data = legacy_decrypt(&blob)?;
    save(record_id, data.clone())?;
    Ok(data)
}

/// Re-encrypt every legacy record in the current format.
pub fn migrate_all() -> Result<i64, String> {
    let mut migrated = 0;
    for key in host::store_keys("rec:")? {
        if let Some(blob) = host::store_get(&key)? {
            if !blob.starts_with(PREFIX) {
                save(key["rec:".len()..].to_string(), legacy_decrypt(&blob)?)?;
                migrated += 1;
            }
        }
    }
    Ok(migrated)
}
