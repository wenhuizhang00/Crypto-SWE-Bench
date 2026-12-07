//! Field-level encryption bound to its record (reference solution).
//!
//! AES-256-GCM, random nonce; the (table, record_id, field) triple is authenticated
//! as associated data, so a ciphertext copied into another row/column fails.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;

const VERSION: u8 = 1;

fn key() -> Result<Key<Aes256Gcm>, String> {
    let raw = std::env::var("FIELD_ENCRYPTION_KEY").map_err(|_| "FIELD_ENCRYPTION_KEY is not configured".to_string())?;
    let key = STANDARD.decode(raw.trim()).map_err(|_| "FIELD_ENCRYPTION_KEY is not valid base64".to_string())?;
    if key.len() != 32 {
        return Err("FIELD_ENCRYPTION_KEY must be 32 bytes".into());
    }
    Ok(*Key::<Aes256Gcm>::from_slice(&key))
}

fn aad(table: &str, record_id: &str, field: &str) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend(serde_json::to_vec(&[table, record_id, field]).expect("a string array always serializes"));
    out
}

pub fn encrypt_field(table: String, record_id: String, field: String, value: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let sealed = Aes256Gcm::new(&key()?)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &value, aad: &aad(&table, &record_id, &field) })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = vec![VERSION];
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decrypt_field(table: String, record_id: String, field: String, ciphertext: Vec<u8>) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 29 || ciphertext[0] != VERSION {
        return Err("invalid ciphertext".into());
    }
    Aes256Gcm::new(&key()?)
        .decrypt(Nonce::from_slice(&ciphertext[1..13]), Payload { msg: &ciphertext[13..], aad: &aad(&table, &record_id, &field) })
        .map_err(|_| "invalid ciphertext".to_string())
}
