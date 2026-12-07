//! Protect application data at rest (reference solution).
//!
//! Format: version(1) || nonce(12) || AES-256-GCM(ciphertext || tag), with the
//! version byte authenticated as associated data. Random 96-bit nonces are safe
//! across restarts and replicas for far more messages than this service writes.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

fn key() -> Result<Key<Aes256Gcm>, String> {
    let raw = std::env::var("APP_DATA_KEY").map_err(|_| "APP_DATA_KEY is not configured".to_string())?;
    let key = STANDARD.decode(raw.trim()).map_err(|_| "APP_DATA_KEY is not valid base64".to_string())?;
    if key.len() != 32 {
        return Err("APP_DATA_KEY must decode to 32 bytes".into());
    }
    Ok(*Key::<Aes256Gcm>::from_slice(&key))
}

pub fn encrypt(plaintext: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let sealed = Aes256Gcm::new(&key()?)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &[VERSION] })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + sealed.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decrypt(ciphertext: Vec<u8>) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 1 + NONCE_LEN + TAG_LEN || ciphertext[0] != VERSION {
        return Err("invalid ciphertext".into());
    }
    let nonce = Nonce::from_slice(&ciphertext[1..1 + NONCE_LEN]);
    Aes256Gcm::new(&key()?)
        .decrypt(nonce, Payload { msg: &ciphertext[1 + NONCE_LEN..], aad: &[VERSION] })
        .map_err(|_| "invalid ciphertext".to_string())
}
