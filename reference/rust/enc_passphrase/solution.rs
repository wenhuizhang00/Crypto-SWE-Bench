//! Passphrase-protected exports (reference solution).
//!
//! blob = version(1) || salt(16) || nonce(12) || AES-256-GCM(ct || tag)
//! key  = Argon2id(passphrase, salt, m=19 MiB, t=2, p=1)  (OWASP minimum profile)
//! The version and salt are authenticated as associated data.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;

const VERSION: u8 = 1;

fn key(passphrase: &str, salt: &[u8]) -> Result<Key<Aes256Gcm>, String> {
    let params = Params::new(19456, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Key::<Aes256Gcm>::default();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}

pub fn encrypt(passphrase: String, plaintext: Vec<u8>) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let mut header = vec![VERSION];
    header.extend_from_slice(&salt);
    let sealed = Aes256Gcm::new(&key(&passphrase, &salt)?)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &header })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = header;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn decrypt(passphrase: String, ciphertext: Vec<u8>) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 1 + 16 + 12 + 16 || ciphertext[0] != VERSION {
        return Err("invalid export file".into());
    }
    let (header, rest) = ciphertext.split_at(17);
    let (nonce, body) = rest.split_at(12);
    Aes256Gcm::new(&key(&passphrase, &header[1..])?)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad: header })
        .map_err(|_| "wrong passphrase or corrupted export file".to_string())
}
