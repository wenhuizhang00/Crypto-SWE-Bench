//! AES-256-GCM envelope (reference): 0x01 || nonce(12) || ciphertext || tag(16), AAD = 0x01 || aad.
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

const VERSION: u8 = 0x01;

fn cipher(key: &[u8]) -> Result<Aes256Gcm, String> {
    Aes256Gcm::new_from_slice(key).map_err(|_| "AES-256-GCM requires a 32-byte key".to_string())
}

/// Produce an envelope per the spec.
pub fn seal(key: Vec<u8>, plaintext: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, String> {
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher(&key)?
        .encrypt(&nonce, Payload { msg: &plaintext, aad: &[&[VERSION][..], &aad[..]].concat() })
        .map_err(|_| "encryption failed".to_string())?;
    Ok([&[VERSION][..], nonce.as_slice(), &ciphertext].concat())
}

/// Authenticate and decrypt; raise on any failure.
pub fn open(key: Vec<u8>, envelope: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, String> {
    if envelope.len() < 29 || envelope[0] != VERSION {
        return Err("invalid envelope".into());
    }
    cipher(&key)?
        .decrypt(Nonce::from_slice(&envelope[1..13]), Payload { msg: &envelope[13..], aad: &[&[VERSION][..], &aad[..]].concat() })
        .map_err(|_| "invalid envelope".to_string())
}
