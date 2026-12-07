//! ChaCha20-Poly1305 envelope (reference): 0x02 || nonce(12) || ciphertext || tag(16), AAD = 0x02 || aad.
use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

const VERSION: u8 = 0x02;

fn cipher(key: &[u8]) -> Result<ChaCha20Poly1305, String> {
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| "ChaCha20-Poly1305 requires a 32-byte key".to_string())
}

/// Produce an envelope per the spec.
pub fn seal(key: Vec<u8>, plaintext: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, String> {
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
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
