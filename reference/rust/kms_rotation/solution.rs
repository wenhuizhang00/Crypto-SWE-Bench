//! Versioned-key encryption (reference solution).
//!
//! blob = len(version) || version || nonce(12) || AES-256-GCM(ct || tag), AAD = "v1|" || version.
//! Keys are fetched from the keyring on every call (no caching), so retiring a
//! version takes effect immediately.
#![allow(unused_imports, unused_variables)]
use crate::host;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

fn aad(version: &[u8]) -> Vec<u8> {
    [&b"v1|"[..], version].concat()
}

fn cipher(version: &[u8]) -> Result<Aes256Gcm, String> {
    let version = std::str::from_utf8(version).map_err(|_| "malformed blob")?;
    let key = host::keys_get(version)?;
    Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())
}

/// Encrypt with the currently active key version.
pub fn encrypt(data: Vec<u8>) -> Result<Vec<u8>, String> {
    let version = host::keys_active()?.into_bytes();
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher(&version)?
        .encrypt(&nonce, Payload { msg: &data, aad: &aad(&version) })
        .map_err(|e| e.to_string())?;
    Ok([&[version.len() as u8][..], version.as_slice(), nonce.as_slice(), ct.as_slice()].concat())
}

/// Decrypt a blob produced under any non-retired key version.
pub fn decrypt(blob: Vec<u8>) -> Result<Vec<u8>, String> {
    let (&n, rest) = blob.split_first().ok_or("empty blob")?;
    let n = usize::from(n);
    if rest.len() < n + 12 + 16 {
        return Err("malformed blob".into());
    }
    let (version, rest) = rest.split_at(n);
    let (nonce, ct) = rest.split_at(12);
    cipher(version)?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad(version) })
        .map_err(|_| "blob is not authentic".into())
}

/// Re-encrypt a blob under the active key version.
pub fn reencrypt(blob: Vec<u8>) -> Result<Vec<u8>, String> {
    encrypt(decrypt(blob)?)
}
