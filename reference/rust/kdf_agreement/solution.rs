//! Session keys from X25519 (reference solution).
//!
//! session = HKDF-SHA256(ikm = X25519(sk, peer), salt = SHA-256(transcript),
//!                       info = "csb-session-v1" || min(pkA, pkB) || max(pkA, pkB))
//! Raw 32-byte keys. Small-order peer keys (all-zero shared secret) are rejected.
#![allow(unused_imports, unused_variables)]
use crate::host;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

/// Create an ephemeral key pair.
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    Ok((x25519(sk, X25519_BASEPOINT_BYTES).to_vec(), sk.to_vec()))
}

/// Both sides get the same 32-byte key from their own private key, the peer's public key and the transcript.
pub fn derive_session_key(private_key: Vec<u8>, peer_public_key: Vec<u8>, transcript: Vec<u8>) -> Result<Vec<u8>, String> {
    let sk: [u8; 32] = private_key.try_into().map_err(|_| "X25519 keys must be 32 bytes")?;
    let peer: [u8; 32] = peer_public_key.try_into().map_err(|_| "X25519 keys must be 32 bytes")?;
    let shared = x25519(sk, peer);
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err("invalid peer public key".into());
    }
    let mine = x25519(sk, X25519_BASEPOINT_BYTES);
    let info = [&b"csb-session-v1"[..], &mine.min(peer), &mine.max(peer)].concat();
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&Sha256::digest(&transcript)), &shared).expand(&info, &mut key).map_err(|e| e.to_string())?;
    Ok(key.to_vec())
}
