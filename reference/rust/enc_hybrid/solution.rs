//! Public-key encryption for a recipient (reference solution), ECIES-style:
//! ephemeral X25519 -> HKDF-SHA256 (bound to both public keys) -> AES-256-GCM.
//!
//! ciphertext = ephemeral_public(32) || nonce(12) || AES-GCM(ct || tag); keys are raw 32 bytes.
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

const INFO: &[u8] = b"csb-hybrid-v1";

fn raw32(bytes: &[u8], what: &str) -> Result<[u8; 32], String> {
    bytes.try_into().map_err(|_| format!("{what} must be 32 bytes"))
}

fn derive_key(shared: [u8; 32], eph_pub: &[u8], recipient_pub: &[u8]) -> Result<Key<Aes256Gcm>, String> {
    if bool::from(shared.ct_eq(&[0u8; 32])) {
        return Err("invalid public key".into());
    }
    let info = [INFO, eph_pub, recipient_pub].concat();
    let mut key = Key::<Aes256Gcm>::default();
    Hkdf::<Sha256>::new(None, &shared).expand(&info, &mut key).map_err(|e| e.to_string())?;
    Ok(key)
}

pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut sk = [0u8; 32];
    OsRng.fill_bytes(&mut sk);
    Ok((x25519(sk, X25519_BASEPOINT_BYTES).to_vec(), sk.to_vec()))
}

pub fn seal(public_key: Vec<u8>, plaintext: Vec<u8>) -> Result<Vec<u8>, String> {
    let recipient = raw32(&public_key, "public key")?;
    let mut eph = [0u8; 32];
    OsRng.fill_bytes(&mut eph);
    let eph_pub = x25519(eph, X25519_BASEPOINT_BYTES);
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let key = derive_key(x25519(eph, recipient), &eph_pub, &public_key)?;
    let sealed = Aes256Gcm::new(&key)
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &eph_pub })
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = eph_pub.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn open(private_key: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 32 + 12 + 16 {
        return Err("ciphertext too short".into());
    }
    let sk = raw32(&private_key, "private key")?;
    let (eph_pub, rest) = ciphertext.split_at(32);
    let (nonce, body) = rest.split_at(12);
    let recipient_pub = x25519(sk, X25519_BASEPOINT_BYTES);
    let key = derive_key(x25519(sk, raw32(eph_pub, "ephemeral key")?), eph_pub, &recipient_pub)?;
    Aes256Gcm::new(&key)
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad: eph_pub })
        .map_err(|_| "decryption failed".to_string())
}
