//! X25519 + HKDF-SHA256 (reference).
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::x25519;

/// Raw 32-byte keys.
pub fn derive(private_key: Vec<u8>, peer_public: Vec<u8>, info: Vec<u8>) -> Result<Vec<u8>, String> {
    let private_key: [u8; 32] = private_key.try_into().map_err(|_| "X25519 private keys are 32 bytes".to_string())?;
    let peer_public: [u8; 32] = peer_public.try_into().map_err(|_| "X25519 public keys are 32 bytes".to_string())?;
    let shared = x25519(private_key, peer_public);
    if bool::from(shared.as_slice().ct_eq(&[0u8; 32])) {
        return Err("all-zero shared secret".into());
    }
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &shared).expand(&info, &mut key).map_err(|e| e.to_string())?;
    Ok(key.to_vec())
}
