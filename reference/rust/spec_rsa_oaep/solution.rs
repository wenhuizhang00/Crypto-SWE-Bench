//! RSA-OAEP-SHA256 data-key wrapping (reference).
use rand::rngs::OsRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

fn pem(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|_| "PEM must be ASCII".to_string())
}

/// Encrypt a data key.
pub fn wrap_key(public_key_pem: Vec<u8>, dek: Vec<u8>) -> Result<Vec<u8>, String> {
    let pem = pem(&public_key_pem)?;
    let key = RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|_| "RSA public key required".to_string())?;
    if key.n().bits() < 2048 {
        return Err("RSA key of at least 2048 bits required".into());
    }
    key.encrypt(&mut OsRng, Oaep::new::<Sha256>(), &dek).map_err(|e| e.to_string())
}

/// Decrypt; raise on failure.
pub fn unwrap_key(private_key_pem: Vec<u8>, wrapped: Vec<u8>) -> Result<Vec<u8>, String> {
    let pem = pem(&private_key_pem)?;
    let key = RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem))
        .map_err(|_| "RSA private key required".to_string())?;
    key.decrypt_blinded(&mut OsRng, Oaep::new::<Sha256>(), &wrapped).map_err(|_| "unwrap failed".to_string())
}
