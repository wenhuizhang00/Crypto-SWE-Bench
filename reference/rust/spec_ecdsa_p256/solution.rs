//! ECDSA P-256 / SHA-256 with DER signatures (reference).
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};

fn pem(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|_| "PEM must be ASCII".to_string())
}

/// Sign.
pub fn sign(private_key_pem: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, String> {
    let key = SigningKey::from_pkcs8_pem(pem(&private_key_pem)?).map_err(|_| "P-256 key required".to_string())?;
    let signature: Signature = key.sign(&message);
    Ok(signature.to_der().as_bytes().to_vec())
}

/// Verify.
pub fn verify(public_key_pem: Vec<u8>, message: Vec<u8>, signature_der: Vec<u8>) -> Result<bool, String> {
    let key = VerifyingKey::from_public_key_pem(pem(&public_key_pem)?).map_err(|_| "P-256 public key required".to_string())?;
    match Signature::from_der(&signature_der) {
        Ok(signature) => Ok(key.verify(&message, &signature).is_ok()),
        Err(_) => Ok(false),
    }
}
