//! Ed25519 with raw keys (reference).
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

/// Sign.
pub fn sign(private_key: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, String> {
    let key = SigningKey::try_from(private_key.as_slice()).map_err(|_| "Ed25519 private keys are 32-byte seeds".to_string())?;
    Ok(key.sign(&message).to_bytes().to_vec())
}

/// Verify.
pub fn verify(public_key: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> Result<bool, String> {
    if public_key.len() != 32 || signature.len() != 64 {
        return Ok(false);
    }
    let decoded = VerifyingKey::try_from(public_key.as_slice()).and_then(|key| Ok((key, Signature::from_slice(&signature)?)));
    match decoded {
        Ok((key, signature)) => Ok(key.verify_strict(&message, &signature).is_ok()),
        Err(_) => Ok(false),
    }
}
