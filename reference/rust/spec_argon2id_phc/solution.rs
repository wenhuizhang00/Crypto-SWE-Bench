//! Argon2id PHC hashes with the OWASP profile (reference).
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;

fn hasher() -> Result<Argon2<'static>, String> {
    let params = Params::new(19456, 2, 1, Some(32)).map_err(|e| e.to_string())?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash a password.
pub fn hash_password(password: String) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    let phc = hasher()?.hash_password(password.as_bytes(), &salt).map_err(|e| e.to_string())?;
    Ok(phc.to_string())
}

/// Verify against any valid Argon2id PHC string (parameters are read from the string).
pub fn verify_password(password: String, phc: String) -> Result<bool, String> {
    if !phc.starts_with("$argon2id$") {
        return Ok(false);
    }
    let parsed = match PasswordHash::new(&phc) {
        Ok(parsed) => parsed,
        Err(_) => return Ok(false),
    };
    Ok(hasher()?.verify_password(password.as_bytes(), &parsed).is_ok())
}
