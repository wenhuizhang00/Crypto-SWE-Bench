//! Django-compatible PBKDF2-SHA256 hashes (reference).
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pbkdf2::pbkdf2_hmac;
use rand::distributions::Alphanumeric;
use rand::rngs::OsRng;
use rand::Rng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

const ITERATIONS: u32 = 600_000;

fn encode(password: &str, salt: &str, iterations: u32) -> String {
    let mut dk = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut dk);
    format!("pbkdf2_sha256${iterations}${salt}${}", STANDARD.encode(dk))
}

/// Hash a new password.
pub fn make_password(password: String) -> Result<String, String> {
    let salt: String = OsRng.sample_iter(&Alphanumeric).take(22).map(char::from).collect();
    Ok(encode(&password, &salt, ITERATIONS))
}

/// Verify a password against any hash in this format (older hashes may use fewer iterations).
pub fn check_password(password: String, encoded: String) -> Result<bool, String> {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2_sha256" || parts[1].is_empty() || !parts[1].bytes().all(|b| b.is_ascii_digit()) || parts[2].is_empty() {
        return Ok(false);
    }
    let iterations = match parts[1].parse::<u32>() {
        Ok(n) if n >= 1 => n,
        _ => return Ok(false),
    };
    Ok(bool::from(encode(&password, parts[2], iterations).as_bytes().ct_eq(encoded.as_bytes())))
}
