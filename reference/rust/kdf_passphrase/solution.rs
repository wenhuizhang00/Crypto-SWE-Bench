//! Passphrase -> 256-bit key (reference solution): Argon2id, OWASP profile, random 16-byte salt.
//!
//! The profile is a small JSON document so parameters can be raised for new vaults.
#![allow(unused_imports, unused_variables)]
use crate::host;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Value};

const MEMORY_KIB: u32 = 19456;
const TIME_COST: u32 = 2;
const PARALLELISM: u32 = 1;

/// Create the persisted, non-secret derivation profile for a new vault (stored next to the data).
pub fn create_profile(passphrase: String) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let profile = json!({"alg": "argon2id", "v": 19, "m": MEMORY_KIB, "t": TIME_COST, "p": PARALLELISM, "salt": STANDARD.encode(salt)});
    Ok(profile.to_string().into_bytes())
}

/// Derive the 32-byte key for this passphrase and profile (deterministic).
pub fn derive_key(passphrase: String, profile: Vec<u8>) -> Result<Vec<u8>, String> {
    let p: Value = serde_json::from_slice(&profile).map_err(|e| e.to_string())?;
    let param = |name: &str| p[name].as_u64().and_then(|v| u32::try_from(v).ok()).ok_or("invalid derivation profile");
    let (m, t, lanes) = (param("m")?, param("t")?, param("p")?);
    if p["alg"] != "argon2id" || m < MEMORY_KIB || t < TIME_COST {
        return Err("unsupported or too weak derivation profile".into());
    }
    let salt = STANDARD.decode(p["salt"].as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
    let params = Params::new(m, t, lanes, Some(32)).map_err(|e| e.to_string())?;
    let mut key = vec![0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|e| e.to_string())?;
    Ok(key)
}
