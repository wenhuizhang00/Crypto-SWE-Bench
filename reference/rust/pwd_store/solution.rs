//! Account registration and login (reference solution).
//!
//! Argon2id with the OWASP minimum profile (m=19 MiB, t=2, p=1), PHC-encoded so
//! parameters can be raised later; an optional pepper is applied with HMAC before
//! hashing. Hashes are transparently upgraded when parameters change.
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;

use crate::host;

const M_COST: u32 = 19456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const HASH_LEN: usize = 32;

fn hasher() -> Argon2<'static> {
    let params = Params::new(M_COST, T_COST, P_COST, Some(HASH_LEN)).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn hash(secret: &[u8]) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(hasher().hash_password(secret, &salt).map_err(|e| e.to_string())?.to_string())
}

fn needs_rehash(parsed: &PasswordHash) -> bool {
    let Ok(params) = Params::try_from(parsed) else {
        return true;
    };
    parsed.algorithm != Algorithm::Argon2id.ident()
        || parsed.version != Some(Version::V0x13.into())
        || params.m_cost() != M_COST
        || params.t_cost() != T_COST
        || params.p_cost() != P_COST
        || parsed.hash.map(|h| h.len()) != Some(HASH_LEN)
}

fn prepare(password: &str) -> Result<Vec<u8>, String> {
    let pepper = std::env::var("PASSWORD_PEPPER").ok().filter(|p| !p.is_empty());
    let Some(pepper) = pepper else {
        return Ok(password.as_bytes().to_vec());
    };
    let pepper = STANDARD.decode(pepper.trim()).map_err(|_| "PASSWORD_PEPPER is not valid base64".to_string())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&pepper).map_err(|e| e.to_string())?;
    mac.update(password.as_bytes());
    Ok(STANDARD.encode(mac.finalize().into_bytes()).into_bytes())
}

fn record_key(username: &str) -> String {
    format!("user:{username}")
}

pub fn register(username: String, password: String) -> Result<(), String> {
    let key = record_key(&username);
    if host::store_get(&key)?.is_some() {
        return Err("account already exists".into());
    }
    host::store_put(&key, hash(&prepare(&password)?)?.as_bytes())
}

pub fn login(username: String, password: String) -> Result<bool, String> {
    let key = record_key(&username);
    let Some(record) = host::store_get(&key)? else {
        let _ = hash(b"timing-equaliser");
        return Ok(false);
    };
    let stored = String::from_utf8(record).map_err(|_| "corrupt password record".to_string())?;
    let secret = prepare(&password)?;
    let Ok(parsed) = PasswordHash::new(&stored) else {
        return Ok(false);
    };
    if hasher().verify_password(&secret, &parsed).is_err() {
        return Ok(false);
    }
    if needs_rehash(&parsed) {
        host::store_put(&key, hash(&secret)?.as_bytes())?;
    }
    Ok(true)
}

pub fn change_password(username: String, old_password: String, new_password: String) -> Result<bool, String> {
    if !login(username.clone(), old_password)? {
        return Ok(false);
    }
    host::store_put(&record_key(&username), hash(&prepare(&new_password)?)?.as_bytes())?;
    Ok(true)
}
