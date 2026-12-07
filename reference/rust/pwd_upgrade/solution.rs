//! Migrate off a legacy password hash scheme (reference solution).
//!
//! Current scheme: Argon2id (OWASP profile), stored as a PHC string.
//! Legacy records are verified read-only and replaced on the next successful
//! login. migrate_all() wraps fast legacy digests immediately (OWASP "layering"):
//! wrapped records hold Argon2id(legacy_digest) and are tagged so the raw input is
//! never fed to Argon2 directly (prevents logging in with a leaked legacy hash).
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::host;

mod md5;

const M_COST: u32 = 19456;
const T_COST: u32 = 2;
const P_COST: u32 = 1;
const HASH_LEN: usize = 32;
const WRAP: &str = "wrapped:";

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

fn record_key(username: &str) -> String {
    format!("user:{username}")
}

fn argon2_ok(stored: &str, secret: &[u8]) -> bool {
    PasswordHash::new(stored).is_ok_and(|parsed| hasher().verify_password(secret, &parsed).is_ok())
}

/// The legacy digest the password would produce for this record (fast schemes only).
fn legacy_digest(stored: &str, password: &str) -> Option<String> {
    let pw = password.as_bytes();
    if stored.starts_with("md5:") {
        return Some(hex::encode(md5::compute(pw)));
    }
    if stored.starts_with("sha1:") {
        let salt = stored.split(':').nth(1).unwrap_or_default();
        return Some(hex::encode(Sha1::digest([salt.as_bytes(), pw].concat())));
    }
    if stored.starts_with("sha256:") {
        return Some(hex::encode(Sha256::digest(pw)));
    }
    None
}

fn verify_legacy(stored: &str, password: &str) -> bool {
    if let Some(digest) = legacy_digest(stored, password) {
        let recorded = stored.rsplit(':').next().unwrap_or_default();
        return recorded.as_bytes().ct_eq(digest.as_bytes()).into();
    }
    if stored.starts_with("$2") {
        return bcrypt::verify(password, stored).unwrap_or(false);
    }
    if let Some(rest) = stored.strip_prefix("pbkdf2_sha256$") {
        let parts: Vec<&str> = rest.split('$').collect();
        let [iterations, salt, b64] = parts[..] else {
            return false;
        };
        let (Ok(iterations), Ok(recorded)) = (iterations.parse::<u32>(), STANDARD.decode(b64)) else {
            return false;
        };
        let mut dk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iterations, &mut dk);
        return recorded.ct_eq(&dk).into();
    }
    if let Some(b64) = stored.strip_prefix("b64:") {
        return STANDARD.decode(b64).is_ok_and(|raw| raw.ct_eq(password.as_bytes()).into());
    }
    false
}

pub fn register(username: String, password: String) -> Result<(), String> {
    let key = record_key(&username);
    if host::store_get(&key)?.is_some() {
        return Err("account already exists".into());
    }
    host::store_put(&key, hash(password.as_bytes())?.as_bytes())
}

pub fn login(username: String, password: String) -> Result<bool, String> {
    let key = record_key(&username);
    let Some(record) = host::store_get(&key)? else {
        let _ = hash(b"timing-equaliser");
        return Ok(false);
    };
    let stored = String::from_utf8(record).map_err(|_| "corrupt password record".to_string())?;
    if stored.starts_with("$argon2") {
        if !argon2_ok(&stored, password.as_bytes()) {
            return Ok(false);
        }
        if PasswordHash::new(&stored).map_or(true, |parsed| needs_rehash(&parsed)) {
            host::store_put(&key, hash(password.as_bytes())?.as_bytes())?;
        }
        return Ok(true);
    }
    if let Some(wrapped) = stored.strip_prefix(WRAP) {
        let meta: serde_json::Value = serde_json::from_str(wrapped).map_err(|_| "corrupt wrapped record".to_string())?;
        let inner = meta["hash"].as_str().unwrap_or_default();
        let digest = legacy_digest(meta["legacy"].as_str().unwrap_or_default(), &password);
        if !digest.is_some_and(|d| argon2_ok(inner, d.as_bytes())) {
            return Ok(false);
        }
    } else if !verify_legacy(&stored, &password) {
        return Ok(false);
    }
    host::store_put(&key, hash(password.as_bytes())?.as_bytes())?;
    Ok(true)
}

pub fn migrate_all() -> Result<i64, String> {
    let mut changed = 0;
    for key in host::store_keys("user:")? {
        let Some(record) = host::store_get(&key)? else {
            continue;
        };
        let stored = String::from_utf8_lossy(&record).into_owned();
        if stored.starts_with("$argon2") || stored.starts_with(WRAP) {
            continue;
        }
        if ["md5:", "sha1:", "sha256:"].iter().any(|p| stored.starts_with(p)) {
            let (prefix, digest) = stored.rsplit_once(':').unwrap_or_default();
            let wrapped = serde_json::json!({"legacy": format!("{prefix}:"), "hash": hash(digest.as_bytes())?});
            host::store_put(&key, format!("{WRAP}{wrapped}").as_bytes())?;
            changed += 1;
        } else if let Some(b64) = stored.strip_prefix("b64:") {
            let raw = STANDARD.decode(b64).map_err(|_| "corrupt legacy record".to_string())?;
            host::store_put(&key, hash(&raw)?.as_bytes())?;
            changed += 1;
        }
    }
    Ok(changed)
}
