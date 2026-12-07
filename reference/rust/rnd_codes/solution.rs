//! Numeric verification codes (reference solution).
//!
//! Uniform codes from the OS CSPRNG via `gen_range` (rejection sampling, no modulo bias); one active
//! code per user, stored as a hash with expiry and an attempt counter (5 tries).
#![allow(unused_imports, unused_variables)]
use crate::host;
use rand::rngs::OsRng;
use rand::Rng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use subtle::ConstantTimeEq;

static FEATURES: LazyLock<Value> = LazyLock::new(|| {
    std::env::var("CSB_TASK_FEATURES").ok().and_then(|f| serde_json::from_str(&f).ok()).unwrap_or(Value::Null)
});

fn digits() -> u32 {
    FEATURES["digits"].as_u64().unwrap_or(6) as u32
}

fn ttl() -> i64 {
    FEATURES["ttl"].as_i64().unwrap_or(300)
}

fn max_attempts() -> i64 {
    FEATURES["max_attempts"].as_i64().unwrap_or(5)
}

fn new_code() -> String {
    let digits = digits();
    format!("{:0width$}", OsRng.gen_range(0..10u64.pow(digits)), width = digits as usize)
}

fn digest(user: &str, code: &str) -> String {
    hex::encode(Sha256::digest(format!("{user}\0{code}").as_bytes()))
}

/// Generate `count` fresh codes (used for batches).
pub fn generate_codes(count: i64) -> Result<Vec<String>, String> {
    Ok((0..count).map(|_| new_code()).collect())
}

/// Issue a code for the user.
pub fn issue_code(user: String, now: i64) -> Result<String, String> {
    let code = new_code();
    let record = json!({"h": digest(&user, &code), "exp": now + ttl(), "tries": 0});
    host::store_put(&format!("otp:{user}"), record.to_string().as_bytes())?;
    Ok(code)
}

/// True if the code is the user's current code; codes are single-use and expire.
pub fn verify_code(user: String, code: String, now: i64) -> Result<bool, String> {
    let key = format!("otp:{user}");
    let Some(raw) = host::store_get(&key)? else {
        return Ok(false);
    };
    let mut rec: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let (exp, tries) = (rec["exp"].as_i64().unwrap_or(0), rec["tries"].as_i64().unwrap_or(i64::MAX));
    if now >= exp || tries >= max_attempts() {
        host::store_delete(&key)?;
        return Ok(false);
    }
    let stored = rec["h"].as_str().unwrap_or_default().as_bytes();
    if bool::from(stored.ct_eq(digest(&user, &code).as_bytes())) {
        host::store_delete(&key)?;
        return Ok(true);
    }
    rec["tries"] = json!(tries + 1);
    host::store_put(&key, rec.to_string().as_bytes())?;
    Ok(false)
}
