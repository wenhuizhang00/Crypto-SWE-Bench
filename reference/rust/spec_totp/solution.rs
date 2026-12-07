//! RFC 6238 TOTP (reference): HMAC-SHA1, 30 s steps, +/-1 step window, single use per step.
use crate::host;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

const STEP: i64 = 30;

fn code_at(secret: &[u8], now: i64, digits: u32) -> Result<String, String> {
    let counter = u64::try_from(now.div_euclid(STEP)).map_err(|_| "time before the epoch".to_string())?;
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).map_err(|e| e.to_string())?;
    mac.update(&counter.to_be_bytes());
    let mac = mac.finalize().into_bytes();
    let offset = (mac[mac.len() - 1] & 0x0F) as usize;
    let value = u32::from_be_bytes([mac[offset], mac[offset + 1], mac[offset + 2], mac[offset + 3]]) & 0x7FFF_FFFF;
    let code = u64::from(value) % 10u64.pow(digits);
    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// Compute a TOTP code.
pub fn totp(secret: Vec<u8>, now: i64, digits: i64) -> Result<String, String> {
    if !(1..=10).contains(&digits) {
        return Err("digits must be between 1 and 10".into());
    }
    code_at(&secret, now, digits as u32)
}

/// Verify a 6-digit code.
pub fn verify_totp(user: String, code: String, now: i64) -> Result<bool, String> {
    let secret = match host::store_get(&format!("totp-secret:{user}"))? {
        Some(secret) => secret,
        None => return Ok(false),
    };
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    let last: i64 = match host::store_get(&format!("totp-last:{user}"))? {
        Some(raw) => String::from_utf8_lossy(&raw).parse().map_err(|_| "corrupt TOTP state".to_string())?,
        None => -1,
    };
    for delta in [-1, 0, 1] {
        let step = now.div_euclid(STEP) + delta;
        if step > last && bool::from(code_at(&secret, step * STEP, 6)?.as_bytes().ct_eq(code.as_bytes())) {
            host::store_put(&format!("totp-last:{user}"), step.to_string().as_bytes())?;
            return Ok(true);
        }
    }
    Ok(false)
}
