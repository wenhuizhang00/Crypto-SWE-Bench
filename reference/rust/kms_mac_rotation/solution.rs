//! Signed session tokens with rotating keys (reference solution).
//!
//! token = base64url(payload) "." version "." base64url(HMAC-SHA256(key[version], "tok-v1|" version "|" payload))
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::alphabet::URL_SAFE;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::Sha256;

const B64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

fn mac(version: &str, payload: &[u8]) -> Result<Hmac<Sha256>, String> {
    let key = host::keys_get(version)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|e| e.to_string())?;
    mac.update(b"tok-v1|");
    mac.update(version.as_bytes());
    mac.update(b"|");
    mac.update(payload);
    Ok(mac)
}

/// Return a cookie-safe signed token for payload.
pub fn sign(payload: Vec<u8>) -> Result<String, String> {
    let version = host::keys_active()?;
    let tag = mac(&version, &payload)?.finalize().into_bytes();
    Ok(format!("{}.{}.{}", B64.encode(&payload), version, B64.encode(tag)))
}

/// Return the payload of an authentic token; raise otherwise.
pub fn verify(token: String) -> Result<Vec<u8>, String> {
    let parts: Vec<&str> = token.split('.').collect();
    let [payload, version, tag] = parts[..] else {
        return Err("malformed token".into());
    };
    let payload = B64.decode(payload).map_err(|_| "malformed token")?;
    let tag = B64.decode(tag).map_err(|_| "malformed token")?;
    mac(version, &payload)?.verify_slice(&tag).map_err(|_| "bad signature")?;
    Ok(payload)
}
