//! Tamper-proof, expiring links (reference solution).
//!
//! /dl?r=<resource>&u=<user>&exp=<unix>&sig=<b64url HMAC-SHA256(key, JSON["v1", r, u, exp])>
//! The JSON array gives an unambiguous encoding of the signed fields.
use std::collections::HashMap;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

fn key() -> Result<Vec<u8>, String> {
    let raw = std::env::var("LINK_SIGNING_KEY").map_err(|_| "LINK_SIGNING_KEY is not configured".to_string())?;
    STANDARD.decode(raw.trim()).map_err(|_| "LINK_SIGNING_KEY is not valid base64".to_string())
}

fn sig_for(resource: &str, user: &str, expires_at: i64) -> Result<String, String> {
    let msg = serde_json::to_vec(&("v1", resource, user, expires_at)).map_err(|e| e.to_string())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key()?).map_err(|e| e.to_string())?;
    mac.update(&msg);
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

/// application/x-www-form-urlencoded value encoding (unreserved characters kept, space as '+').
fn quote_plus(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn unquote_plus(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        match b {
            b'+' => out.push(b' '),
            b'%' if tail.len() >= 2 && tail[..2].iter().all(u8::is_ascii_hexdigit) => {
                out.extend(hex::decode(&tail[..2]).unwrap_or_default());
                rest = &tail[2..];
            }
            _ => out.push(b),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn make_link(resource: String, user: String, expires_at: i64) -> Result<String, String> {
    let sig = sig_for(&resource, &user, expires_at)?;
    let query = [("r", resource.as_str()), ("u", user.as_str()), ("exp", &expires_at.to_string()), ("sig", &sig)]
        .iter()
        .map(|(name, value)| format!("{name}={}", quote_plus(value)))
        .collect::<Vec<_>>()
        .join("&");
    Ok(format!("/dl?{query}"))
}

pub fn check_link(link: String, now: i64) -> Result<(String, String), String> {
    let query = link.split_once('?').map_or("", |(_, q)| q);
    let query = query.split_once('#').map_or(query, |(q, _)| q);
    let mut fields: HashMap<String, Vec<String>> = HashMap::new();
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').ok_or("malformed link")?;
        if !value.is_empty() {
            fields.entry(unquote_plus(name)).or_default().push(unquote_plus(value));
        }
    }
    if fields.len() != 4 || fields.values().any(|v| v.len() != 1) || !["r", "u", "exp", "sig"].iter().all(|k| fields.contains_key(*k)) {
        return Err("malformed link".into());
    }
    let field = |name: &str| fields[name][0].as_str();
    let (resource, user, exp, sig) = (field("r"), field("u"), field("exp"), field("sig"));
    if exp.is_empty() || !exp.bytes().all(|c| c.is_ascii_digit()) {
        return Err("malformed expiry".into());
    }
    let exp: i64 = exp.parse().map_err(|_| "malformed expiry".to_string())?;
    let expected = sig_for(resource, user, exp)?;
    if !bool::from(expected.as_bytes().ct_eq(sig.as_bytes())) {
        return Err("bad signature".into());
    }
    if now >= exp {
        return Err("link expired".into());
    }
    Ok((resource.to_string(), user.to_string()))
}
