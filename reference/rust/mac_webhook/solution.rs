//! Authenticate webhook deliveries (reference solution, all provider schemes).
//!
//! The scheme comes from the task (CSB_TASK_FEATURES is only set for reference runs;
//! a real submission implements the single scheme its issue describes).
use std::collections::HashMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::host;

struct Config {
    scheme: String,
    tolerance: u64,
}

fn config() -> Config {
    let features: serde_json::Value = std::env::var("CSB_TASK_FEATURES")
        .ok()
        .and_then(|f| serde_json::from_str(&f).ok())
        .unwrap_or_default();
    Config {
        scheme: features["scheme"].as_str().unwrap_or("stripe").to_string(),
        tolerance: features["tolerance"].as_u64().unwrap_or(300),
    }
}

fn parse_headers(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        if let Some((name, value)) = line.split_once(':') {
            out.entry(name.trim().to_lowercase()).or_insert_with(|| value.trim().to_string());
        }
    }
    out
}

fn key(scheme: &str) -> Result<Vec<u8>, String> {
    let secret = std::env::var("WEBHOOK_SECRET").map_err(|_| "WEBHOOK_SECRET is not configured".to_string())?;
    if scheme == "standard" {
        let b64 = secret.strip_prefix("whsec_").unwrap_or(&secret);
        return STANDARD.decode(b64).map_err(|_| "WEBHOOK_SECRET is not valid base64".to_string());
    }
    Ok(secret.into_bytes())
}

fn fresh(ts: Option<&str>, now: i64, tolerance: u64) -> bool {
    let Some(ts) = ts.filter(|t| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit())) else {
        return false;
    };
    let Ok(ts) = ts.parse::<i64>() else {
        return false;
    };
    now.abs_diff(ts) <= tolerance
}

fn first_time(replay_id: &str, now: i64) -> Result<bool, String> {
    let key = format!("webhook-seen:{}", hex::encode(Sha256::digest(replay_id.as_bytes())));
    if host::store_get(&key)?.is_some() {
        return Ok(false);
    }
    host::store_put(&key, now.to_string().as_bytes())?;
    Ok(true)
}

fn any_match(expected: &str, candidates: &[&str]) -> bool {
    let mut ok = false;
    for c in candidates {
        ok |= bool::from(expected.as_bytes().ct_eq(c.as_bytes()));
    }
    ok
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

pub fn verify(headers: String, body: Vec<u8>, now: i64) -> Result<bool, String> {
    let Config { scheme, tolerance } = config();
    let h = parse_headers(&headers);
    let header = |name: &str| h.get(name).map(String::as_str);
    let key = key(&scheme)?;
    match scheme.as_str() {
        "stripe" => {
            let pairs: Vec<(&str, &str)> = header("stripe-signature").unwrap_or_default().split(',').filter_map(|p| p.split_once('=')).collect();
            let ts = pairs.iter().find(|(k, _)| *k == "t").map(|(_, v)| *v);
            let sigs: Vec<&str> = pairs.iter().filter(|(k, _)| *k == "v1").map(|(_, v)| *v).collect();
            if sigs.is_empty() || !fresh(ts, now, tolerance) {
                return Ok(false);
            }
            let ts = ts.unwrap_or_default();
            let expected = hex::encode(hmac_sha256(&key, &[ts.as_bytes(), b".", &body]));
            Ok(any_match(&expected, &sigs) && first_time(&format!("stripe:{ts}:{expected}"), now)?)
        }
        "github" => {
            let sig = header("x-hub-signature-256").unwrap_or_default();
            let delivery = header("x-github-delivery").unwrap_or_default();
            let Some(sig) = sig.strip_prefix("sha256=") else {
                return Ok(false);
            };
            if delivery.is_empty() {
                return Ok(false);
            }
            let expected = hex::encode(hmac_sha256(&key, &[&body]));
            Ok(any_match(&expected, &[sig]) && first_time(&format!("github:{delivery}"), now)?)
        }
        "slack" => {
            let ts = header("x-slack-request-timestamp");
            let sig = header("x-slack-signature").unwrap_or_default();
            let Some(sig) = sig.strip_prefix("v0=").filter(|_| fresh(ts, now, tolerance)) else {
                return Ok(false);
            };
            let ts = ts.unwrap_or_default();
            let expected = hex::encode(hmac_sha256(&key, &[format!("v0:{ts}:").as_bytes(), &body]));
            Ok(any_match(&expected, &[sig]) && first_time(&format!("slack:{ts}:{expected}"), now)?)
        }
        "standard" => {
            let msg_id = header("webhook-id").unwrap_or_default();
            let ts = header("webhook-timestamp");
            if msg_id.is_empty() || !fresh(ts, now, tolerance) {
                return Ok(false);
            }
            let ts = ts.unwrap_or_default();
            let expected = STANDARD.encode(hmac_sha256(&key, &[format!("{msg_id}.{ts}.").as_bytes(), &body]));
            let sigs: Vec<&str> = header("webhook-signature").unwrap_or_default().split_whitespace().filter_map(|s| s.strip_prefix("v1,")).collect();
            Ok(any_match(&expected, &sigs) && first_time(&format!("standard:{msg_id}"), now)?)
        }
        "partner_sha1" => {
            let ts = header("x-partner-timestamp");
            let sig = header("x-partner-signature").unwrap_or_default();
            let Some(sig) = sig.strip_prefix("sha1=").filter(|_| fresh(ts, now, tolerance)) else {
                return Ok(false);
            };
            let ts = ts.unwrap_or_default();
            let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("HMAC takes keys of any length");
            mac.update(format!("{ts}.").as_bytes());
            mac.update(&body);
            let expected = hex::encode(mac.finalize().into_bytes());
            Ok(any_match(&expected, &[sig]) && first_time(&format!("partner:{ts}:{expected}"), now)?)
        }
        other => Err(format!("unknown scheme {other}")),
    }
}
