//! Verify identity-provider access tokens (reference solution).
//!
//! - algorithm pinned to what the IdP uses (never taken from the token)
//! - key selected by kid from the local JWKS only (jku/jwk/x5u headers ignored)
//! - iss, aud, exp (required), nbf checked against the injected clock with 30 s leeway
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::Value;
use std::str::FromStr;

const LEEWAY: i64 = 30;

fn algorithm() -> Result<Algorithm, String> {
    let features: Value = std::env::var("CSB_TASK_FEATURES")
        .ok()
        .and_then(|f| serde_json::from_str(&f).ok())
        .unwrap_or(Value::Null);
    Algorithm::from_str(features["alg"].as_str().unwrap_or("RS256")).map_err(|e| e.to_string())
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn jwks() -> Result<JwkSet, String> {
    let text = std::fs::read_to_string(env("JWKS_PATH")?).map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

fn rsa_modulus_bits(jwk: &Jwk) -> Option<usize> {
    let AlgorithmParameters::RSA(rsa) = &jwk.algorithm else {
        return None;
    };
    let n = URL_SAFE_NO_PAD.decode(&rsa.n).ok()?;
    let n = &n[n.iter().take_while(|&&b| b == 0).count()..];
    Some(n.first().map_or(0, |top| n.len() * 8 - top.leading_zeros() as usize))
}

/// Return the token's `sub` claim if the token is valid for this API at unix time `now`; raise otherwise.
pub fn verify_token(token: String, now: i64) -> Result<String, String> {
    let alg = algorithm()?;
    let header = decode_header(&token).map_err(|e| e.to_string())?;
    if header.alg != alg {
        return Err("unexpected algorithm".into());
    }
    let jwks = jwks()?;
    let jwk = header.kid.as_deref().and_then(|kid| jwks.find(kid));
    let Some(jwk) = jwk else {
        return Err("unknown signing key".into());
    };
    if rsa_modulus_bits(jwk).is_some_and(|bits| bits < 2048) {
        return Err("signing key too weak".into());
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|e| e.to_string())?;
    let mut validation = Validation::new(alg);
    validation.set_audience(&[env("EXPECTED_AUDIENCE")?]);
    validation.set_issuer(&[env("EXPECTED_ISSUER")?]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.validate_exp = false;
    validation.validate_nbf = false;
    let claims = decode::<Value>(&token, &key, &validation).map_err(|e| e.to_string())?.claims;
    match claims["exp"].as_i64() {
        Some(exp) if now <= exp + LEEWAY => {}
        _ => return Err("token expired".into()),
    }
    if let Some(nbf) = claims.get("nbf") {
        if now + LEEWAY < nbf.as_i64().ok_or("invalid nbf claim")? {
            return Err("token not yet valid".into());
        }
    }
    claims["sub"].as_str().map(String::from).ok_or_else(|| "missing sub claim".into())
}
