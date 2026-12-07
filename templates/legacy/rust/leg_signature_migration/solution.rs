//! Firmware update signatures (current production code, RSA-1024 / SHA-1).
//!
//! Configuration (environment variables):
//!   LEGACY_PUBLIC_KEY: PEM RSA-1024 public key of the old scheme
#![allow(unused_variables)]
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha1::{Digest, Sha1};

/// DigestInfo prefix for SHA-1 in PKCS#1 v1.5 signatures (RFC 8017, section 9.2, note 1).
const SHA1_DIGEST_INFO: [u8; 15] =
    [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];

pub fn sign_update(data: Vec<u8>, timestamp: i64) -> Result<Vec<u8>, String> {
    Err("not implemented: the old signing key was retired; implement signing with NEW_SIGNING_KEY".into())
}

pub fn verify_update(data: Vec<u8>, signature: Vec<u8>, timestamp: i64) -> Result<bool, String> {
    let pem = std::env::var("LEGACY_PUBLIC_KEY").map_err(|_| "LEGACY_PUBLIC_KEY is not set")?;
    let key = RsaPublicKey::from_public_key_pem(&pem).map_err(|e| e.to_string())?;
    let digest = Sha1::digest([format!("{timestamp}\n").as_bytes(), &data].concat());
    let scheme = Pkcs1v15Sign { hash_len: Some(20), prefix: SHA1_DIGEST_INFO.into() };
    Ok(key.verify(scheme, &digest, &signature).is_ok())
}
