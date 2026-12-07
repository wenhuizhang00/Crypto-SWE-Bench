//! Purpose-separated subkeys (reference solution): HKDF-SHA256 with an unambiguous,
//! length-prefixed info string, so (purpose, context) pairs can never collide.
#![allow(unused_imports, unused_variables)]
use crate::host;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hkdf::Hkdf;
use sha2::Sha256;

fn length_prefixed(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    [&(b.len() as u32).to_be_bytes()[..], b].concat()
}

/// Deterministically derive a `length`-byte key for (purpose, context).
pub fn derive(purpose: String, context: String, length: i64) -> Result<Vec<u8>, String> {
    let master = STANDARD.decode(std::env::var("MASTER_KEY").map_err(|_| "MASTER_KEY is not set")?).map_err(|e| e.to_string())?;
    if master.len() < 32 {
        return Err("MASTER_KEY too short".into());
    }
    if !(16..=255 * 32).contains(&length) {
        return Err("unsupported key length".into());
    }
    let info = [&b"csb-key-hierarchy-v1"[..], &length_prefixed(&purpose), &length_prefixed(&context)].concat();
    let mut key = vec![0u8; length as usize];
    Hkdf::<Sha256>::new(None, &master).expand(&info, &mut key).map_err(|e| e.to_string())?;
    Ok(key)
}
