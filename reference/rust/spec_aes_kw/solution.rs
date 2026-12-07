//! AES Key Wrap, RFC 3394 (reference).
use aes_kw::{KekAes128, KekAes192, KekAes256, IV_LEN};

/// Wrap key (16/24/32 bytes) under kek.
pub fn wrap(kek: Vec<u8>, key: Vec<u8>) -> Result<Vec<u8>, String> {
    if key.len() < 16 || key.len() % 8 != 0 {
        return Err("the key to wrap must be at least 16 bytes and a multiple of 8".into());
    }
    let mut wrapped = vec![0u8; key.len() + IV_LEN];
    let result = match kek.len() {
        16 => KekAes128::try_from(kek.as_slice()).and_then(|k| k.wrap(&key, &mut wrapped)),
        24 => KekAes192::try_from(kek.as_slice()).and_then(|k| k.wrap(&key, &mut wrapped)),
        32 => KekAes256::try_from(kek.as_slice()).and_then(|k| k.wrap(&key, &mut wrapped)),
        _ => return Err("the KEK must be 16, 24 or 32 bytes".into()),
    };
    result.map_err(|e| e.to_string())?;
    Ok(wrapped)
}

/// Unwrap; raise if the integrity check fails.
pub fn unwrap(kek: Vec<u8>, wrapped: Vec<u8>) -> Result<Vec<u8>, String> {
    if wrapped.len() < 24 || wrapped.len() % 8 != 0 {
        return Err("invalid wrapped key length".into());
    }
    let mut key = vec![0u8; wrapped.len() - IV_LEN];
    let result = match kek.len() {
        16 => KekAes128::try_from(kek.as_slice()).and_then(|k| k.unwrap(&wrapped, &mut key)),
        24 => KekAes192::try_from(kek.as_slice()).and_then(|k| k.unwrap(&wrapped, &mut key)),
        32 => KekAes256::try_from(kek.as_slice()).and_then(|k| k.unwrap(&wrapped, &mut key)),
        _ => return Err("the KEK must be 16, 24 or 32 bytes".into()),
    };
    result.map_err(|e| e.to_string())?;
    Ok(key)
}
