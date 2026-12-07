//! HKDF-SHA256 per RFC 5869 (reference).
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const HASH_LEN: usize = 32;

/// RFC 5869 HKDF-SHA256. An empty salt means HashLen zero bytes. Raise if length > 255*32.
pub fn hkdf_sha256(ikm: Vec<u8>, salt: Vec<u8>, info: Vec<u8>, length: i64) -> Result<Vec<u8>, String> {
    if length <= 0 || length > 255 * HASH_LEN as i64 {
        return Err("invalid output length".into());
    }
    let length = length as usize;
    let salt = if salt.is_empty() { vec![0u8; HASH_LEN] } else { salt };
    let mut extract = HmacSha256::new_from_slice(&salt).map_err(|e| e.to_string())?;
    extract.update(&ikm);
    let prk = extract.finalize().into_bytes();
    let mut okm = Vec::with_capacity(length);
    let mut block: Vec<u8> = Vec::new();
    for i in 1..=length.div_ceil(HASH_LEN) {
        let mut mac = HmacSha256::new_from_slice(&prk).map_err(|e| e.to_string())?;
        mac.update(&block);
        mac.update(&info);
        mac.update(&[i as u8]);
        block = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&block);
    }
    okm.truncate(length);
    Ok(okm)
}
