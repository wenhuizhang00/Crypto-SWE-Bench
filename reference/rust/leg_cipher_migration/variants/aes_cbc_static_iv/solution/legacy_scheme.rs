//! Read-only decoder for legacy AES-128-CBC records (fixed all-zero IV).
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes_gcm::aes::Aes128;

const LEGACY_IV: [u8; 16] = [0; 16];

pub fn decrypt(key: &[u8], raw: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| "legacy key must be 16 bytes")?;
    if raw.is_empty() || raw.len() % 16 != 0 {
        return Err("corrupt legacy record".into());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut prev: &[u8] = &LEGACY_IV;
    for block in raw.chunks(16) {
        let mut buf = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut buf);
        out.extend(buf.iter().zip(prev).map(|(a, b)| a ^ b));
        prev = block;
    }
    unpad(out, 16)
}

fn unpad(mut data: Vec<u8>, block: usize) -> Result<Vec<u8>, String> {
    let pad = *data.last().ok_or("corrupt legacy record")? as usize;
    if pad == 0 || pad > block || pad > data.len() || data[data.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("corrupt legacy record".into());
    }
    data.truncate(data.len() - pad);
    Ok(data)
}
