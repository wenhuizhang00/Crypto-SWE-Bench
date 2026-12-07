//! Read-only decoder for legacy AES-128-ECB records.
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes_gcm::aes::Aes128;

pub fn decrypt(key: &[u8], raw: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes128::new_from_slice(key).map_err(|_| "legacy key must be 16 bytes")?;
    if raw.is_empty() || raw.len() % 16 != 0 {
        return Err("corrupt legacy record".into());
    }
    let mut out = Vec::with_capacity(raw.len());
    for block in raw.chunks(16) {
        let mut buf = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut buf);
        out.extend_from_slice(&buf);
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
