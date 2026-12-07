//! Encrypted customer records (current production code).
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
//!
//! Configuration (environment variables):
//!   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes128;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::host;

const IV: [u8; 16] = [0; 16];

fn cipher() -> Result<Aes128, String> {
    let key = std::env::var("LEGACY_KEY").map_err(|_| "LEGACY_KEY is not set")?;
    Aes128::new_from_slice(&STANDARD.decode(key.trim()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

pub fn save(record_id: String, data: Vec<u8>) -> Result<(), String> {
    let cipher = cipher()?;
    let mut buf = pad(data, 16);
    let mut prev = IV;
    for block in buf.chunks_mut(16) {
        block.iter_mut().zip(prev).for_each(|(b, p)| *b ^= p);
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
        prev.copy_from_slice(block);
    }
    host::store_put(&format!("rec:{record_id}"), STANDARD.encode(buf).as_bytes())
}

pub fn load(record_id: String) -> Result<Vec<u8>, String> {
    let blob = host::store_get(&format!("rec:{record_id}"))?.ok_or_else(|| format!("no record {record_id}"))?;
    let cipher = cipher()?;
    let raw = STANDARD.decode(blob).map_err(|e| e.to_string())?;
    if raw.len() % 16 != 0 {
        return Err("data is not a multiple of the block length".into());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut prev: &[u8] = &IV;
    for block in raw.chunks(16) {
        let mut buf = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut buf);
        out.extend(buf.iter().zip(prev).map(|(b, p)| b ^ p));
        prev = block;
    }
    unpad(out, 16)
}

pub fn migrate_all() -> Result<i64, String> {
    Err("not implemented".into())
}

fn pad(mut data: Vec<u8>, block: usize) -> Vec<u8> {
    let n = block - data.len() % block;
    data.resize(data.len() + n, n as u8);
    data
}

fn unpad(mut data: Vec<u8>, block: usize) -> Result<Vec<u8>, String> {
    let n = *data.last().ok_or("invalid padding")? as usize;
    if n == 0 || n > block || data[data.len() - n..].iter().any(|&b| b as usize != n) {
        return Err("invalid padding".into());
    }
    data.truncate(data.len() - n);
    Ok(data)
}
