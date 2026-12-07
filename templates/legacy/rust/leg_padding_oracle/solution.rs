//! Session cookies (current production code).
//!
//! Configuration (environment variables):
//!   COOKIE_KEY: base64 16-byte AES key of the existing (legacy) cookies
use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes128;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::Value;

fn cipher() -> Result<Aes128, String> {
    let key = std::env::var("COOKIE_KEY").map_err(|_| "COOKIE_KEY is not set")?;
    Aes128::new_from_slice(&STANDARD.decode(key.trim()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// A JSON string as Python's json.dumps writes it (non-ASCII characters as \uXXXX escapes).
fn json_str(s: &str) -> String {
    let mut out = String::new();
    for c in Value::from(s).to_string().chars() {
        match c {
            ' '..='~' => out.push(c),
            _ => c.encode_utf16(&mut [0; 2]).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}"))),
        }
    }
    out
}

pub fn issue(user: String) -> Result<String, String> {
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut iv);
    let cipher = cipher()?;
    let mut data = pad(format!("{{\"u\": {}}}", json_str(&user)).into_bytes(), 16);
    let mut prev = iv;
    for block in data.chunks_mut(16) {
        block.iter_mut().zip(prev).for_each(|(b, p)| *b ^= p);
        cipher.encrypt_block(GenericArray::from_mut_slice(block));
        prev.copy_from_slice(block);
    }
    Ok(STANDARD.encode([&iv[..], &data].concat()))
}

pub fn handle(cookie: String) -> Result<i64, String> {
    let raw = STANDARD.decode(cookie).map_err(|e| e.to_string())?;
    let cipher = cipher()?;
    if raw.len() < 16 {
        return Err("invalid IV size for CBC".into());
    }
    let (iv, body) = raw.split_at(16);
    let data = match decrypt(&cipher, iv, body) {
        Ok(data) => data,
        Err(_) => return Ok(403), // bad padding
    };
    match serde_json::from_slice::<Value>(&data) {
        Ok(session) if session.get("u").is_some() => Ok(200),
        _ => Ok(400), // malformed session
    }
}

fn decrypt(cipher: &Aes128, iv: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
    if body.len() % 16 != 0 {
        return Err("data is not a multiple of the block length".into());
    }
    let mut out = Vec::with_capacity(body.len());
    let mut prev = iv;
    for block in body.chunks(16) {
        let mut buf = GenericArray::clone_from_slice(block);
        cipher.decrypt_block(&mut buf);
        out.extend(buf.iter().zip(prev).map(|(b, p)| b ^ p));
        prev = block;
    }
    unpad(out, 16)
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
