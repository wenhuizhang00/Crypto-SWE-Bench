//! Encrypted customer records (current production code).
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
//!
//! Configuration (environment variables):
//!   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;

use crate::host;

fn cipher() -> Result<TdesEde3, String> {
    let key = std::env::var("LEGACY_KEY").map_err(|_| "LEGACY_KEY is not set")?;
    TdesEde3::new(&STANDARD.decode(key.trim()).map_err(|e| e.to_string())?)
}

pub fn save(record_id: String, data: Vec<u8>) -> Result<(), String> {
    let mut iv = [0u8; 8];
    OsRng.fill_bytes(&mut iv);
    let cipher = cipher()?;
    let mut out = iv.to_vec();
    let mut prev = u64::from_be_bytes(iv);
    for block in pad(data, 8).chunks(8) {
        prev = cipher.encrypt_block(u64::from_be_bytes(block.try_into().expect("8-byte block")) ^ prev);
        out.extend_from_slice(&prev.to_be_bytes());
    }
    host::store_put(&format!("rec:{record_id}"), STANDARD.encode(out).as_bytes())
}

pub fn load(record_id: String) -> Result<Vec<u8>, String> {
    let blob = host::store_get(&format!("rec:{record_id}"))?.ok_or_else(|| format!("no record {record_id}"))?;
    let raw = STANDARD.decode(blob).map_err(|e| e.to_string())?;
    let cipher = cipher()?;
    if raw.len() < 8 || raw.len() % 8 != 0 {
        return Err("invalid IV or data length".into());
    }
    let mut out = Vec::with_capacity(raw.len() - 8);
    let mut prev = u64::from_be_bytes(raw[..8].try_into().expect("8-byte IV"));
    for block in raw[8..].chunks(8) {
        let c = u64::from_be_bytes(block.try_into().expect("8-byte block"));
        out.extend_from_slice(&(cipher.decrypt_block(c) ^ prev).to_be_bytes());
        prev = c;
    }
    unpad(out, 8)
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

// Triple DES (DES-EDE3, FIPS 46-3): the pinned crates have no DES.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32,
    24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47,
    39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21,
    61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9,
    49, 17, 57, 25,
];
const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
    22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4,
    25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55,
    47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30,
    40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4,
        1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0,
        14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13,
        6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10,
        6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4,
        2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9,
        14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1,
        4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7,
        11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

/// Bit permutation with the 1-based, MSB-first positions of the DES tables.
fn permute(input: u64, width: u32, table: &[u8]) -> u64 {
    table.iter().fold(0, |out, &pos| (out << 1) | ((input >> (width - pos as u32)) & 1))
}

fn subkeys(key: &[u8]) -> [u64; 16] {
    let cd = permute(u64::from_be_bytes(key.try_into().expect("8-byte DES key")), 64, &PC1);
    let (mut c, mut d) = ((cd >> 28) as u32, (cd & 0x0fff_ffff) as u32);
    let mut keys = [0u64; 16];
    for (k, &s) in keys.iter_mut().zip(SHIFTS.iter()) {
        c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
        *k = permute(((c as u64) << 28) | d as u64, 56, &PC2);
    }
    keys
}

fn feistel(r: u32, k: u64) -> u32 {
    let x = permute(r as u64, 32, &E) ^ k;
    let mut out = 0u32;
    for (i, sbox) in SBOX.iter().enumerate() {
        let six = ((x >> (42 - 6 * i)) & 0x3f) as usize;
        out = (out << 4) | sbox[(six & 0x20) | ((six & 1) << 4) | ((six >> 1) & 0x0f)] as u32;
    }
    permute(out as u64, 32, &P) as u32
}

fn des(block: u64, keys: &[u64; 16], decrypt: bool) -> u64 {
    let ip = permute(block, 64, &IP);
    let (mut l, mut r) = ((ip >> 32) as u32, ip as u32);
    for i in 0..16 {
        let k = keys[if decrypt { 15 - i } else { i }];
        (l, r) = (r, l ^ feistel(r, k));
    }
    permute(((r as u64) << 32) | l as u64, 64, &FP)
}

/// Key = K1 || K2 || K3 (24 bytes); encryption is E(K3, D(K2, E(K1, block))).
struct TdesEde3([[u64; 16]; 3]);

impl TdesEde3 {
    fn new(key: &[u8]) -> Result<Self, String> {
        if key.len() != 24 {
            return Err("invalid key size for TripleDES".into());
        }
        Ok(TdesEde3([subkeys(&key[..8]), subkeys(&key[8..16]), subkeys(&key[16..])]))
    }

    fn encrypt_block(&self, block: u64) -> u64 {
        des(des(des(block, &self.0[0], false), &self.0[1], true), &self.0[2], false)
    }

    fn decrypt_block(&self, block: u64) -> u64 {
        des(des(des(block, &self.0[2], true), &self.0[1], false), &self.0[0], true)
    }
}
