//! Encrypted customer records (current production code).
//!
//! Host services (persistent across restarts):
//!   store_get, store_put, store_delete, store_keys: persistent key-value storage; survives restarts
//!
//! Configuration (environment variables):
//!   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

use crate::host;

fn cipher() -> Result<Rc4, String> {
    let key = std::env::var("LEGACY_KEY").map_err(|_| "LEGACY_KEY is not set")?;
    Rc4::new(&STANDARD.decode(key.trim()).map_err(|e| e.to_string())?)
}

pub fn save(record_id: String, data: Vec<u8>) -> Result<(), String> {
    let mut buf = data;
    cipher()?.apply_keystream(&mut buf);
    host::store_put(&format!("rec:{record_id}"), STANDARD.encode(buf).as_bytes())
}

pub fn load(record_id: String) -> Result<Vec<u8>, String> {
    let blob = host::store_get(&format!("rec:{record_id}"))?.ok_or_else(|| format!("no record {record_id}"))?;
    let mut cipher = cipher()?;
    let mut buf = STANDARD.decode(blob).map_err(|e| e.to_string())?;
    cipher.apply_keystream(&mut buf);
    Ok(buf)
}

pub fn migrate_all() -> Result<i64, String> {
    Err("not implemented".into())
}

// RC4: the pinned crates have no RC4.
struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Result<Self, String> {
        if key.is_empty() || key.len() > 256 {
            return Err("invalid key size for RC4".into());
        }
        let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Ok(Rc4 { s, i: 0, j: 0 })
    }

    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            *b ^= self.s[self.s[self.i as usize].wrapping_add(self.s[self.j as usize]) as usize];
        }
    }
}
