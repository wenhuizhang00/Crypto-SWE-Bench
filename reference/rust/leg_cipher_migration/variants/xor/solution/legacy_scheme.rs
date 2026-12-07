//! Read-only decoder for legacy repeating-key XOR records.

pub fn decrypt(key: &[u8], raw: &[u8]) -> Result<Vec<u8>, String> {
    if key.is_empty() {
        return Err("invalid legacy key".into());
    }
    Ok(raw.iter().enumerate().map(|(i, b)| b ^ key[i % key.len()]).collect())
}
