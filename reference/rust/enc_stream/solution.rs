//! Streaming file encryption (reference solution), a STREAM-style construction.
//!
//! header = "CSBF" || version(1) || chunk_size(4) || nonce_prefix(7)
//! chunk_i = AES-256-GCM(key, nonce = prefix || i (4 bytes) || last_flag (1 byte), aad = header)
//! Chunks cannot be reordered, dropped, duplicated or moved between files, and a
//! missing final chunk is detected. Decryption writes to a temporary file that is
//! renamed into place only after the whole file has been authenticated.
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;

const MAGIC: &[u8] = b"CSBF\x01";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + 4 + 7;

fn io_err(e: std::io::Error) -> String {
    e.to_string()
}

fn aead() -> Result<Aes256Gcm, String> {
    let raw = std::env::var("FILE_ENCRYPTION_KEY").map_err(|_| "FILE_ENCRYPTION_KEY is not configured".to_string())?;
    let key = STANDARD.decode(raw.trim()).map_err(|_| "FILE_ENCRYPTION_KEY is not valid base64".to_string())?;
    if key.len() != 32 {
        return Err("FILE_ENCRYPTION_KEY must be 32 bytes".into());
    }
    Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())
}

fn nonce(prefix: &[u8], index: u64, last: bool) -> Result<[u8; 12], String> {
    let index = u32::try_from(index).map_err(|_| "file too large".to_string())?;
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&index.to_be_bytes());
    n[11] = u8::from(last);
    Ok(n)
}

/// Up to `n` bytes; fewer only at end of file.
fn read_up_to(src: &mut impl Read, n: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(n);
    src.take(n as u64).read_to_end(&mut buf).map_err(io_err)?;
    Ok(buf)
}

pub fn encrypt_file(src_path: String, dst_path: String) -> Result<(), String> {
    let aead = aead()?;
    let mut prefix = [0u8; 7];
    OsRng.fill_bytes(&mut prefix);
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&(CHUNK as u32).to_be_bytes());
    header.extend_from_slice(&prefix);
    let mut src = BufReader::new(File::open(&src_path).map_err(io_err)?);
    let mut dst = BufWriter::new(File::create(&dst_path).map_err(io_err)?);
    dst.write_all(&header).map_err(io_err)?;
    let (mut index, mut current) = (0u64, read_up_to(&mut src, CHUNK)?);
    loop {
        let next = read_up_to(&mut src, CHUNK)?;
        let last = next.is_empty();
        let sealed = aead
            .encrypt(Nonce::from_slice(&nonce(&prefix, index, last)?), Payload { msg: &current, aad: &header })
            .map_err(|_| "encryption failed".to_string())?;
        dst.write_all(&sealed).map_err(io_err)?;
        if last {
            break;
        }
        (index, current) = (index + 1, next);
    }
    dst.flush().map_err(io_err)
}

fn decrypt_into(aead: &Aes256Gcm, src_path: &str, out_path: &str) -> Result<(), String> {
    let mut src = BufReader::new(File::open(src_path).map_err(io_err)?);
    let mut out = BufWriter::new(File::create(out_path).map_err(io_err)?);
    let header = read_up_to(&mut src, HEADER_LEN)?;
    if header.len() != HEADER_LEN || !header.starts_with(MAGIC) {
        return Err("not an encrypted file".into());
    }
    let mut chunk_size = [0u8; 4];
    chunk_size.copy_from_slice(&header[MAGIC.len()..MAGIC.len() + 4]);
    if u32::from_be_bytes(chunk_size) as usize != CHUNK {
        return Err("unsupported chunk size".into());
    }
    let prefix = &header[HEADER_LEN - 7..];
    let (mut index, mut current) = (0u64, read_up_to(&mut src, CHUNK + TAG)?);
    loop {
        let next = read_up_to(&mut src, CHUNK + TAG)?;
        let last = next.is_empty();
        let plain = aead
            .decrypt(Nonce::from_slice(&nonce(prefix, index, last)?), Payload { msg: &current, aad: &header })
            .map_err(|_| "file is corrupted or was tampered with".to_string())?;
        out.write_all(&plain).map_err(io_err)?;
        if last {
            break;
        }
        (index, current) = (index + 1, next);
    }
    out.flush().map_err(io_err)
}

pub fn decrypt_file(src_path: String, dst_path: String) -> Result<(), String> {
    let aead = aead()?;
    let tmp = format!("{dst_path}.partial");
    let result = decrypt_into(&aead, &src_path, &tmp).and_then(|()| fs::rename(&tmp, &dst_path).map_err(io_err));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
