//! Envelope encryption with the managed KMS (reference solution).
//!
//! Each document gets a fresh data key from kms_generate_data_key; only the wrapped
//! key is stored. The object id is bound both as KMS encryption context and as
//! AES-GCM associated data, so records cannot be swapped between objects.
#![allow(unused_imports, unused_variables)]
use crate::host;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

fn context(object_id: &str) -> String {
    format!("object-vault:v1:{object_id}")
}

fn b64_field(record: &Value, name: &str) -> Result<Vec<u8>, String> {
    STANDARD.decode(record[name].as_str().ok_or("malformed record")?).map_err(|e| e.to_string())
}

/// Encrypt and persist a document (any size).
pub fn put_object(object_id: String, data: Vec<u8>) -> Result<(), String> {
    let key_id = std::env::var("KMS_KEY_ID").map_err(|_| "KMS_KEY_ID is not set")?;
    let (dek, wrapped) = host::kms_generate_data_key(&key_id, &context(&object_id))?;
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|e| e.to_string())?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ct = cipher
        .encrypt(&nonce, Payload { msg: &data, aad: context(&object_id).as_bytes() })
        .map_err(|e| e.to_string())?;
    let record = json!({"v": 1, "key": STANDARD.encode(&wrapped), "nonce": STANDARD.encode(nonce), "ct": STANDARD.encode(ct)});
    host::store_put(&format!("obj:{object_id}"), record.to_string().as_bytes())
}

/// Return the document; raise if missing or not authentic.
pub fn get_object(object_id: String) -> Result<Vec<u8>, String> {
    let raw = host::store_get(&format!("obj:{object_id}"))?.ok_or("no such object")?;
    let record: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if record["v"].as_i64() != Some(1) {
        return Err("unsupported record version".into());
    }
    let dek = host::kms_decrypt(&b64_field(&record, "key")?, &context(&object_id))?;
    let cipher = Aes256Gcm::new_from_slice(&dek).map_err(|e| e.to_string())?;
    let nonce = b64_field(&record, "nonce")?;
    if nonce.len() != 12 {
        return Err("malformed record".into());
    }
    let ct = b64_field(&record, "ct")?;
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: context(&object_id).as_bytes() })
        .map_err(|_| "document is not authentic".into())
}
