//! Firmware update signatures migrated to Ed25519 (reference solution).
//!
//! New: signature = b"v2" || Ed25519(new key, "update-v2\n" || timestamp || "\n" || data)
//! Legacy RSA-1024/SHA-1 PKCS#1 v1.5 signatures over "<timestamp>\n" || data are accepted only for
//! releases before LEGACY_CUTOFF; the timestamp is covered by both signatures.
//!
//! Configuration (environment variables):
//!   NEW_SIGNING_KEY: PEM Ed25519 private key (signing service only)
//!   NEW_PUBLIC_KEY: PEM Ed25519 public key
//!   LEGACY_PUBLIC_KEY: PEM RSA-1024 public key of the old scheme
//!   LEGACY_CUTOFF: unix time; legacy signatures are only valid for releases before this
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rsa::pkcs8::der::{Decode, Document, SecretDocument};
use rsa::pkcs8::spki::SubjectPublicKeyInfoRef;
use rsa::pkcs8::{DecodePublicKey, ObjectIdentifier, PrivateKeyInfo};
use rsa::{Pkcs1v15Sign, RsaPublicKey};
use sha1::{Digest, Sha1};

const TAG: &[u8] = b"v2";
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// DigestInfo prefix for SHA-1 in PKCS#1 v1.5 signatures (RFC 8017, section 9.2, note 1).
const SHA1_DIGEST_INFO: [u8; 15] = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn message(data: &[u8], timestamp: i64) -> Vec<u8> {
    [format!("update-v2\n{timestamp}\n").as_bytes(), data].concat()
}

fn signing_key() -> Result<SigningKey, String> {
    let (_, doc) = SecretDocument::from_pem(&env("NEW_SIGNING_KEY")?).map_err(|e| format!("NEW_SIGNING_KEY: {e}"))?;
    let info = PrivateKeyInfo::from_der(doc.as_bytes()).map_err(|e| format!("NEW_SIGNING_KEY: {e}"))?;
    // RFC 8410: the PKCS#8 privateKey holds CurvePrivateKey ::= OCTET STRING (the 32-byte seed).
    match info.private_key {
        [0x04, 0x20, seed @ ..] if info.algorithm.oid == ED25519_OID => {
            let seed: &[u8; 32] = seed.try_into().map_err(|_| "NEW_SIGNING_KEY must be Ed25519")?;
            Ok(SigningKey::from_bytes(seed))
        }
        _ => Err("NEW_SIGNING_KEY must be Ed25519".into()),
    }
}

fn new_public_key() -> Result<VerifyingKey, String> {
    let (_, doc) = Document::from_pem(&env("NEW_PUBLIC_KEY")?).map_err(|e| format!("NEW_PUBLIC_KEY: {e}"))?;
    let spki = SubjectPublicKeyInfoRef::from_der(doc.as_bytes()).map_err(|e| format!("NEW_PUBLIC_KEY: {e}"))?;
    if spki.algorithm.oid != ED25519_OID {
        return Err("NEW_PUBLIC_KEY must be Ed25519".into());
    }
    let raw: &[u8; 32] = spki.subject_public_key.raw_bytes().try_into().map_err(|_| "NEW_PUBLIC_KEY must be Ed25519")?;
    VerifyingKey::from_bytes(raw).map_err(|e| format!("NEW_PUBLIC_KEY: {e}"))
}

fn legacy_cutoff() -> Result<i64, String> {
    env("LEGACY_CUTOFF")?.trim().parse().map_err(|_| "LEGACY_CUTOFF is not a unix time".into())
}

/// Sign an update released at `timestamp` with the new signing key.
pub fn sign_update(data: Vec<u8>, timestamp: i64) -> Result<Vec<u8>, String> {
    let signature = signing_key()?.sign(&message(&data, timestamp));
    Ok([TAG, &signature.to_bytes()].concat())
}

/// True if the update is authentically signed for that release timestamp.
pub fn verify_update(data: Vec<u8>, signature: Vec<u8>, timestamp: i64) -> Result<bool, String> {
    if let Some(sig) = signature.strip_prefix(TAG).filter(|s| s.len() == 64) {
        let sig = Signature::from_slice(sig).map_err(|e| e.to_string())?;
        return Ok(new_public_key()?.verify_strict(&message(&data, timestamp), &sig).is_ok());
    }
    if timestamp >= legacy_cutoff()? {
        return Ok(false);
    }
    let legacy = RsaPublicKey::from_public_key_pem(&env("LEGACY_PUBLIC_KEY")?).map_err(|e| format!("LEGACY_PUBLIC_KEY: {e}"))?;
    let digest = Sha1::digest([format!("{timestamp}\n").as_bytes(), &data].concat());
    let scheme = Pkcs1v15Sign { hash_len: Some(20), prefix: SHA1_DIGEST_INFO.into() };
    Ok(legacy.verify(scheme, &digest, &signature).is_ok())
}
