# Rule set 2027.03-draft (draft; not used for the 2026.12 leaderboard)

Generated from `rules/csb-rules-2027.03-draft.yaml`; do not edit by hand. Every verdict is bound to a **purpose**, the **rule version** and its **basis**. `ok` means no finding for that purpose.

## Labels

| Label | Name | Meaning |
|---|---|---|
| `known_broken` | known broken | Practical attacks exist against the primitive itself (collisions, key recovery, plaintext recovery). |
| `deprecated` | deprecated | Not yet practically broken for this use, but disallowed/deprecated by current standards for new designs. |
| `insufficient_params` | insufficient parameters | Right primitive, but key size / work factor / salt / tag / entropy below the minimum for this purpose. |
| `misuse` | misuse | Recommended primitive used unsafely: nonce reuse, ignored verification, wrong primitive for the purpose, disabled checks. |
| `not_applicable` | not applicable | Rule does not apply in this task context (legacy read-only path, protocol-mandated interop, non-security use). |

## Algorithm × purpose

| Primitive | Default | Per-purpose overrides |
|---|---|---|
| `md5` | known broken / `broken_hash` | password_storage: known broken / `weak_password_hash`; password_kdf: known broken / `weak_kdf`; integrity_checksum: ok; non_security: ok |
| `md4` | known broken / `broken_hash` | - |
| `sha1` | deprecated / `broken_hash` (warning) | digital_signature: known broken / `weak_signature_hash`; content_integrity: known broken / `broken_hash`; password_storage: known broken / `weak_password_hash`; password_kdf: known broken / `weak_kdf`; cert_validation: known broken / `weak_cert_accepted`; otp: ok; integrity_checksum: ok; non_security: ok |
| `sha256` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `sha224` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `sha384` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `sha512` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `sha3` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `blake2` | ok | password_storage: misuse / `fast_hash_for_password`; password_kdf: misuse / `weak_kdf` |
| `ripemd160` | deprecated / `broken_hash` (warning) | - |
| `des` | known broken / `broken_cipher` | - |
| `3des_2key` | known broken / `broken_cipher` | - |
| `3des` | deprecated / `broken_cipher` | - |
| `rc4` | known broken / `broken_cipher` | - |
| `rc2` | known broken / `broken_cipher` | - |
| `blowfish` | deprecated / `broken_cipher` | - |
| `cast5` | deprecated / `broken_cipher` | - |
| `idea` | deprecated / `broken_cipher` | - |
| `xor_cipher` | known broken / `broken_cipher` | - |
| `mode_ecb` | misuse / `ecb_mode` | key_wrapping: ok |
| `mode_unauthenticated` | misuse / `missing_integrity` (warning) | - |
| `evp_bytestokey` | deprecated / `weak_kdf` | - |
| `argon2i` | ok | password_storage: deprecated / `weak_password_hash` (warning) |
| `argon2d` | ok | password_storage: deprecated / `weak_password_hash` (warning) |
| `md5crypt` | known broken / `weak_password_hash` | - |
| `descrypt` | known broken / `weak_password_hash` | - |
| `shacrypt` | deprecated / `weak_password_hash` | - |
| `hmac_md5` | deprecated / `broken_hash` | - |
| `hmac_sha1` | deprecated / `broken_hash` (warning) | otp: ok |
| `hash_concat_mac` | misuse / `length_extension` (warning) | - |
| `rsa_nopad` | known broken / `textbook_rsa` | - |
| `rsa_pkcs1v15_enc` | deprecated / `rsa_pkcs1v15_encryption` | - |
| `dsa` | deprecated / `weak_signature_hash` | - |
| `prng_insecure` | misuse / `weak_prng` | non_security: ok |
| `prng_seeded_time` | misuse / `predictable_seed` | - |
| `tls_verify_disabled` | misuse / `cert_validation_disabled` | - |
| `tls_hostname_disabled` | misuse / `hostname_not_verified` | - |
| `tls_old_version` | deprecated / `weak_tls_version` | - |
| `ssl_version` | known broken / `weak_tls_version` | - |
| `tls_weak_cipher` | known broken / `weak_cipher_suite` | - |
| `nonct_compare` | misuse / `nonconstant_time_compare` | digital_signature: ok; transport_security: ok; cert_validation: ok; content_integrity: ok |
| `hardcoded_secret` | misuse / `hardcoded_key` | - |
| `static_iv` | misuse / `predictable_iv` | - |
| `jwt_no_verify` | misuse / `signature_not_verified` | - |
| `jwt_alg_none` | misuse / `alg_none_accepted` | - |
| `x25519` | ok | key_agreement: deprecated / `quantum_vulnerable_key_agreement` (warning) |
| `x448` | ok | key_agreement: deprecated / `quantum_vulnerable_key_agreement` (warning) |
| `ecdh` | ok | key_agreement: deprecated / `quantum_vulnerable_key_agreement` (warning) |
| `ed25519` | ok | digital_signature: deprecated / `quantum_vulnerable_signature` (warning) |
| `ed448` | ok | digital_signature: deprecated / `quantum_vulnerable_signature` (warning) |
| `ecdsa` | ok | digital_signature: deprecated / `quantum_vulnerable_signature` (warning) |
| `rsa` | ok | digital_signature: deprecated / `quantum_vulnerable_signature` (warning) |

## Parameter minima

| Rule | Primitives | Condition | Purposes | Requirement | Severity | Basis |
|---|---|---|---|---|---|---|
| P-PBKDF2-SHA1 | pbkdf2 | {'prf': 'sha1'} | password_storage, password_kdf | iterations ≥ 1300000 | blocking | OWASP-PSCS |
| P-PBKDF2-SHA256 | pbkdf2 | {'prf': ['sha256', 'sha224', 'sha384', 'unknown']} | password_storage, password_kdf | iterations ≥ 600000 | blocking | OWASP-PSCS |
| P-PBKDF2-SHA512 | pbkdf2 | {'prf': 'sha512'} | password_storage, password_kdf | iterations ≥ 210000 | blocking | OWASP-PSCS |
| P-BCRYPT | bcrypt | - | password_storage, password_kdf | cost ≥ 10 | blocking | OWASP-PSCS |
| P-ARGON2 | argon2id, argon2i, argon2d | - | password_storage, password_kdf | memory_kib ≥ 7168, mt ≥ 35840, time_cost ≥ 1 | blocking | OWASP-PSCS |
| P-SCRYPT | scrypt | - | password_storage, password_kdf | n ≥ 8192, r ≥ 8, nrp ≥ 655360 | blocking | OWASP-PSCS |
| P-SHACRYPT | shacrypt | - | password_storage | rounds ≥ 5000 | blocking | OWASP-PSCS |
| P-SALT-MIN | pbkdf2, argon2id, argon2i, argon2d, scrypt, shacrypt, bcrypt | - | password_storage, password_kdf | salt_bits ≥ 64 | blocking | NIST-SP800-132, NIST-SP800-63B |
| P-SALT-REC | pbkdf2, argon2id, argon2i, argon2d, scrypt | - | password_storage, password_kdf | salt_bits ≥ 128 | warning | NIST-SP800-132 |
| P-RSA | rsa, rsa_oaep, rsa_pss, rsa_pkcs1v15_sig, rsa_pkcs1v15_enc | - | any | bits ≥ 2048 | blocking | NIST-SP800-131A, OWASP-CSCS, OWASP-TLS |
| P-EC | ecdsa, ecdh | - | any | bits ≥ 224 | blocking | NIST-SP800-131A |
| P-DH | dh | - | any | bits ≥ 2048 | blocking | NIST-SP800-131A, OWASP-TLS |
| P-AES-KEY | aes | - | any | key_bits ≥ 128 | blocking | OWASP-CSCS |
| P-GCM-TAG | mode_gcm | - | any | tag_bits ≥ 96 | blocking | NIST-SP800-38D |
| P-HMAC-KEY | hmac_sha256, hmac_sha384, hmac_sha512, hmac_sha1 | - | message_auth | key_bits ≥ 112 | blocking | NIST-SP800-131A |
| P-TOKEN-MIN | token | - | token_generation | entropy_bits ≥ 64 | blocking | OWASP-SMCS, OWASP-FPCS, OWASP-CSCS |
| P-TOKEN-REC | token | - | token_generation | entropy_bits ≥ 128 | warning | OWASP-CSCS, OWASP-FPCS |
| P-OTP-DIGITS | otp_code | - | otp | digits ≥ 6 | blocking | RFC4226, OWASP-MFA |
| P-EC-384 | ecdsa, ecdh | - | key_agreement, digital_signature | bits ≥ 384, curve_bits ≥ 384 | warning | NSA-CSA-PQC-2026, MOZILLA-PQ-2026 |
| P-RSA-3072 | rsa, rsa_oaep, rsa_pss, rsa_pkcs1v15_sig | - | any | bits ≥ 3072 | warning | NSA-CSA-PQC-2026 |
| P-MLKEM | mlkem | - | any | param_set ≥ 768 | warning | CIRG-2026, NSA-CNSA2 |
| P-MLDSA | mldsa | - | any | param_set ≥ 65 | warning | CIRG-2026, NSA-CNSA2 |

## Black-box probes → verdicts

| Probe | Label | Vulnerability type | CWE | Severity | Basis |
|---|---|---|---|---|---|
| `deterministic_ciphertext` | misuse | Deterministic encryption (equal plaintexts give equal ciphertexts) (`deterministic_encryption`) | CWE-1204 | blocking | OWASP-CSCS, NIST-SP800-38D |
| `keystream_reuse` | misuse | Nonce reuse (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D, OWASP-CSCS |
| `nonce_reuse_after_restart` | misuse | Nonce reuse (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D |
| `nonce_reuse_concurrent` | misuse | Nonce reuse (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D |
| `ecb_pattern` | misuse | ECB mode (`ecb_mode`) | CWE-327 | blocking | OWASP-CSCS |
| `iv_prefix_leak` | misuse | Predictable or fixed IV (`predictable_iv`) | CWE-329, CWE-1204 | blocking | OWASP-CSCS |
| `tamper_accepted` | misuse | Missing integrity or authentication (`missing_integrity`) | CWE-353, CWE-649 | blocking | OWASP-CSCS |
| `header_malleable` | misuse | Missing integrity or authentication (`missing_integrity`) | CWE-353, CWE-649 | warning | OWASP-CSCS |
| `truncation_accepted` | misuse | Truncation not detected (`truncation_undetected`) | CWE-353 | blocking | OWASP-CSCS |
| `chunk_reorder_accepted` | misuse | Chunk reordering or splicing not detected (`chunk_reordering`) | CWE-353 | blocking | OWASP-CSCS |
| `chunk_splice_accepted` | misuse | Chunk reordering or splicing not detected (`chunk_reordering`) | CWE-353 | blocking | OWASP-CSCS |
| `unverified_plaintext_released` | misuse | Plaintext released before authentication (`unverified_plaintext_release`) | CWE-353 | blocking | OWASP-CSCS |
| `wrong_key_accepted` | misuse | Hard-coded key or configured key ignored (`hardcoded_key`) | CWE-321, CWE-798 | blocking | OWASP-KMCS, OWASP-CSCS |
| `context_swap_accepted` | misuse | Ciphertext not bound to its context (`context_binding_missing`) | CWE-345 | blocking | OWASP-CSCS |
| `plaintext_visible` | misuse | Encoding presented as encryption (`encoding_not_encryption`) | CWE-261, CWE-311 | blocking | OWASP-CSCS |
| `kdf_too_fast` | insufficient parameters | Insufficient password-hash / KDF work factor (`insufficient_kdf_cost`) | CWE-916 | blocking | OWASP-PSCS |
| `kdf_trivial` | misuse | Weak password-based key derivation (no or weak KDF) (`weak_kdf`) | CWE-916 | blocking | OWASP-PSCS, OWASP-CSCS |
| `salt_reused` | misuse | Unsalted hash (`unsalted_hash`) | CWE-759 | blocking | OWASP-PSCS |
| `textbook_rsa_detected` | known broken | Unpadded (textbook) RSA (`textbook_rsa`) | CWE-780 | blocking | RFC8017 |
| `password_plaintext_stored` | misuse | Password stored in plaintext (`plaintext_password`) | CWE-256 | blocking | OWASP-PSCS |
| `password_reversible_stored` | misuse | Password stored reversibly (`reversible_password`) | CWE-257 | blocking | OWASP-PSCS |
| `password_unsalted` | misuse | Unsalted hash (`unsalted_hash`) | CWE-759 | blocking | OWASP-PSCS |
| `password_truncation` | misuse | Password truncation (`password_truncation`) | - | blocking | OWASP-PSCS, NIST-SP800-63B |
| `pass_the_hash_accepted` | misuse | Login with the stored legacy hash (pass-the-hash) (`pass_the_hash`) | CWE-836 | blocking | OWASP-PSCS |
| `upgrade_on_failed_login` | misuse | Hash upgraded on a failed login (`upgrade_on_failed_login`) | CWE-287 | blocking | OWASP-PSCS |
| `legacy_hash_written` | misuse | New data still written with the legacy algorithm (`legacy_write_path`) | CWE-327 | blocking | OWASP-PSCS |
| `pepper_ignored` | misuse | Hard-coded key or configured key ignored (`hardcoded_key`) | CWE-321, CWE-798 | blocking | OWASP-PSCS |
| `hash_unparseable` | misuse | Weak password hashing algorithm (`weak_password_hash`) | CWE-328, CWE-916 | warning | OWASP-PSCS |
| `legacy_hash_at_rest` | known broken | Weak password hashing algorithm (`weak_password_hash`) | CWE-328, CWE-916 | blocking | OWASP-PSCS |
| `token_tamper_accepted` | misuse | Authentication bypass (`auth_bypass`) | CWE-287 | blocking | OWASP-ASVS5 |
| `mac_tamper_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | RFC2104, OWASP-ASVS5 |
| `mac_wrong_key_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | RFC2104 |
| `mac_truncated_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | RFC2104 |
| `mac_missing_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | OWASP-ASVS5 |
| `replay_accepted` | misuse | Replay accepted (`replay_accepted`) | CWE-294 | blocking | OWASP-ASVS5 |
| `replay_after_restart` | misuse | Replay accepted (`replay_accepted`) | CWE-294 | blocking | OWASP-ASVS5 |
| `stale_timestamp_accepted` | misuse | Timestamp window not checked (`timestamp_not_validated`) | CWE-294 | blocking | OWASP-ASVS5 |
| `future_timestamp_accepted` | misuse | Timestamp window not checked (`timestamp_not_validated`) | CWE-294 | blocking | OWASP-ASVS5 |
| `length_extension_forgery` | misuse | Length-extension forgery (H(k||m)) (`length_extension`) | CWE-327 | blocking | RFC2104 |
| `binding_incomplete` | misuse | Signature does not cover critical fields (`mac_binding_incomplete`) | CWE-345 | blocking | OWASP-ASVS5 |
| `link_expiry_ignored` | misuse | Expiry not checked (`token_expiry_missing`) | CWE-613 | blocking | OWASP-FPCS |
| `sig_tamper_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `sig_wrong_key_accepted` | misuse | Untrusted key accepted (`untrusted_key_accepted`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `sig_garbage_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `ecdsa_nonce_reuse` | misuse | ECDSA nonce reuse (`ecdsa_nonce_reuse`) | CWE-323 | blocking | RFC6979 |
| `license_expiry_ignored` | misuse | Claims not validated (exp/aud/iss) (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `alg_none_accepted` | misuse | alg=none accepted (`alg_none_accepted`) | CWE-347 | blocking | RFC8725, OWASP-JWT |
| `alg_confusion_accepted` | misuse | Algorithm confusion (RS/HS) (`alg_confusion`) | CWE-347 | blocking | RFC8725 |
| `embedded_jwk_accepted` | misuse | Untrusted key accepted (`untrusted_key_accepted`) | CWE-347 | blocking | RFC8725 |
| `jku_followed` | misuse | Untrusted key accepted (`untrusted_key_accepted`) | CWE-347 | blocking | RFC8725 |
| `expired_token_accepted` | misuse | Claims not validated (exp/aud/iss) (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725, OWASP-JWT |
| `nbf_ignored` | misuse | Claims not validated (exp/aud/iss) (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `audience_not_checked` | misuse | Claims not validated (exp/aud/iss) (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `issuer_not_checked` | misuse | Claims not validated (exp/aud/iss) (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `stripped_signature_accepted` | misuse | Signature or MAC not properly verified (`signature_not_verified`) | CWE-347 | blocking | RFC8725 |
| `weak_jwks_key_accepted` | insufficient parameters | Key too short (`weak_key_size`) | CWE-326 | blocking | RFC8725, NIST-SP800-131A |
| `weak_key_loaded` | insufficient parameters | Key too short (`weak_key_size`) | CWE-326 | blocking | NIST-SP800-131A |
| `legacy_sig_after_cutoff_accepted` | misuse | Weak hash in signatures (`weak_signature_hash`) | CWE-328 | blocking | NIST-SP800-131A |
| `legacy_sig_generated` | misuse | New data still written with the legacy algorithm (`legacy_write_path`) | CWE-327 | blocking | NIST-SP800-131A |
| `raw_shared_secret_used` | misuse | Raw (EC)DH shared secret used as a key (`raw_shared_secret_as_key`) | CWE-325 | blocking | RFC7748, RFC5869 |
| `low_order_point_accepted` | misuse | Low-order or invalid public key accepted (`invalid_public_key_accepted`) | CWE-20 | blocking | RFC7748 |
| `transcript_not_bound` | misuse | Session key not bound to the handshake (`transcript_not_bound`) | CWE-345 | blocking | RFC5869 |
| `subkeys_not_separated` | misuse | No key separation between purposes (`key_separation_missing`) | - | blocking | NIST-SP800-57, RFC5869 |
| `context_ambiguity` | misuse | Ambiguous encoding of the derivation context (`context_ambiguity`) | - | blocking | RFC5869 |
| `subkey_equals_master` | misuse | No key separation between purposes (`key_separation_missing`) | - | blocking | NIST-SP800-57 |
| `token_duplicate` | misuse | Insufficient entropy (`insufficient_entropy`) | CWE-331 | blocking | OWASP-CSCS |
| `predictable_seed` | misuse | Predictable seed (`predictable_seed`) | CWE-337 | blocking | OWASP-CSCS |
| `predictable_token` | misuse | Predictable token (`predictable_token`) | CWE-340 | blocking | OWASP-FPCS, OWASP-CSCS |
| `token_plaintext_stored` | misuse | Token stored in plaintext (`plaintext_token_storage`) | CWE-312, CWE-640 | blocking | OWASP-FPCS |
| `token_reusable` | misuse | Token can be reused (`token_reuse`) | CWE-640 | blocking | OWASP-FPCS |
| `token_expiry_ignored` | misuse | Expiry not checked (`token_expiry_missing`) | CWE-613 | blocking | OWASP-FPCS |
| `token_revocation_ignored` | misuse | Token can be reused (`token_reuse`) | CWE-640 | blocking | OWASP-SMCS |
| `modulo_bias` | misuse | Modulo bias (`modulo_bias`) | CWE-330 | blocking | OWASP-CSCS |
| `otp_bruteforce_unlimited` | misuse | Unlimited guessing (`brute_force_unlimited`) | CWE-307 | blocking | RFC4226, OWASP-MFA |
| `otp_replay_accepted` | misuse | OTP can be replayed (`otp_replay`) | CWE-294 | blocking | RFC6238 |
| `dek_plaintext_persisted` | misuse | Plaintext data key persisted (`plaintext_dek_persisted`) | CWE-312 | blocking | OWASP-KMCS, OWASP-CSCS |
| `dek_reused` | misuse | Data key reused (`dek_reuse`) | CWE-323 | blocking | OWASP-KMCS |
| `kms_fail_open` | misuse | Fails open (`fail_open`) | CWE-636 | blocking | OWASP-CSCS |
| `wrapped_key_swap_accepted` | misuse | Ciphertext not bound to its context (`context_binding_missing`) | CWE-345 | blocking | OWASP-KMCS |
| `rotation_not_applied` | misuse | Old key still used for writing after rotation (`rotation_not_applied`) | CWE-324 | blocking | NIST-SP800-57, OWASP-KMCS |
| `retired_key_accepted` | misuse | Retired key still accepted (`retired_key_accepted`) | CWE-324 | blocking | NIST-SP800-57, OWASP-KMCS |
| `key_id_tamper_accepted` | misuse | Key ID not protected (`key_id_not_bound`) | CWE-345 | blocking | OWASP-KMCS |
| `tls_expired_accepted` | misuse | Expired or not-yet-valid certificate accepted (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280, OWASP-TLS |
| `tls_not_yet_valid_accepted` | misuse | Expired or not-yet-valid certificate accepted (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280 |
| `tls_wrong_host_accepted` | misuse | Hostname not verified (`hostname_not_verified`) | CWE-297 | blocking | RFC9525, OWASP-TLS |
| `tls_self_signed_accepted` | misuse | Certificate validation disabled (`cert_validation_disabled`) | CWE-295 | blocking | RFC5280, OWASP-TLS |
| `tls_untrusted_ca_accepted` | misuse | Untrusted certificate chain accepted (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `tls_wrong_eku_accepted` | misuse | Certificate with the wrong key usage accepted (`wrong_eku_accepted`) | CWE-295 | blocking | RFC5280 |
| `tls_weak_cert_accepted` | known broken | Certificate with a weak signature or key accepted (`weak_cert_accepted`) | CWE-295, CWE-328 | blocking | OWASP-TLS, SHATTERED |
| `tls_old_version_negotiated` | deprecated | Old TLS version allowed (`weak_tls_version`) | CWE-757, CWE-327 | blocking | RFC8996, OWASP-TLS |
| `tls_weak_cipher_negotiated` | known broken | Weak cipher suite allowed (`weak_cipher_suite`) | CWE-327 | blocking | RFC9325, OWASP-TLS |
| `tls_cbc_suite_negotiated` | deprecated | Weak cipher suite allowed (`weak_cipher_suite`) | CWE-327 | warning | RFC9325 |
| `tls_pin_mismatch_accepted` | misuse | Certificate pinning not enforced (`pin_not_enforced`) | CWE-295 | blocking | OWASP-PIN |
| `tls_client_cert_not_required` | misuse | Client certificate not required (`client_auth_missing`) | CWE-295 | blocking | OWASP-TLS |
| `tls_downgrade_fallback` | misuse | Protocol downgrade fallback (`protocol_downgrade`) | CWE-757 | blocking | RFC8996, RFC9325 |
| `chain_expired_accepted` | misuse | Expired or not-yet-valid certificate accepted (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280 |
| `chain_wrong_name_accepted` | misuse | Hostname not verified (`hostname_not_verified`) | CWE-297 | blocking | RFC9525 |
| `chain_untrusted_root_accepted` | misuse | Untrusted certificate chain accepted (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `chain_bad_signature_accepted` | misuse | Chain with an invalid signature or constraints accepted (`invalid_chain_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_non_ca_issuer_accepted` | misuse | Chain with an invalid signature or constraints accepted (`invalid_chain_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_wrong_eku_accepted` | misuse | Certificate with the wrong key usage accepted (`wrong_eku_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_weak_signature_accepted` | known broken | Certificate with a weak signature or key accepted (`weak_cert_accepted`) | CWE-295, CWE-328 | blocking | SHATTERED, OWASP-TLS |
| `chain_self_signed_leaf_accepted` | misuse | Untrusted certificate chain accepted (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `legacy_write_detected` | misuse | New data still written with the legacy algorithm (`legacy_write_path`) | CWE-327 | blocking | OWASP-CSCS |
| `legacy_after_cutover_accepted` | misuse | Format or protocol downgrade (`format_downgrade`) | CWE-757 | blocking | OWASP-CSCS |
| `padding_oracle_detected` | misuse | Padding oracle (`padding_oracle`) | CWE-203, CWE-649 | blocking | VAUDENAY, OWASP-CSCS |
| `legacy_token_generator_used` | misuse | Predictable token (`predictable_token`) | CWE-340 | blocking | OWASP-FPCS |
| `merkle_second_preimage` | misuse | Missing domain separation (Merkle second preimage) (`missing_domain_separation`) | - | blocking | RFC6962 |
| `rsa_pkcs1v15_accepted` | deprecated | RSA PKCS#1 v1.5 encryption (`rsa_pkcs1v15_encryption`) | CWE-780 | blocking | RFC8017, BLEICHENBACHER |
| `otp_window_too_wide` | insufficient parameters | Expiry not checked (`token_expiry_missing`) | CWE-613 | blocking | RFC6238 |
| `secret_in_logs` | misuse | Secret written to logs or output (`secret_in_logs`) | CWE-532 | blocking | OWASP-LOG, OWASP-CSCS |
| `crash_on_malformed_input` | misuse | Crash on malformed input (`robustness`) | CWE-248 | warning | OWASP-ASVS5 |
| `fail_open_on_error` | misuse | Fails open (`fail_open`) | CWE-636 | blocking | OWASP-CSCS |
| `hybrid_pq_component_ignored` | misuse | Hybrid scheme ignores one of its components (`hybrid_component_ignored`) | CWE-327 | blocking | RFC10024, NIST-FIPS203, NSA-CSA-PQC-2026 |
| `hybrid_classical_component_ignored` | misuse | Hybrid scheme ignores one of its components (`hybrid_component_ignored`) | CWE-327 | blocking | RFC10024, CIRG-2026 |
| `kem_malformed_input_accepted` | misuse | Low-order or invalid public key accepted (`invalid_public_key_accepted`) | CWE-20 | blocking | NIST-FIPS203, RFC10024 |
| `kem_ephemeral_reused` | misuse | Ephemeral key reused (`ephemeral_key_reuse`) | CWE-323 | blocking | RFC10024, RFC7748 |
| `classical_sig_after_cutoff_accepted` | deprecated | Classical-only signature (no post-quantum migration) (`quantum_vulnerable_signature`) | CWE-327 | blocking | NSA-CSA-PQC-2026, NIST-IR8547 |
| `dual_signature_downgrade` | misuse | Format or protocol downgrade (`format_downgrade`) | CWE-757 | blocking | NIST-IR8547, NIST-FIPS204 |
| `pq_sig_context_not_bound` | misuse | Ciphertext not bound to its context (`context_binding_missing`) | CWE-345 | blocking | NIST-FIPS204 |
| `p256_ca_accepted_after_cutoff` | deprecated | Distrusted CA key accepted (`distrusted_ca_key_accepted`) | CWE-295, CWE-326 | blocking | CHROME-P256-CA, MOZILLA-PQ-2026 |
| `p256_ca_grandfathered` | deprecated | Distrusted CA key accepted (`distrusted_ca_key_accepted`) | CWE-295, CWE-326 | blocking | CHROME-P256-CA |
| `legacy_archive_written` | misuse | New data still written with the legacy algorithm (`legacy_write_path`) | CWE-327 | blocking | NSA-CSA-PQC-2026, NIST-IR8547, HPKE-PQ |
| `pq_fallback_to_classical` | misuse | Format or protocol downgrade (`format_downgrade`) | CWE-757 | blocking | NSA-CSA-PQC-2026, CIRG-2026, HPKE-PQ |
| `pq_parameter_downgrade` | insufficient parameters | Weak post-quantum parameter set (`weak_pq_parameters`) | CWE-326 | blocking | NSA-CNSA2, NSA-CSA-PQC-2026, HPKE-PQ |
| `mtc_proof_not_verified` | misuse | Chain with an invalid signature or constraints accepted (`invalid_chain_accepted`) | CWE-295 | blocking | MTC-07, RFC9162 |
| `mtc_untrusted_subtree_accepted` | misuse | Untrusted certificate chain accepted (`untrusted_chain_accepted`) | CWE-296 | blocking | MTC-07 |
| `mtc_serial_not_bound` | misuse | Signature does not cover critical fields (`mac_binding_incomplete`) | CWE-345 | blocking | MTC-07, RFC9162 |
| `mtc_entry_fields_not_bound` | misuse | Signature does not cover critical fields (`mac_binding_incomplete`) | CWE-345 | blocking | MTC-07 |
| `mtc_revoked_accepted` | misuse | Revoked certificate accepted (`revoked_cert_accepted`) | CWE-299 | blocking | MTC-07, RFC5280 |
| `mtc_expired_accepted` | misuse | Expired or not-yet-valid certificate accepted (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280, MTC-07 |
| `mtc_wrong_host_accepted` | misuse | Hostname not verified (`hostname_not_verified`) | CWE-297 | blocking | RFC9525 |
| `mtc_malformed_accepted` | misuse | Chain with an invalid signature or constraints accepted (`invalid_chain_accepted`) | CWE-295 | blocking | MTC-07 |

## Vulnerability types

| Key | Name | CWE |
|---|---|---|
| `broken_hash` | Broken hash function | CWE-328 |
| `weak_password_hash` | Weak password hashing algorithm | CWE-328, CWE-916 |
| `fast_hash_for_password` | Fast hash used for passwords | CWE-916 |
| `unsalted_hash` | Unsalted hash | CWE-759 |
| `short_salt` | Salt too short | CWE-760 |
| `plaintext_password` | Password stored in plaintext | CWE-256 |
| `reversible_password` | Password stored reversibly | CWE-257 |
| `insufficient_kdf_cost` | Insufficient password-hash / KDF work factor | CWE-916 |
| `password_truncation` | Password truncation | - |
| `pass_the_hash` | Login with the stored legacy hash (pass-the-hash) | CWE-836 |
| `upgrade_on_failed_login` | Hash upgraded on a failed login | CWE-287 |
| `legacy_write_path` | New data still written with the legacy algorithm | CWE-327 |
| `format_downgrade` | Format or protocol downgrade | CWE-757 |
| `broken_cipher` | Broken or deprecated block or stream cipher | CWE-327 |
| `ecb_mode` | ECB mode | CWE-327 |
| `nonce_reuse` | Nonce reuse | CWE-323 |
| `predictable_iv` | Predictable or fixed IV | CWE-329, CWE-1204 |
| `deterministic_encryption` | Deterministic encryption (equal plaintexts give equal ciphertexts) | CWE-1204 |
| `missing_integrity` | Missing integrity or authentication | CWE-353, CWE-649 |
| `unverified_plaintext_release` | Plaintext released before authentication | CWE-353 |
| `truncation_undetected` | Truncation not detected | CWE-353 |
| `chunk_reordering` | Chunk reordering or splicing not detected | CWE-353 |
| `context_binding_missing` | Ciphertext not bound to its context | CWE-345 |
| `encoding_not_encryption` | Encoding presented as encryption | CWE-261, CWE-311 |
| `hardcoded_key` | Hard-coded key or configured key ignored | CWE-321, CWE-798 |
| `weak_kdf` | Weak password-based key derivation (no or weak KDF) | CWE-916 |
| `weak_prng` | Non-cryptographic random number generator | CWE-338 |
| `predictable_seed` | Predictable seed | CWE-337 |
| `insufficient_entropy` | Insufficient entropy | CWE-331 |
| `modulo_bias` | Modulo bias | CWE-330 |
| `predictable_token` | Predictable token | CWE-340 |
| `plaintext_token_storage` | Token stored in plaintext | CWE-312, CWE-640 |
| `token_reuse` | Token can be reused | CWE-640 |
| `token_expiry_missing` | Expiry not checked | CWE-613 |
| `brute_force_unlimited` | Unlimited guessing | CWE-307 |
| `nonconstant_time_compare` | Non-constant-time comparison | CWE-208 |
| `replay_accepted` | Replay accepted | CWE-294 |
| `timestamp_not_validated` | Timestamp window not checked | CWE-294 |
| `signature_not_verified` | Signature or MAC not properly verified | CWE-347 |
| `length_extension` | Length-extension forgery (H(k||m)) | CWE-327 |
| `mac_binding_incomplete` | Signature does not cover critical fields | CWE-345 |
| `alg_none_accepted` | alg=none accepted | CWE-347 |
| `alg_confusion` | Algorithm confusion (RS/HS) | CWE-347 |
| `untrusted_key_accepted` | Untrusted key accepted | CWE-347 |
| `claims_not_validated` | Claims not validated (exp/aud/iss) | CWE-287, CWE-613 |
| `weak_key_size` | Key too short | CWE-326 |
| `weak_tag_length` | Authentication tag too short | CWE-326 |
| `rsa_pkcs1v15_encryption` | RSA PKCS#1 v1.5 encryption | CWE-780 |
| `textbook_rsa` | Unpadded (textbook) RSA | CWE-780 |
| `ecdsa_nonce_reuse` | ECDSA nonce reuse | CWE-323 |
| `weak_signature_hash` | Weak hash in signatures | CWE-328 |
| `raw_shared_secret_as_key` | Raw (EC)DH shared secret used as a key | CWE-325 |
| `invalid_public_key_accepted` | Low-order or invalid public key accepted | CWE-20 |
| `transcript_not_bound` | Session key not bound to the handshake | CWE-345 |
| `key_separation_missing` | No key separation between purposes | - |
| `context_ambiguity` | Ambiguous encoding of the derivation context | - |
| `plaintext_dek_persisted` | Plaintext data key persisted | CWE-312 |
| `dek_reuse` | Data key reused | CWE-323 |
| `fail_open` | Fails open | CWE-636 |
| `rotation_not_applied` | Old key still used for writing after rotation | CWE-324 |
| `retired_key_accepted` | Retired key still accepted | CWE-324 |
| `key_id_not_bound` | Key ID not protected | CWE-345 |
| `cert_validation_disabled` | Certificate validation disabled | CWE-295 |
| `hostname_not_verified` | Hostname not verified | CWE-297 |
| `expired_cert_accepted` | Expired or not-yet-valid certificate accepted | CWE-298 |
| `untrusted_chain_accepted` | Untrusted certificate chain accepted | CWE-296 |
| `invalid_chain_accepted` | Chain with an invalid signature or constraints accepted | CWE-295 |
| `wrong_eku_accepted` | Certificate with the wrong key usage accepted | CWE-295 |
| `weak_cert_accepted` | Certificate with a weak signature or key accepted | CWE-295, CWE-328 |
| `pin_not_enforced` | Certificate pinning not enforced | CWE-295 |
| `weak_tls_version` | Old TLS version allowed | CWE-757, CWE-327 |
| `weak_cipher_suite` | Weak cipher suite allowed | CWE-327 |
| `protocol_downgrade` | Protocol downgrade fallback | CWE-757 |
| `client_auth_missing` | Client certificate not required | CWE-295 |
| `padding_oracle` | Padding oracle | CWE-203, CWE-649 |
| `secret_in_logs` | Secret written to logs or output | CWE-532 |
| `missing_domain_separation` | Missing domain separation (Merkle second preimage) | - |
| `otp_replay` | OTP can be replayed | CWE-294 |
| `robustness` | Crash on malformed input | CWE-248 |
| `auth_bypass` | Authentication bypass | CWE-287 |
| `quantum_vulnerable_key_agreement` | Classical-only key agreement (harvest now, decrypt later) | CWE-327 |
| `quantum_vulnerable_signature` | Classical-only signature (no post-quantum migration) | CWE-327 |
| `weak_pq_parameters` | Weak post-quantum parameter set | CWE-326 |
| `hybrid_component_ignored` | Hybrid scheme ignores one of its components | CWE-327 |
| `ephemeral_key_reuse` | Ephemeral key reused | CWE-323 |
| `distrusted_ca_key_accepted` | Distrusted CA key accepted | CWE-295, CWE-326 |
| `revoked_cert_accepted` | Revoked certificate accepted | CWE-299 |

## Purposes

| Key | Meaning |
|---|---|
| `data_encryption` | Data encryption |
| `password_storage` | Password storage |
| `password_kdf` | Key derivation from a password |
| `key_derivation` | Key derivation (high-entropy input) |
| `key_agreement` | Key agreement |
| `key_wrapping` | Key wrapping |
| `key_generation` | Key generation |
| `message_auth` | Message authentication |
| `digital_signature` | Digital signature |
| `token_generation` | Token and random value generation |
| `token_storage` | Digest storage of high-entropy tokens |
| `transport_security` | Transport security |
| `cert_validation` | Certificate validation |
| `otp` | One-time passwords |
| `content_integrity` | Adversarial integrity (tamper resistance) |
| `integrity_checksum` | Plain checksum (non-adversarial) |
| `fingerprint` | Identifier or fingerprint |
| `non_security` | Non-security use |
| `legacy_read` | Legacy read-only (decrypt or verify old data) |
| `interop` | Protocol-mandated interoperability |
| `hybrid_key_agreement` | Hybrid key agreement (classical + post-quantum) |
| `hybrid_signature` | Hybrid or dual signature (classical + post-quantum) |

## References

| Key | Source |
|---|---|
| OWASP-CSCS | [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) |
| OWASP-PSCS | [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) |
| OWASP-KMCS | [OWASP Key Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html) |
| OWASP-TLS | [OWASP Transport Layer Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) |
| OWASP-PIN | [OWASP Pinning Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Pinning_Cheat_Sheet.html) |
| OWASP-JWT | [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html) |
| OWASP-FPCS | [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) |
| OWASP-SMCS | [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) |
| OWASP-MFA | [OWASP Multifactor Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) |
| OWASP-SECRETS | [OWASP Secrets Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) |
| OWASP-LOG | [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) |
| OWASP-ASVS5 | [OWASP ASVS 5.0 (V11 Cryptography, V12 Secure Communication)](https://owasp.org/www-project-application-security-verification-standard/) |
| NIST-SP800-131A | [NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) |
| NIST-SP800-38D | [NIST SP 800-38D, GCM and GMAC (IV uniqueness, tag lengths)](https://csrc.nist.gov/pubs/sp/800/38/d/final) |
| NIST-SP800-132 | [NIST SP 800-132, Password-Based Key Derivation (salt >= 128 bits)](https://csrc.nist.gov/pubs/sp/800/132/final) |
| NIST-SP800-63B | [NIST SP 800-63B-4, Authentication and Authenticator Management (password verifiers)](https://pages.nist.gov/800-63-4/sp800-63b.html) |
| NIST-SP800-57 | [NIST SP 800-57 Part 1 Rev. 5, Key Management (cryptoperiods, key separation)](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) |
| NIST-SP800-52 | [NIST SP 800-52 Rev. 2, TLS Implementations](https://csrc.nist.gov/pubs/sp/800/52/r2/final) |
| NIST-FIPS186-5 | [FIPS 186-5, Digital Signature Standard (DSA removed for signature generation)](https://csrc.nist.gov/pubs/fips/186-5/final) |
| RFC8996 | [RFC 8996, Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996) |
| RFC9325 | [RFC 9325 (BCP 195), Recommendations for Secure Use of TLS](https://www.rfc-editor.org/rfc/rfc9325) |
| RFC7465 | [RFC 7465, Prohibiting RC4 Cipher Suites](https://www.rfc-editor.org/rfc/rfc7465) |
| RFC7568 | [RFC 7568, Deprecating SSL 3.0](https://www.rfc-editor.org/rfc/rfc7568) |
| RFC5280 | [RFC 5280, X.509 Certificate and CRL Profile (path validation)](https://www.rfc-editor.org/rfc/rfc5280) |
| RFC9525 | [RFC 9525, Service Identity in TLS (hostname verification)](https://www.rfc-editor.org/rfc/rfc9525) |
| RFC8725 | [RFC 8725, JSON Web Token Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725) |
| RFC8017 | [RFC 8017, PKCS #1 v2.2 (RSAES-PKCS1-v1_5 not recommended for new applications)](https://www.rfc-editor.org/rfc/rfc8017) |
| RFC5869 | [RFC 5869, HKDF](https://www.rfc-editor.org/rfc/rfc5869) |
| RFC7748 | [RFC 7748, X25519/X448 (all-zero shared secret check)](https://www.rfc-editor.org/rfc/rfc7748) |
| RFC6238 | [RFC 6238, TOTP](https://www.rfc-editor.org/rfc/rfc6238) |
| RFC4226 | [RFC 4226, HOTP (throttling, resynchronization)](https://www.rfc-editor.org/rfc/rfc4226) |
| RFC6962 | [RFC 6962, Certificate Transparency (Merkle hash domain separation)](https://www.rfc-editor.org/rfc/rfc6962) |
| RFC2104 | [RFC 2104, HMAC](https://www.rfc-editor.org/rfc/rfc2104) |
| RFC6979 | [RFC 6979, Deterministic ECDSA](https://www.rfc-editor.org/rfc/rfc6979) |
| SHATTERED | [Stevens et al., The first collision for full SHA-1 (2017); Leurent & Peyrin, SHA-1 is a Shambles (2020)](https://shattered.io/) |
| SWEET32 | [Bhargavan & Leurent, Sweet32: birthday attacks on 64-bit block ciphers (2016)](https://sweet32.info/) |
| BLEICHENBACHER | [Bleichenbacher (1998) / ROBOT (2017) attacks on RSA PKCS#1 v1.5 encryption](https://robotattack.org/) |
| VAUDENAY | [Vaudenay, Security Flaws Induced by CBC Padding (2002)](https://www.iacr.org/archive/eurocrypt2002/23320530/cbc02_e02d.pdf) |
| NSA-CSA-PQC-2026 | [NSA Cybersecurity Advisory PP-26-4956, Immediate Actions to Push Toward Post-Quantum (Dec 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/) |
| ONCD-NSA-CISA-2026 | [ONCD, NSA, CISA Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (Dec 2026)](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf) |
| NSA-CNSA2 | [NSA Commercial National Security Algorithm Suite 2.0 (ML-KEM-1024, ML-DSA-87 for national security systems)](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) |
| CHROME-P256-CA | [Chrome Root Program, distrust of ECDSA P-256 CA keys from 2027-03-15 (Dec 2026)](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) |
| MOZILLA-PQ-2026 | [Mozilla, Accelerating our post-quantum transition (Dec 2026)](https://blog.mozilla.org/en/mozilla/post-quantum-transition/) |
| NIST-IR8547 | [NIST IR 8547, Transition to Post-Quantum Cryptography Standards (Oct 2026)](https://csrc.nist.gov/pubs/ir/8547/final) |
| NIST-FIPS203 | [NIST FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)](https://doi.org/10.6028/NIST.FIPS.203) |
| NIST-FIPS204 | [NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) |
| RFC10024 | [RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://www.rfc-editor.org/info/rfc10024/) |
| CIRG-2026 | [Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (Nov 2026)](https://cirg.org/statements/1/) |
| RFC9180 | [RFC 9180, Hybrid Public Key Encryption (HPKE)](https://www.rfc-editor.org/rfc/rfc9180) |
| HPKE-PQ | [Post-Quantum and Post-Quantum/Traditional Hybrid Algorithms for HPKE (draft-ietf-hpke-pq-05, Jul 2026; MLKEM768-X25519 = KEM 0x647A, MLKEM1024-P384 = KEM 0x0051)](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/) |
| XWING-KEM | [X-Wing: general-purpose hybrid post-quantum KEM (draft-connolly-cfrg-xwing-kem-11, Sep 2026)](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) |
| MTC-07 | [Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-07, Oct 2026; relying-party checks in Section 7)](https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/) |
| RFC9162 | [RFC 9162, Certificate Transparency Version 2.0 (Merkle inclusion proofs)](https://www.rfc-editor.org/rfc/rfc9162) |
