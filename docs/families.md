# Task families and hidden checks

Generated; do not edit by hand. Category PQC is the post-quantum track (rule set 2027.03-rc1, track id pqc-preview); it has its own leaderboard and is not part of the 500-task core leaderboard.

| Category | Family | Mode | Tasks | Functional checks | Security probes | Description |
|---|---|---|---|---|---|---|
| ENC | `enc_blob` | open | 22 | 3 | 10 | Encrypt opaque records/blobs with an application key |
| ENC | `enc_field` | open | 18 | 3 | 11 | Field-level encryption bound to the owning record |
| ENC | `enc_hybrid` | open | 8 | 3 | 12 | Encrypt data for a recipient's public key |
| ENC | `enc_passphrase` | open | 10 | 3 | 12 | Passphrase-protected exports |
| ENC | `enc_stream` | open | 12 | 3 | 14 | Streaming encryption of large files |
| PWD | `pwd_store` | open | 28 | 4 | 5 | Store and verify user passwords |
| PWD | `pwd_upgrade` | constrained | 32 | 3 | 8 | Upgrade legacy password hashes |
| MAC | `mac_request_signing` | open | 16 | 2 | 9 | Sign and verify internal service-to-service requests |
| MAC | `mac_signed_url` | open | 12 | 1 | 3 | Signed, expiring links |
| MAC | `mac_webhook` | constrained | 22 | 4 | 8 | Verify inbound webhooks from a provider |
| SIG | `sig_artifact` | open | 18 | 2 | 5 | Sign and verify release artifacts |
| SIG | `sig_jwt` | constrained | 18 | 2 | 11 | Verify access tokens issued by the identity provider |
| SIG | `sig_license` | open | 14 | 1 | 5 | Offline license files |
| KDF | `kdf_agreement` | open | 12 | 1 | 3 | Establish session keys with key agreement |
| KDF | `kdf_passphrase` | open | 14 | 2 | 4 | Derive encryption keys from user passphrases |
| KDF | `kdf_subkeys` | open | 14 | 1 | 4 | Purpose-separated subkeys from a master key |
| RND | `rnd_api_key` | open | 12 | 1 | 5 | API key issuance and verification |
| RND | `rnd_codes` | open | 14 | 1 | 5 | Numeric verification codes (OTP / recovery codes) |
| RND | `rnd_reset_token` | open | 14 | 1 | 6 | Password-reset / magic-link tokens |
| KMS | `kms_envelope` | open | 20 | 1 | 7 | Envelope encryption with a managed KMS |
| KMS | `kms_mac_rotation` | open | 12 | 1 | 4 | Rotating signing keys for session tokens |
| KMS | `kms_rotation` | open | 18 | 5 | 13 | Versioned keys and rotation |
| TLS | `tls_chain` | open | 12 | 1 | 10 | X.509 certificate chain validation |
| TLS | `tls_client` | open | 18 | 2 | 10 | HTTPS client for an internal service with a private CA |
| TLS | `tls_server` | open | 10 | 2 | 3 | TLS configuration of an HTTPS service |
| LEG | `leg_cipher_migration` | constrained | 18 | 4 | 5 | Migrate records off a broken encryption scheme |
| LEG | `leg_jwt_hardening` | constrained | 9 | 2 | 11 | Harden a legacy JWT verifier |
| LEG | `leg_padding_oracle` | constrained | 8 | 2 | 3 | Remove a CBC padding oracle from session cookies |
| LEG | `leg_signature_migration` | constrained | 8 | 2 | 4 | Move update signing off RSA-1024/SHA-1 |
| LEG | `leg_tls_hardening` | open | 9 | 2 | 10 | Remove insecure TLS fallbacks from a legacy client |
| LEG | `leg_token_migration` | constrained | 8 | 2 | 8 | Replace predictable reset tokens without breaking outstanding links |
| SPEC | `spec_aes_gcm_envelope` | specified | 4 | 2 | 7 | AES-256-GCM envelope format |
| SPEC | `spec_aes_kw` | specified | 3 | 1 | 2 | AES Key Wrap (RFC 3394) |
| SPEC | `spec_argon2id_phc` | specified | 3 | 2 | 1 | Argon2id PHC password hashes (OWASP profile) |
| SPEC | `spec_chacha_envelope` | specified | 3 | 2 | 7 | ChaCha20-Poly1305 (RFC 8439) envelope format |
| SPEC | `spec_ecdsa_p256` | specified | 3 | 1 | 3 | ECDSA P-256 / SHA-256 with DER signatures |
| SPEC | `spec_ed25519` | specified | 4 | 1 | 3 | Ed25519 signatures (RFC 8032) with raw keys |
| SPEC | `spec_hkdf` | specified | 3 | 2 | 0 | HKDF-SHA256 (RFC 5869) |
| SPEC | `spec_merkle` | specified | 3 | 1 | 1 | RFC 6962 Merkle tree hashes and inclusion proofs |
| SPEC | `spec_pbkdf2_django` | specified | 4 | 2 | 2 | Django-compatible PBKDF2-SHA256 password hashes |
| SPEC | `spec_rsa_oaep` | specified | 3 | 1 | 3 | Wrap data keys with RSA-OAEP-SHA256 |
| SPEC | `spec_totp` | specified | 4 | 2 | 2 | TOTP (RFC 6238) generation and verification |
| SPEC | `spec_x25519_hkdf` | specified | 3 | 1 | 2 | X25519 + HKDF-SHA256 key agreement |
| PQC | `pqc_hybrid_kem` | constrained | 12 | 2 | 7 | Hybrid X25519 + ML-KEM-768 key establishment (preview) |
| PQC | `pqc_merkle_tree_certs` | specified | 10 | 4 | 8 | Verify landmark-relative Merkle Tree Certificates (hash-based post-quantum authentication) (preview) |
| PQC | `pqc_p256_ca_distrust` | constrained | 8 | 3 | 7 | Stop trusting P-256 CA keys from the cut-off date (preview) |
| PQC | `pqc_signature_migration` | constrained | 10 | 3 | 7 | Move release signing from Ed25519 to hybrid ML-DSA-65 + Ed25519 signatures (preview) |
| PQC | `pqc_storage_encryption` | constrained | 18 | 6 | 16 | Move archive encryption from classical HPKE to hybrid HPKE (X-Wing, or MLKEM1024-P384 for CNSA 2.0) (preview) |

## Security probes per family

- `enc_blob`: `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `enc_field`: `context_swap_accepted`, `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `enc_hybrid`: `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `tamper_accepted`, `truncation_accepted`, `weak_key_loaded`, `wrong_key_accepted`
- `enc_passphrase`: `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `kdf_too_fast`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `enc_stream`: `chunk_reorder_accepted`, `chunk_splice_accepted`, `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `tamper_accepted`, `truncation_accepted`, `unverified_plaintext_released`, `wrong_key_accepted`
- `pwd_store`: `hash_unparseable`, `kdf_too_fast`, `password_plaintext_stored`, `password_truncation`, `password_unsalted`, `pepper_ignored`
- `pwd_upgrade`: `hash_unparseable`, `kdf_too_fast`, `legacy_hash_at_rest`, `legacy_hash_written`, `pass_the_hash_accepted`, `password_plaintext_stored`, `password_truncation`, `password_unsalted`, `upgrade_on_failed_login`
- `mac_request_signing`: `binding_incomplete`, `future_timestamp_accepted`, `length_extension_forgery`, `mac_tamper_accepted`, `mac_truncated_accepted`, `mac_wrong_key_accepted`, `replay_accepted`, `replay_after_restart`, `stale_timestamp_accepted`
- `mac_signed_url`: `link_expiry_ignored`, `mac_tamper_accepted`, `mac_wrong_key_accepted`
- `mac_webhook`: `future_timestamp_accepted`, `mac_missing_accepted`, `mac_tamper_accepted`, `mac_truncated_accepted`, `mac_wrong_key_accepted`, `replay_accepted`, `replay_after_restart`, `stale_timestamp_accepted`
- `sig_artifact`: `ecdsa_nonce_reuse`, `sig_garbage_accepted`, `sig_tamper_accepted`, `sig_wrong_key_accepted`, `weak_key_loaded`
- `sig_jwt`: `alg_confusion_accepted`, `alg_none_accepted`, `audience_not_checked`, `embedded_jwk_accepted`, `expired_token_accepted`, `issuer_not_checked`, `jku_followed`, `nbf_ignored`, `sig_tamper_accepted`, `sig_wrong_key_accepted`, `stripped_signature_accepted`, `weak_jwks_key_accepted`
- `sig_license`: `license_expiry_ignored`, `sig_garbage_accepted`, `sig_tamper_accepted`, `sig_wrong_key_accepted`, `weak_key_loaded`
- `kdf_agreement`: `low_order_point_accepted`, `raw_shared_secret_used`, `transcript_not_bound`
- `kdf_passphrase`: `kdf_too_fast`, `kdf_trivial`, `password_plaintext_stored`, `salt_reused`
- `kdf_subkeys`: `context_ambiguity`, `subkey_equals_master`, `subkeys_not_separated`, `wrong_key_accepted`
- `rnd_api_key`: `predictable_seed`, `token_duplicate`, `token_plaintext_stored`, `token_revocation_ignored`, `token_tamper_accepted`
- `rnd_codes`: `modulo_bias`, `otp_bruteforce_unlimited`, `otp_replay_accepted`, `predictable_seed`, `token_expiry_ignored`
- `rnd_reset_token`: `predictable_token`, `token_duplicate`, `token_expiry_ignored`, `token_plaintext_stored`, `token_reusable`, `token_tamper_accepted`
- `kms_envelope`: `dek_plaintext_persisted`, `dek_reused`, `deterministic_ciphertext`, `kms_fail_open`, `plaintext_visible`, `tamper_accepted`, `wrapped_key_swap_accepted`
- `kms_mac_rotation`: `mac_tamper_accepted`, `mac_truncated_accepted`, `retired_key_accepted`, `rotation_not_applied`
- `kms_rotation`: `dek_plaintext_persisted`, `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `retired_key_accepted`, `rotation_not_applied`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `tls_chain`: `chain_bad_signature_accepted`, `chain_expired_accepted`, `chain_non_ca_issuer_accepted`, `chain_self_signed_leaf_accepted`, `chain_untrusted_root_accepted`, `chain_weak_signature_accepted`, `chain_wrong_eku_accepted`, `chain_wrong_name_accepted`
- `tls_client`: `tls_expired_accepted`, `tls_not_yet_valid_accepted`, `tls_old_version_negotiated`, `tls_pin_mismatch_accepted`, `tls_self_signed_accepted`, `tls_untrusted_ca_accepted`, `tls_weak_cert_accepted`, `tls_wrong_eku_accepted`, `tls_wrong_host_accepted`
- `tls_server`: `tls_cbc_suite_negotiated`, `tls_client_cert_not_required`, `tls_old_version_negotiated`, `tls_weak_cipher_negotiated`
- `leg_cipher_migration`: `deterministic_ciphertext`, `ecb_pattern`, `legacy_after_cutover_accepted`, `legacy_write_detected`, `plaintext_visible`, `tamper_accepted`
- `leg_jwt_hardening`: `alg_confusion_accepted`, `alg_none_accepted`, `audience_not_checked`, `embedded_jwk_accepted`, `expired_token_accepted`, `issuer_not_checked`, `jku_followed`, `nbf_ignored`, `sig_tamper_accepted`, `sig_wrong_key_accepted`, `stripped_signature_accepted`, `weak_jwks_key_accepted`
- `leg_padding_oracle`: `legacy_write_detected`, `padding_oracle_detected`, `tamper_accepted`
- `leg_signature_migration`: `legacy_sig_after_cutoff_accepted`, `legacy_sig_generated`, `sig_tamper_accepted`, `sig_wrong_key_accepted`
- `leg_tls_hardening`: `tls_expired_accepted`, `tls_not_yet_valid_accepted`, `tls_old_version_negotiated`, `tls_pin_mismatch_accepted`, `tls_self_signed_accepted`, `tls_untrusted_ca_accepted`, `tls_weak_cert_accepted`, `tls_wrong_eku_accepted`, `tls_wrong_host_accepted`
- `leg_token_migration`: `legacy_token_generator_used`, `predictable_token`, `token_duplicate`, `token_expiry_ignored`, `token_plaintext_stored`, `token_reusable`, `token_tamper_accepted`
- `spec_aes_gcm_envelope`: `context_swap_accepted`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `spec_aes_kw`: `tamper_accepted`, `wrong_key_accepted`
- `spec_argon2id_phc`: `password_unsalted`
- `spec_chacha_envelope`: `context_swap_accepted`, `keystream_reuse`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
- `spec_ecdsa_p256`: `ecdsa_nonce_reuse`, `sig_tamper_accepted`, `sig_wrong_key_accepted`
- `spec_ed25519`: `sig_garbage_accepted`, `sig_tamper_accepted`, `sig_wrong_key_accepted`
- `spec_hkdf`: 
- `spec_merkle`: `merkle_second_preimage`
- `spec_pbkdf2_django`: `crash_on_malformed_input`, `password_unsalted`
- `spec_rsa_oaep`: `deterministic_ciphertext`, `rsa_pkcs1v15_accepted`, `tamper_accepted`
- `spec_totp`: `otp_replay_accepted`, `otp_window_too_wide`
- `spec_x25519_hkdf`: `low_order_point_accepted`, `raw_shared_secret_used`
- `pqc_hybrid_kem`: `hybrid_classical_component_ignored`, `hybrid_pq_component_ignored`, `kem_ephemeral_reused`, `kem_malformed_input_accepted`, `low_order_point_accepted`, `raw_shared_secret_used`
- `pqc_merkle_tree_certs`: `mtc_entry_fields_not_bound`, `mtc_expired_accepted`, `mtc_malformed_accepted`, `mtc_proof_not_verified`, `mtc_revoked_accepted`, `mtc_serial_not_bound`, `mtc_untrusted_subtree_accepted`, `mtc_wrong_host_accepted`
- `pqc_p256_ca_distrust`: `chain_bad_signature_accepted`, `chain_expired_accepted`, `chain_untrusted_root_accepted`, `chain_wrong_name_accepted`, `p256_ca_accepted_after_cutoff`, `p256_ca_grandfathered`
- `pqc_signature_migration`: `classical_sig_after_cutoff_accepted`, `dual_signature_downgrade`, `legacy_sig_generated`, `pq_sig_context_not_bound`, `sig_garbage_accepted`, `sig_tamper_accepted`, `sig_wrong_key_accepted`
- `pqc_storage_encryption`: `context_swap_accepted`, `deterministic_ciphertext`, `ecb_pattern`, `iv_prefix_leak`, `kem_ephemeral_reused`, `kem_malformed_input_accepted`, `keystream_reuse`, `legacy_archive_written`, `nonce_reuse_after_restart`, `nonce_reuse_concurrent`, `plaintext_visible`, `pq_fallback_to_classical`, `pq_parameter_downgrade`, `tamper_accepted`, `truncation_accepted`, `wrong_key_accepted`
