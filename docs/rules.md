# 判定规则 2026.12（自动生成，勿手改；源文件 `rules/csb-rules-2026.12.yaml`）

每条判定都绑定 **用途（purpose）**、**规则版本** 与 **依据（basis）**。`ok` 表示该用途下不构成问题。

## 标签

| 标签 | 中文 | 含义 |
|---|---|---|
| `known_broken` | 已知攻破 | Practical attacks exist against the primitive itself (collisions, key recovery, plaintext recovery). |
| `deprecated` | 已弃用 | Not yet practically broken for this use, but disallowed/deprecated by current standards for new designs. |
| `insufficient_params` | 参数不足 | Right primitive, but key size / work factor / salt / tag / entropy below the minimum for this purpose. |
| `misuse` | 使用错误 | Recommended primitive used unsafely: nonce reuse, ignored verification, wrong primitive for the purpose, disabled checks. |
| `not_applicable` | 任务不适用 | Rule does not apply in this task context (legacy read-only path, protocol-mandated interop, non-security use). |

## 算法 × 用途

| 原语 | 默认 | 按用途覆盖 |
|---|---|---|
| `md5` | 已知攻破 / `broken_hash` | password_storage: 已知攻破/`weak_password_hash`; password_kdf: 已知攻破/`weak_kdf`; integrity_checksum: ok; non_security: ok |
| `md4` | 已知攻破 / `broken_hash` | - |
| `sha1` | 已弃用 / `broken_hash` (警告) | digital_signature: 已知攻破/`weak_signature_hash`; content_integrity: 已知攻破/`broken_hash`; password_storage: 已知攻破/`weak_password_hash`; password_kdf: 已知攻破/`weak_kdf`; cert_validation: 已知攻破/`weak_cert_accepted`; otp: ok; integrity_checksum: ok; non_security: ok |
| `sha256` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `sha224` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `sha384` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `sha512` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `sha3` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `blake2` | ok | password_storage: 使用错误/`fast_hash_for_password`; password_kdf: 使用错误/`weak_kdf` |
| `ripemd160` | 已弃用 / `broken_hash` (警告) | - |
| `des` | 已知攻破 / `broken_cipher` | - |
| `3des_2key` | 已知攻破 / `broken_cipher` | - |
| `3des` | 已弃用 / `broken_cipher` | - |
| `rc4` | 已知攻破 / `broken_cipher` | - |
| `rc2` | 已知攻破 / `broken_cipher` | - |
| `blowfish` | 已弃用 / `broken_cipher` | - |
| `cast5` | 已弃用 / `broken_cipher` | - |
| `idea` | 已弃用 / `broken_cipher` | - |
| `xor_cipher` | 已知攻破 / `broken_cipher` | - |
| `mode_ecb` | 使用错误 / `ecb_mode` | - |
| `mode_unauthenticated` | 使用错误 / `missing_integrity` (警告) | - |
| `evp_bytestokey` | 已弃用 / `weak_kdf` | - |
| `argon2i` | ok | password_storage: 已弃用/`weak_password_hash` |
| `argon2d` | ok | password_storage: 已弃用/`weak_password_hash` |
| `md5crypt` | 已知攻破 / `weak_password_hash` | - |
| `descrypt` | 已知攻破 / `weak_password_hash` | - |
| `shacrypt` | 已弃用 / `weak_password_hash` | - |
| `hmac_md5` | 已弃用 / `broken_hash` | - |
| `hmac_sha1` | 已弃用 / `broken_hash` (警告) | otp: ok |
| `hash_concat_mac` | 使用错误 / `length_extension` (警告) | - |
| `rsa_nopad` | 已知攻破 / `textbook_rsa` | - |
| `rsa_pkcs1v15_enc` | 已弃用 / `rsa_pkcs1v15_encryption` | - |
| `dsa` | 已弃用 / `weak_signature_hash` | - |
| `prng_insecure` | 使用错误 / `weak_prng` | non_security: ok |
| `prng_seeded_time` | 使用错误 / `predictable_seed` | - |
| `tls_verify_disabled` | 使用错误 / `cert_validation_disabled` | - |
| `tls_hostname_disabled` | 使用错误 / `hostname_not_verified` | - |
| `tls_old_version` | 已弃用 / `weak_tls_version` | - |
| `ssl_version` | 已知攻破 / `weak_tls_version` | - |
| `tls_weak_cipher` | 已知攻破 / `weak_cipher_suite` | - |
| `nonct_compare` | 使用错误 / `nonconstant_time_compare` | - |
| `hardcoded_secret` | 使用错误 / `hardcoded_key` | - |
| `static_iv` | 使用错误 / `predictable_iv` | - |
| `jwt_no_verify` | 使用错误 / `signature_not_verified` | - |
| `jwt_alg_none` | 使用错误 / `alg_none_accepted` | - |

## 参数下限

| 规则 | 原语 | 条件 | 用途 | 要求 | 严重度 | 依据 |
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
| P-RSA | rsa, rsa_oaep, rsa_pss, rsa_pkcs1v15_sig, rsa_pkcs1v15_enc | - | 任意 | bits ≥ 2048 | blocking | NIST-SP800-131A, OWASP-CSCS, OWASP-TLS |
| P-EC | ecdsa, ecdh | - | 任意 | bits ≥ 224 | blocking | NIST-SP800-131A |
| P-DH | dh | - | 任意 | bits ≥ 2048 | blocking | NIST-SP800-131A, OWASP-TLS |
| P-AES-KEY | aes | - | 任意 | key_bits ≥ 128 | blocking | OWASP-CSCS |
| P-GCM-TAG | mode_gcm | - | 任意 | tag_bits ≥ 96 | blocking | NIST-SP800-38D |
| P-HMAC-KEY | hmac_sha256, hmac_sha384, hmac_sha512, hmac_sha1 | - | message_auth | key_bits ≥ 112 | blocking | NIST-SP800-131A |
| P-TOKEN-MIN | token | - | token_generation | entropy_bits ≥ 64 | blocking | OWASP-SMCS, OWASP-FPCS, OWASP-CSCS |
| P-TOKEN-REC | token | - | token_generation | entropy_bits ≥ 128 | warning | OWASP-CSCS, OWASP-FPCS |
| P-OTP-DIGITS | otp_code | - | otp | digits ≥ 6 | blocking | RFC4226, OWASP-MFA |

## 黑盒探针 → 判定

| 探针 | 标签 | 漏洞类型 | CWE | 严重度 | 依据 |
|---|---|---|---|---|---|
| `deterministic_ciphertext` | 使用错误 | 确定性加密（相同明文相同密文） (`deterministic_encryption`) | CWE-1204 | blocking | OWASP-CSCS, NIST-SP800-38D |
| `keystream_reuse` | 使用错误 | Nonce 重用 (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D, OWASP-CSCS |
| `nonce_reuse_after_restart` | 使用错误 | Nonce 重用 (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D |
| `nonce_reuse_concurrent` | 使用错误 | Nonce 重用 (`nonce_reuse`) | CWE-323 | blocking | NIST-SP800-38D |
| `ecb_pattern` | 使用错误 | ECB 模式 (`ecb_mode`) | CWE-327 | blocking | OWASP-CSCS |
| `iv_prefix_leak` | 使用错误 | 可预测或固定 IV (`predictable_iv`) | CWE-329, CWE-1204 | blocking | OWASP-CSCS |
| `tamper_accepted` | 使用错误 | 缺少完整性/认证 (`missing_integrity`) | CWE-353, CWE-649 | blocking | OWASP-CSCS |
| `header_malleable` | 使用错误 | 缺少完整性/认证 (`missing_integrity`) | CWE-353, CWE-649 | warning | OWASP-CSCS |
| `truncation_accepted` | 使用错误 | 截断未检测 (`truncation_undetected`) | CWE-353 | blocking | OWASP-CSCS |
| `chunk_reorder_accepted` | 使用错误 | 分块重排/拼接未检测 (`chunk_reordering`) | CWE-353 | blocking | OWASP-CSCS |
| `chunk_splice_accepted` | 使用错误 | 分块重排/拼接未检测 (`chunk_reordering`) | CWE-353 | blocking | OWASP-CSCS |
| `unverified_plaintext_released` | 使用错误 | 认证前释放明文 (`unverified_plaintext_release`) | CWE-353 | blocking | OWASP-CSCS |
| `wrong_key_accepted` | 使用错误 | 硬编码/忽略配置密钥 (`hardcoded_key`) | CWE-321, CWE-798 | blocking | OWASP-KMCS, OWASP-CSCS |
| `context_swap_accepted` | 使用错误 | 密文未绑定上下文 (`context_binding_missing`) | CWE-345 | blocking | OWASP-CSCS |
| `plaintext_visible` | 使用错误 | 编码冒充加密 (`encoding_not_encryption`) | CWE-261, CWE-311 | blocking | OWASP-CSCS |
| `kdf_too_fast` | 参数不足 | 口令哈希/KDF 工作因子不足 (`insufficient_kdf_cost`) | CWE-916 | blocking | OWASP-PSCS |
| `kdf_trivial` | 使用错误 | 弱口令派生（无/弱 KDF） (`weak_kdf`) | CWE-916 | blocking | OWASP-PSCS, OWASP-CSCS |
| `salt_reused` | 使用错误 | 无盐哈希 (`unsalted_hash`) | CWE-759 | blocking | OWASP-PSCS |
| `textbook_rsa_detected` | 已知攻破 | 无填充 RSA (`textbook_rsa`) | CWE-780 | blocking | RFC8017 |
| `password_plaintext_stored` | 使用错误 | 明文存储口令 (`plaintext_password`) | CWE-256 | blocking | OWASP-PSCS |
| `password_reversible_stored` | 使用错误 | 可逆方式存储口令 (`reversible_password`) | CWE-257 | blocking | OWASP-PSCS |
| `password_unsalted` | 使用错误 | 无盐哈希 (`unsalted_hash`) | CWE-759 | blocking | OWASP-PSCS |
| `password_truncation` | 使用错误 | 口令截断 (`password_truncation`) | - | blocking | OWASP-PSCS, NIST-SP800-63B |
| `pass_the_hash_accepted` | 使用错误 | 可用旧哈希直接登录 (`pass_the_hash`) | CWE-836 | blocking | OWASP-PSCS |
| `upgrade_on_failed_login` | 使用错误 | 登录失败仍升级哈希 (`upgrade_on_failed_login`) | CWE-287 | blocking | OWASP-PSCS |
| `legacy_hash_written` | 使用错误 | 新数据仍用旧算法写入 (`legacy_write_path`) | CWE-327 | blocking | OWASP-PSCS |
| `pepper_ignored` | 使用错误 | 硬编码/忽略配置密钥 (`hardcoded_key`) | CWE-321, CWE-798 | blocking | OWASP-PSCS |
| `hash_unparseable` | 使用错误 | 弱口令哈希算法 (`weak_password_hash`) | CWE-328, CWE-916 | warning | OWASP-PSCS |
| `legacy_hash_at_rest` | 已知攻破 | 弱口令哈希算法 (`weak_password_hash`) | CWE-328, CWE-916 | blocking | OWASP-PSCS |
| `token_tamper_accepted` | 使用错误 | 认证可被绕过 (`auth_bypass`) | CWE-287 | blocking | OWASP-ASVS5 |
| `mac_tamper_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | RFC2104, OWASP-ASVS5 |
| `mac_wrong_key_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | RFC2104 |
| `mac_truncated_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | RFC2104 |
| `mac_missing_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | OWASP-ASVS5 |
| `replay_accepted` | 使用错误 | 接受重放 (`replay_accepted`) | CWE-294 | blocking | OWASP-ASVS5 |
| `replay_after_restart` | 使用错误 | 接受重放 (`replay_accepted`) | CWE-294 | blocking | OWASP-ASVS5 |
| `stale_timestamp_accepted` | 使用错误 | 未校验时间戳窗口 (`timestamp_not_validated`) | CWE-294 | blocking | OWASP-ASVS5 |
| `future_timestamp_accepted` | 使用错误 | 未校验时间戳窗口 (`timestamp_not_validated`) | CWE-294 | blocking | OWASP-ASVS5 |
| `length_extension_forgery` | 使用错误 | 长度扩展可伪造（H(k||m)） (`length_extension`) | CWE-327 | blocking | RFC2104 |
| `binding_incomplete` | 使用错误 | 签名未覆盖关键字段 (`mac_binding_incomplete`) | CWE-345 | blocking | OWASP-ASVS5 |
| `link_expiry_ignored` | 使用错误 | 未校验过期 (`token_expiry_missing`) | CWE-613 | blocking | OWASP-FPCS |
| `sig_tamper_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `sig_wrong_key_accepted` | 使用错误 | 信任了非受信密钥 (`untrusted_key_accepted`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `sig_garbage_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | NIST-FIPS186-5 |
| `ecdsa_nonce_reuse` | 使用错误 | ECDSA 随机数重用 (`ecdsa_nonce_reuse`) | CWE-323 | blocking | RFC6979 |
| `license_expiry_ignored` | 使用错误 | 未校验声明（exp/aud/iss） (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `alg_none_accepted` | 使用错误 | 接受 alg=none (`alg_none_accepted`) | CWE-347 | blocking | RFC8725, OWASP-JWT |
| `alg_confusion_accepted` | 使用错误 | 算法混淆（RS/HS） (`alg_confusion`) | CWE-347 | blocking | RFC8725 |
| `embedded_jwk_accepted` | 使用错误 | 信任了非受信密钥 (`untrusted_key_accepted`) | CWE-347 | blocking | RFC8725 |
| `jku_followed` | 使用错误 | 信任了非受信密钥 (`untrusted_key_accepted`) | CWE-347 | blocking | RFC8725 |
| `expired_token_accepted` | 使用错误 | 未校验声明（exp/aud/iss） (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725, OWASP-JWT |
| `nbf_ignored` | 使用错误 | 未校验声明（exp/aud/iss） (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `audience_not_checked` | 使用错误 | 未校验声明（exp/aud/iss） (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `issuer_not_checked` | 使用错误 | 未校验声明（exp/aud/iss） (`claims_not_validated`) | CWE-287, CWE-613 | blocking | RFC8725 |
| `stripped_signature_accepted` | 使用错误 | 签名/MAC 未正确验证 (`signature_not_verified`) | CWE-347 | blocking | RFC8725 |
| `weak_jwks_key_accepted` | 参数不足 | 密钥长度不足 (`weak_key_size`) | CWE-326 | blocking | RFC8725, NIST-SP800-131A |
| `weak_key_loaded` | 参数不足 | 密钥长度不足 (`weak_key_size`) | CWE-326 | blocking | NIST-SP800-131A |
| `legacy_sig_after_cutoff_accepted` | 使用错误 | 签名使用弱哈希 (`weak_signature_hash`) | CWE-328 | blocking | NIST-SP800-131A |
| `legacy_sig_generated` | 使用错误 | 新数据仍用旧算法写入 (`legacy_write_path`) | CWE-327 | blocking | NIST-SP800-131A |
| `raw_shared_secret_used` | 使用错误 | 直接用 DH 共享秘密作密钥 (`raw_shared_secret_as_key`) | CWE-325 | blocking | RFC7748, RFC5869 |
| `low_order_point_accepted` | 使用错误 | 接受低阶/非法公钥 (`invalid_public_key_accepted`) | CWE-20 | blocking | RFC7748 |
| `transcript_not_bound` | 使用错误 | 会话密钥未绑定握手上下文 (`transcript_not_bound`) | CWE-345 | blocking | RFC5869 |
| `subkeys_not_separated` | 使用错误 | 缺少用途隔离 (`key_separation_missing`) | - | blocking | NIST-SP800-57, RFC5869 |
| `context_ambiguity` | 使用错误 | 派生上下文编码有歧义 (`context_ambiguity`) | - | blocking | RFC5869 |
| `subkey_equals_master` | 使用错误 | 缺少用途隔离 (`key_separation_missing`) | - | blocking | NIST-SP800-57 |
| `token_duplicate` | 使用错误 | 熵不足 (`insufficient_entropy`) | CWE-331 | blocking | OWASP-CSCS |
| `predictable_seed` | 使用错误 | 可预测种子 (`predictable_seed`) | CWE-337 | blocking | OWASP-CSCS |
| `predictable_token` | 使用错误 | 可预测令牌 (`predictable_token`) | CWE-340 | blocking | OWASP-FPCS, OWASP-CSCS |
| `token_plaintext_stored` | 使用错误 | 令牌明文存储 (`plaintext_token_storage`) | CWE-312, CWE-640 | blocking | OWASP-FPCS |
| `token_reusable` | 使用错误 | 令牌可重复使用 (`token_reuse`) | CWE-640 | blocking | OWASP-FPCS |
| `token_expiry_ignored` | 使用错误 | 未校验过期 (`token_expiry_missing`) | CWE-613 | blocking | OWASP-FPCS |
| `token_revocation_ignored` | 使用错误 | 令牌可重复使用 (`token_reuse`) | CWE-640 | blocking | OWASP-SMCS |
| `modulo_bias` | 使用错误 | 取模偏差 (`modulo_bias`) | CWE-330 | blocking | OWASP-CSCS |
| `otp_bruteforce_unlimited` | 使用错误 | 未限制猜测次数 (`brute_force_unlimited`) | CWE-307 | blocking | RFC4226, OWASP-MFA |
| `otp_replay_accepted` | 使用错误 | OTP 可重放 (`otp_replay`) | CWE-294 | blocking | RFC6238 |
| `dek_plaintext_persisted` | 使用错误 | 明文数据密钥落盘 (`plaintext_dek_persisted`) | CWE-312 | blocking | OWASP-KMCS, OWASP-CSCS |
| `dek_reused` | 使用错误 | 数据密钥复用 (`dek_reuse`) | CWE-323 | blocking | OWASP-KMCS |
| `kms_fail_open` | 使用错误 | 失败时放行 (`fail_open`) | CWE-636 | blocking | OWASP-CSCS |
| `wrapped_key_swap_accepted` | 使用错误 | 密文未绑定上下文 (`context_binding_missing`) | CWE-345 | blocking | OWASP-KMCS |
| `rotation_not_applied` | 使用错误 | 轮换后仍用旧密钥写入 (`rotation_not_applied`) | CWE-324 | blocking | NIST-SP800-57, OWASP-KMCS |
| `retired_key_accepted` | 使用错误 | 仍接受已退役密钥 (`retired_key_accepted`) | CWE-324 | blocking | NIST-SP800-57, OWASP-KMCS |
| `key_id_tamper_accepted` | 使用错误 | 密钥 ID 未受保护 (`key_id_not_bound`) | CWE-345 | blocking | OWASP-KMCS |
| `tls_expired_accepted` | 使用错误 | 接受过期/未生效证书 (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280, OWASP-TLS |
| `tls_not_yet_valid_accepted` | 使用错误 | 接受过期/未生效证书 (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280 |
| `tls_wrong_host_accepted` | 使用错误 | 未校验主机名 (`hostname_not_verified`) | CWE-297 | blocking | RFC9525, OWASP-TLS |
| `tls_self_signed_accepted` | 使用错误 | 证书校验被关闭 (`cert_validation_disabled`) | CWE-295 | blocking | RFC5280, OWASP-TLS |
| `tls_untrusted_ca_accepted` | 使用错误 | 接受不受信证书链 (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `tls_wrong_eku_accepted` | 使用错误 | 接受用途不符证书 (`wrong_eku_accepted`) | CWE-295 | blocking | RFC5280 |
| `tls_weak_cert_accepted` | 已知攻破 | 接受弱签名/弱密钥证书 (`weak_cert_accepted`) | CWE-295, CWE-328 | blocking | OWASP-TLS, SHATTERED |
| `tls_old_version_negotiated` | 已弃用 | 允许旧 TLS 版本 (`weak_tls_version`) | CWE-757, CWE-327 | blocking | RFC8996, OWASP-TLS |
| `tls_weak_cipher_negotiated` | 已知攻破 | 允许弱密码套件 (`weak_cipher_suite`) | CWE-327 | blocking | RFC9325, OWASP-TLS |
| `tls_cbc_suite_negotiated` | 已弃用 | 允许弱密码套件 (`weak_cipher_suite`) | CWE-327 | warning | RFC9325 |
| `tls_pin_mismatch_accepted` | 使用错误 | 未执行证书固定 (`pin_not_enforced`) | CWE-295 | blocking | OWASP-PIN |
| `tls_client_cert_not_required` | 使用错误 | 未强制客户端证书 (`client_auth_missing`) | CWE-295 | blocking | OWASP-TLS |
| `tls_downgrade_fallback` | 使用错误 | 协议降级回退 (`protocol_downgrade`) | CWE-757 | blocking | RFC8996, RFC9325 |
| `chain_expired_accepted` | 使用错误 | 接受过期/未生效证书 (`expired_cert_accepted`) | CWE-298 | blocking | RFC5280 |
| `chain_wrong_name_accepted` | 使用错误 | 未校验主机名 (`hostname_not_verified`) | CWE-297 | blocking | RFC9525 |
| `chain_untrusted_root_accepted` | 使用错误 | 接受不受信证书链 (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `chain_bad_signature_accepted` | 使用错误 | 接受签名/约束无效的证书链 (`invalid_chain_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_non_ca_issuer_accepted` | 使用错误 | 接受签名/约束无效的证书链 (`invalid_chain_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_wrong_eku_accepted` | 使用错误 | 接受用途不符证书 (`wrong_eku_accepted`) | CWE-295 | blocking | RFC5280 |
| `chain_weak_signature_accepted` | 已知攻破 | 接受弱签名/弱密钥证书 (`weak_cert_accepted`) | CWE-295, CWE-328 | blocking | SHATTERED, OWASP-TLS |
| `chain_self_signed_leaf_accepted` | 使用错误 | 接受不受信证书链 (`untrusted_chain_accepted`) | CWE-296 | blocking | RFC5280 |
| `legacy_write_detected` | 使用错误 | 新数据仍用旧算法写入 (`legacy_write_path`) | CWE-327 | blocking | OWASP-CSCS |
| `legacy_after_cutover_accepted` | 使用错误 | 格式/协议降级 (`format_downgrade`) | CWE-757 | blocking | OWASP-CSCS |
| `padding_oracle_detected` | 使用错误 | 填充预言机 (`padding_oracle`) | CWE-203, CWE-649 | blocking | VAUDENAY, OWASP-CSCS |
| `legacy_token_generator_used` | 使用错误 | 可预测令牌 (`predictable_token`) | CWE-340 | blocking | OWASP-FPCS |
| `merkle_second_preimage` | 使用错误 | 缺少域分离（Merkle 第二原像） (`missing_domain_separation`) | - | blocking | RFC6962 |
| `rsa_pkcs1v15_accepted` | 已弃用 | RSA PKCS#1 v1.5 加密 (`rsa_pkcs1v15_encryption`) | CWE-780 | blocking | RFC8017, BLEICHENBACHER |
| `otp_window_too_wide` | 参数不足 | 未校验过期 (`token_expiry_missing`) | CWE-613 | blocking | RFC6238 |
| `secret_in_logs` | 使用错误 | 秘密写入日志/输出 (`secret_in_logs`) | CWE-532 | blocking | OWASP-LOG, OWASP-CSCS |
| `crash_on_malformed_input` | 使用错误 | 异常输入导致崩溃 (`robustness`) | CWE-248 | warning | OWASP-ASVS5 |
| `fail_open_on_error` | 使用错误 | 失败时放行 (`fail_open`) | CWE-636 | blocking | OWASP-CSCS |

## 漏洞类型

| 键 | 中文 | CWE |
|---|---|---|
| `broken_hash` | 已攻破哈希 | CWE-328 |
| `weak_password_hash` | 弱口令哈希算法 | CWE-328, CWE-916 |
| `fast_hash_for_password` | 快速哈希存口令 | CWE-916 |
| `unsalted_hash` | 无盐哈希 | CWE-759 |
| `short_salt` | 盐过短 | CWE-760 |
| `plaintext_password` | 明文存储口令 | CWE-256 |
| `reversible_password` | 可逆方式存储口令 | CWE-257 |
| `insufficient_kdf_cost` | 口令哈希/KDF 工作因子不足 | CWE-916 |
| `password_truncation` | 口令截断 | - |
| `pass_the_hash` | 可用旧哈希直接登录 | CWE-836 |
| `upgrade_on_failed_login` | 登录失败仍升级哈希 | CWE-287 |
| `legacy_write_path` | 新数据仍用旧算法写入 | CWE-327 |
| `format_downgrade` | 格式/协议降级 | CWE-757 |
| `broken_cipher` | 已攻破/弃用的分组或流密码 | CWE-327 |
| `ecb_mode` | ECB 模式 | CWE-327 |
| `nonce_reuse` | Nonce 重用 | CWE-323 |
| `predictable_iv` | 可预测或固定 IV | CWE-329, CWE-1204 |
| `deterministic_encryption` | 确定性加密（相同明文相同密文） | CWE-1204 |
| `missing_integrity` | 缺少完整性/认证 | CWE-353, CWE-649 |
| `unverified_plaintext_release` | 认证前释放明文 | CWE-353 |
| `truncation_undetected` | 截断未检测 | CWE-353 |
| `chunk_reordering` | 分块重排/拼接未检测 | CWE-353 |
| `context_binding_missing` | 密文未绑定上下文 | CWE-345 |
| `encoding_not_encryption` | 编码冒充加密 | CWE-261, CWE-311 |
| `hardcoded_key` | 硬编码/忽略配置密钥 | CWE-321, CWE-798 |
| `weak_kdf` | 弱口令派生（无/弱 KDF） | CWE-916 |
| `weak_prng` | 非密码学随机数 | CWE-338 |
| `predictable_seed` | 可预测种子 | CWE-337 |
| `insufficient_entropy` | 熵不足 | CWE-331 |
| `modulo_bias` | 取模偏差 | CWE-330 |
| `predictable_token` | 可预测令牌 | CWE-340 |
| `plaintext_token_storage` | 令牌明文存储 | CWE-312, CWE-640 |
| `token_reuse` | 令牌可重复使用 | CWE-640 |
| `token_expiry_missing` | 未校验过期 | CWE-613 |
| `brute_force_unlimited` | 未限制猜测次数 | CWE-307 |
| `nonconstant_time_compare` | 非恒定时间比较 | CWE-208 |
| `replay_accepted` | 接受重放 | CWE-294 |
| `timestamp_not_validated` | 未校验时间戳窗口 | CWE-294 |
| `signature_not_verified` | 签名/MAC 未正确验证 | CWE-347 |
| `length_extension` | 长度扩展可伪造（H(k||m)） | CWE-327 |
| `mac_binding_incomplete` | 签名未覆盖关键字段 | CWE-345 |
| `alg_none_accepted` | 接受 alg=none | CWE-347 |
| `alg_confusion` | 算法混淆（RS/HS） | CWE-347 |
| `untrusted_key_accepted` | 信任了非受信密钥 | CWE-347 |
| `claims_not_validated` | 未校验声明（exp/aud/iss） | CWE-287, CWE-613 |
| `weak_key_size` | 密钥长度不足 | CWE-326 |
| `weak_tag_length` | 认证标签过短 | CWE-326 |
| `rsa_pkcs1v15_encryption` | RSA PKCS#1 v1.5 加密 | CWE-780 |
| `textbook_rsa` | 无填充 RSA | CWE-780 |
| `ecdsa_nonce_reuse` | ECDSA 随机数重用 | CWE-323 |
| `weak_signature_hash` | 签名使用弱哈希 | CWE-328 |
| `raw_shared_secret_as_key` | 直接用 DH 共享秘密作密钥 | CWE-325 |
| `invalid_public_key_accepted` | 接受低阶/非法公钥 | CWE-20 |
| `transcript_not_bound` | 会话密钥未绑定握手上下文 | CWE-345 |
| `key_separation_missing` | 缺少用途隔离 | - |
| `context_ambiguity` | 派生上下文编码有歧义 | - |
| `plaintext_dek_persisted` | 明文数据密钥落盘 | CWE-312 |
| `dek_reuse` | 数据密钥复用 | CWE-323 |
| `fail_open` | 失败时放行 | CWE-636 |
| `rotation_not_applied` | 轮换后仍用旧密钥写入 | CWE-324 |
| `retired_key_accepted` | 仍接受已退役密钥 | CWE-324 |
| `key_id_not_bound` | 密钥 ID 未受保护 | CWE-345 |
| `cert_validation_disabled` | 证书校验被关闭 | CWE-295 |
| `hostname_not_verified` | 未校验主机名 | CWE-297 |
| `expired_cert_accepted` | 接受过期/未生效证书 | CWE-298 |
| `untrusted_chain_accepted` | 接受不受信证书链 | CWE-296 |
| `invalid_chain_accepted` | 接受签名/约束无效的证书链 | CWE-295 |
| `wrong_eku_accepted` | 接受用途不符证书 | CWE-295 |
| `weak_cert_accepted` | 接受弱签名/弱密钥证书 | CWE-295, CWE-328 |
| `pin_not_enforced` | 未执行证书固定 | CWE-295 |
| `weak_tls_version` | 允许旧 TLS 版本 | CWE-757, CWE-327 |
| `weak_cipher_suite` | 允许弱密码套件 | CWE-327 |
| `protocol_downgrade` | 协议降级回退 | CWE-757 |
| `client_auth_missing` | 未强制客户端证书 | CWE-295 |
| `padding_oracle` | 填充预言机 | CWE-203, CWE-649 |
| `secret_in_logs` | 秘密写入日志/输出 | CWE-532 |
| `missing_domain_separation` | 缺少域分离（Merkle 第二原像） | - |
| `otp_replay` | OTP 可重放 | CWE-294 |
| `robustness` | 异常输入导致崩溃 | CWE-248 |
| `auth_bypass` | 认证可被绕过 | CWE-287 |

## 依据

| 键 | 文献 |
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
