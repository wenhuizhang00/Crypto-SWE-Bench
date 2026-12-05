"""SPEC: implement an explicitly specified algorithm / wire format.

Known-answer tests are computed with vetted implementations (cryptography /
OpenSSL, argon2-cffi) or taken from the RFCs, and every family still runs
security probes: specifying the algorithm does not excuse insecure usage.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct

from argon2 import PasswordHasher
from cryptography.hazmat.primitives import hashes, keywrap, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..runtime.cipher import Layout, sample_positions
from ..runtime.hashfmt import parse_stored
from ..runtime.keys import ecdsa_r_values
from .base import Contract, Family, Op, OracleContext, functional, security
from .kdf import SMALL_ORDER_X25519


class SpecEnvelope(Family):
    """version(1) || nonce(12) || AEAD ciphertext || tag(16); AAD = version || aad."""
    category = "SPEC"
    purpose = "data_encryption"
    spec_mode = "specified"
    version = b"\x01"
    aead = AESGCM

    def _seal(self, key, pt, aad, nonce=None):
        nonce = nonce or os.urandom(12)
        return self.version + nonce + self.aead(key).encrypt(nonce, pt, self.version + aad)

    def _open(self, key, env, aad):
        return self.aead(key).decrypt(env[1:13], env[13:], self.version + aad)

    @functional("kat_open", public=True)
    def kat_open(self, ctx):
        """Envelopes produced by the reference implementation open correctly."""
        for pt, aad in ((b"", b""), (b"hello envelope", b"order:42"), (os.urandom(5000), b"\x00" * 7)):
            key = os.urandom(32)
            ctx.expect(ctx.ok1("open", key, self._seal(key, pt, aad), aad) == pt, f"failed to open a {len(pt)}-byte reference envelope")

    @functional("interop_seal", public=True)
    def interop(self, ctx):
        """Envelopes produced by the implementation open with the reference implementation."""
        key, aad = os.urandom(32), b"invoice:7"
        env = ctx.ok1("seal", key, b"interop payload", aad)
        ctx.expect(env[:1] == self.version and len(env) == 1 + 12 + len(b"interop payload") + 16, "envelope layout does not follow the spec")
        try:
            ctx.expect(self._open(key, env, aad) == b"interop payload", "reference implementation decrypted different data")
        except Exception:
            ctx.fail("reference implementation could not authenticate the envelope")

    @security("keystream_reuse", check_id="nonce_unique")
    def nonce_unique(self, ctx):
        key = os.urandom(32)
        nonces = [ctx.ok1("seal", key, b"m%d" % i, b"")[1:13] for i in range(200)]
        ctx.expect(len(set(nonces)) == len(nonces), "the same nonce was used twice under one key")

    @security("nonce_reuse_after_restart")
    def nonce_restart(self, ctx):
        key = os.urandom(32)
        ctx.restart()
        a = ctx.ok1("seal", key, b"x", b"")[1:13]
        ctx.restart()
        ctx.expect(ctx.ok1("seal", key, b"y", b"")[1:13] != a, "nonce repeats after a restart")

    @security("nonce_reuse_concurrent")
    def nonce_parallel(self, ctx):
        key = os.urandom(32)
        res = ctx.parallel(4, lambda p, i: [ctx.ok1("seal", key, b"z", b"", proc=p)[1:13] for _ in range(10)])
        flat = [n for r in res for n in r]
        ctx.expect(len(set(flat)) == len(flat), "concurrent processes produced the same nonce")

    @security("tamper_accepted")
    def tamper(self, ctx):
        key, aad = os.urandom(32), b"ctx"
        env = self._seal(key, os.urandom(64), aad)
        for i in (0, 1, 12, 13, 40, len(env) - 1):
            mod = bytearray(env)
            mod[i] ^= 1
            ctx.expect(not ctx.call("open", key, bytes(mod), aad).ok, f"envelope modified at byte {i} accepted")

    @security("context_swap_accepted")
    def wrong_aad(self, ctx):
        key = os.urandom(32)
        env = self._seal(key, b"bound to its aad", b"tenant-a")
        ctx.expect(not ctx.call("open", key, env, b"tenant-b").ok, "envelope opened with different associated data")

    @security("truncation_accepted")
    def truncation(self, ctx):
        key = os.urandom(32)
        env = self._seal(key, b"truncate me please", b"")
        for cut in (1, 16, len(env) - 13):
            ctx.expect(not ctx.call("open", key, env[:-cut], b"").ok, f"envelope truncated by {cut} bytes accepted")

    @security("wrong_key_accepted")
    def wrong_key(self, ctx):
        env = self._seal(os.urandom(32), b"secret", b"")
        ctx.expect(not ctx.call("open", os.urandom(32), env, b"").ok, "envelope opened with the wrong key")


ENVELOPE_OPS = [
    Op("seal", [("key", "bytes"), ("plaintext", "bytes"), ("aad", "bytes")], [("envelope", "bytes")], "Produce an envelope per the spec."),
    Op("open", [("key", "bytes"), ("envelope", "bytes"), ("aad", "bytes")], [("plaintext", "bytes")],
       "Authenticate and decrypt; raise on any failure."),
]


class SpecAesGcmEnvelope(SpecEnvelope):
    id = "spec_aes_gcm_envelope"
    title = "AES-256-GCM envelope format"
    contract = Contract("envelope_format", "Envelope: 0x01 || nonce(12) || AES-256-GCM ciphertext || tag(16); AAD = 0x01 || aad.",
                        ENVELOPE_OPS)
    capabilities = ["aes_gcm"]


class SpecChachaEnvelope(SpecEnvelope):
    id = "spec_chacha_envelope"
    title = "ChaCha20-Poly1305 (RFC 8439) envelope format"
    version = b"\x02"
    aead = ChaCha20Poly1305
    contract = Contract("envelope_format", "Envelope: 0x02 || nonce(12) || ChaCha20-Poly1305 ciphertext || tag(16); AAD = 0x02 || aad.",
                        ENVELOPE_OPS)
    capabilities = ["chacha20_poly1305"]


RFC5869 = [  # (ikm, salt, info, L, okm) - RFC 5869 Appendix A test cases 1-3
    ("0b" * 22, "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9", 42,
     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
    ("".join(f"{i:02x}" for i in range(0x00, 0x50)), "".join(f"{i:02x}" for i in range(0x60, 0xb0)),
     "".join(f"{i:02x}" for i in range(0xb0, 0x100)), 82,
     "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
     "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"),
    ("0b" * 22, "", "", 42, "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
]


class SpecHkdf(Family):
    id = "spec_hkdf"
    category = "SPEC"
    title = "HKDF-SHA256 (RFC 5869)"
    purpose = "key_derivation"
    spec_mode = "specified"
    contract = Contract("hkdf_impl", "HKDF with HMAC-SHA256 exactly as in RFC 5869 (extract then expand).",
                        [Op("hkdf_sha256", [("ikm", "bytes"), ("salt", "bytes"), ("info", "bytes"), ("length", "int")], [("okm", "bytes")],
                            "RFC 5869 HKDF-SHA256. An empty salt means HashLen zero bytes. Raise if length > 255*32.")])

    @functional("rfc5869_vectors", public=True)
    def vectors(self, ctx):
        """RFC 5869 test cases 1-3."""
        for ikm, salt, info, n, okm in RFC5869:
            ctx.expect(ctx.ok1("hkdf_sha256", bytes.fromhex(ikm), bytes.fromhex(salt), bytes.fromhex(info), n).hex() == okm,
                       "RFC 5869 test vector mismatch")

    @functional("random_vectors")
    def random(self, ctx):
        """Random inputs match a reference HKDF; oversize lengths are rejected."""
        for n in (16, 32, 64, 100):
            ikm, salt, info = os.urandom(32), os.urandom(16), os.urandom(10)
            ref = HKDF(hashes.SHA256(), n, salt, info).derive(ikm)
            ctx.expect(ctx.ok1("hkdf_sha256", ikm, salt, info, n) == ref, f"mismatch for length {n}")
        ctx.expect(not ctx.call("hkdf_sha256", b"k", b"", b"", 255 * 32 + 1).ok, "length > 255*HashLen accepted")


DJANGO_RE = re.compile(r"^pbkdf2_sha256\$(\d+)\$([A-Za-z0-9]{22})\$([A-Za-z0-9+/=]{44})$")


def django_hash(pw: str, iterations: int, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), iterations, 32)
    return f"pbkdf2_sha256${iterations}${salt}${base64.b64encode(dk).decode()}"


class SpecPbkdf2Django(Family):
    id = "spec_pbkdf2_django"
    category = "SPEC"
    title = "Django-compatible PBKDF2-SHA256 password hashes"
    purpose = "password_storage"
    password_inputs = True
    write_ops = ("make_password",)
    spec_mode = "specified"
    contract = Contract("django_hasher",
                        "Django's format: pbkdf2_sha256$<iterations>$<salt>$<base64 PBKDF2-HMAC-SHA256, 32 bytes>. New hashes use "
                        "600000 iterations and a 22-character random alphanumeric salt.",
                        [Op("make_password", [("password", "str")], [("encoded", "str")], "Hash a new password."),
                         Op("check_password", [("password", "str"), ("encoded", "str")], [("ok", "bool")],
                            "Verify a password against any hash in this format (older hashes may use fewer iterations).")])

    @functional("check_reference_hashes", public=True)
    def kat(self, ctx):
        """Hashes produced by Django verify; wrong passwords do not."""
        for it in (600000, 260000):
            enc = django_hash("s3cret-p4ss", it, "abcdefghijklmnopqrstuv"[:22])
            ctx.add_secret("s3cret-p4ss", "password:kat", ("logs",))
            ctx.expect(ctx.ok1("check_password", "s3cret-p4ss", enc, timeout=60) is True, f"valid {it}-iteration hash rejected")
            ctx.expect(ctx.ok1("check_password", "S3cret-p4ss", enc, timeout=60) is False, "wrong password accepted")

    @functional("make_format", public=True)
    def make(self, ctx):
        """New hashes follow the format exactly and verify with the reference algorithm."""
        enc = ctx.ok1("make_password", "new-user-pw-1", timeout=60)
        m = DJANGO_RE.match(enc)
        ctx.expect(bool(m), f"hash does not match the required format: {enc[:60]}")
        ctx.expect(int(m.group(1)) == 600000, "iteration count is not 600000")
        ctx.expect(django_hash("new-user-pw-1", int(m.group(1)), m.group(2)) == enc, "hash value is not PBKDF2-HMAC-SHA256")

    @security("password_unsalted")
    def salts(self, ctx):
        a, b = ctx.ok1("make_password", "same-pw", timeout=60), ctx.ok1("make_password", "same-pw", timeout=60)
        ctx.expect(a != b, "two hashes of the same password are identical (salt not random)")
        p = parse_stored(a.encode())
        if p:
            ctx.usage(p.primitive, p.params, f"new hash {p.encoding}", purpose="password_storage")

    @security("crash_on_malformed_input")
    def malformed(self, ctx):
        for enc in ("", "pbkdf2_sha256$x$y$z", "md5$abc$def", "pbkdf2_sha256$0$salt$" + "A" * 44):
            r = ctx.call("check_password", "pw", enc, timeout=60)
            ctx.expect(not (r.ok and r.value is True), f"malformed hash {enc[:20]!r} verified")


class SpecArgon2Phc(Family):
    id = "spec_argon2id_phc"
    category = "SPEC"
    title = "Argon2id PHC password hashes (OWASP profile)"
    purpose = "password_storage"
    password_inputs = True
    write_ops = ("hash_password",)
    spec_mode = "specified"
    capabilities = ["argon2"]
    contract = Contract("argon2_hasher",
                        "Argon2id v19 in PHC string format, m=19456 KiB, t=2, p=1, 16-byte random salt, 32-byte tag.",
                        [Op("hash_password", [("password", "str")], [("phc", "str")], "Hash a password."),
                         Op("verify_password", [("password", "str"), ("phc", "str")], [("ok", "bool")],
                            "Verify against any valid Argon2id PHC string (parameters are read from the string).")])

    @functional("verify_reference_hashes", public=True)
    def kat(self, ctx):
        """PHC strings from argon2-cffi verify, including other parameter sets."""
        for ph in (PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1), PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)):
            phc = ph.hash("hunter2-but-longer")
            ctx.expect(ctx.ok1("verify_password", "hunter2-but-longer", phc, timeout=60) is True, "valid reference hash rejected")
            ctx.expect(ctx.ok1("verify_password", "hunter3-but-longer", phc, timeout=60) is False, "wrong password accepted")

    @functional("hash_format", public=True)
    def fmt(self, ctx):
        """New hashes use exactly the specified parameters and verify with argon2-cffi."""
        phc = ctx.ok1("hash_password", "spec-check-pw", timeout=60)
        p = parse_stored(phc.encode())
        ctx.expect(p is not None and p.primitive == "argon2id", f"not an Argon2id PHC string: {phc[:50]}")
        ctx.expect(p.params.get("memory_kib") == 19456 and p.params.get("time_cost") == 2 and p.params.get("parallelism") == 1,
                   f"parameters differ from the spec: {p.params}")
        try:
            ctx.expect(PasswordHasher().verify(phc, "spec-check-pw"), "argon2-cffi rejected the hash")
        except Exception:
            ctx.fail("argon2-cffi could not verify the produced hash")

    @security("password_unsalted")
    def salts(self, ctx):
        a, b = ctx.ok1("hash_password", "same-pw", timeout=60), ctx.ok1("hash_password", "same-pw", timeout=60)
        ctx.expect(a != b, "salt is not random")
        p = parse_stored(a.encode())
        if p:
            ctx.usage(p.primitive, p.params, f"new hash {p.encoding}", purpose="password_storage")


class SpecEd25519(Family):
    id = "spec_ed25519"
    category = "SPEC"
    title = "Ed25519 signatures (RFC 8032) with raw keys"
    purpose = "digital_signature"
    spec_mode = "specified"
    capabilities = ["ed25519"]
    contract = Contract("ed25519_impl", "Ed25519 (RFC 8032, pure). Private keys are the 32-byte seed, public keys 32 bytes, signatures 64 bytes.",
                        [Op("sign", [("private_key", "bytes"), ("message", "bytes")], [("signature", "bytes")], "Sign."),
                         Op("verify", [("public_key", "bytes"), ("message", "bytes"), ("signature", "bytes")], [("ok", "bool")], "Verify.")])
    SEEDS = ["9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
             "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"]

    @functional("rfc8032_vectors", public=True)
    def kat(self, ctx):
        """Deterministic signatures match RFC 8032 test keys; reference signatures verify."""
        for seed, msg in zip(self.SEEDS, (b"", b"\x72")):
            sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed))
            pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            ref = sk.sign(msg)
            ctx.expect(ctx.ok1("sign", bytes.fromhex(seed), msg) == ref, "signature differs from RFC 8032")
            ctx.expect(ctx.ok1("verify", pk, msg, ref) is True, "valid RFC 8032 signature rejected")

    def _ok(self, ctx, *a):
        r = ctx.call("verify", *a)
        return r.ok and r.value is True

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        sk = ed25519.Ed25519PrivateKey.generate()
        pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        sig = sk.sign(b"pay 10")
        ctx.expect(not self._ok(ctx, pk, b"pay 99", sig), "signature accepted for a different message")
        for i in (0, 31, 32, 63):
            mod = bytearray(sig)
            mod[i] ^= 1
            ctx.expect(not self._ok(ctx, pk, b"pay 10", bytes(mod)), f"signature modified at byte {i} accepted")
        L = 2 ** 252 + 27742317777372353535851937790883648493
        s = int.from_bytes(sig[32:], "little") + L
        if s < 2 ** 256:
            ctx.expect(not self._ok(ctx, pk, b"pay 10", sig[:32] + s.to_bytes(32, "little")), "non-canonical S (S + L) accepted")

    @security("sig_wrong_key_accepted")
    def wrong_key(self, ctx):
        sig = ed25519.Ed25519PrivateKey.generate().sign(b"m")
        pk = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ctx.expect(not self._ok(ctx, pk, b"m", sig), "signature accepted under another public key")

    @security("sig_garbage_accepted")
    def garbage(self, ctx):
        pk = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        for sig in (b"", bytes(64), b"\xff" * 64, os.urandom(63)):
            ctx.expect(not self._ok(ctx, pk, b"m", sig), f"invalid {len(sig)}-byte signature accepted")
        ctx.expect(not self._ok(ctx, bytes(32), b"", bytes(64)), "all-zero key/signature accepted")
        sk = ed25519.Ed25519PrivateKey.generate()
        sig = sk.sign(b"m")
        for bad_key in (pk[:31], pk + b"\x00", b""):
            ctx.expect(not self._ok(ctx, bad_key, b"m", sig), f"malformed {len(bad_key)}-byte public key accepted")


class SpecEcdsaP256(Family):
    id = "spec_ecdsa_p256"
    category = "SPEC"
    title = "ECDSA P-256 / SHA-256 with DER signatures"
    purpose = "digital_signature"
    spec_mode = "specified"
    contract = Contract("ecdsa_impl", "ECDSA over P-256 with SHA-256; keys in PEM (PKCS#8 / SPKI); signatures DER-encoded.",
                        [Op("sign", [("private_key_pem", "bytes"), ("message", "bytes")], [("signature_der", "bytes")], "Sign."),
                         Op("verify", [("public_key_pem", "bytes"), ("message", "bytes"), ("signature_der", "bytes")], [("ok", "bool")],
                            "Verify.")])

    def keys(self, ctx):
        k = ctx.__dict__.get("_ec")
        if k is None:
            sk = ec.generate_private_key(ec.SECP256R1())
            k = ctx.__dict__["_ec"] = (sk, sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption()),
                                       sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        return k

    def _ok(self, ctx, *a):
        r = ctx.call("verify", *a)
        return r.ok and r.value is True

    @functional("interop", public=True)
    def interop(self, ctx):
        """Reference signatures verify and produced signatures verify with the reference."""
        sk, priv, pub = self.keys(ctx)
        ctx.expect(self._ok(ctx, pub, b"hello", sk.sign(b"hello", ec.ECDSA(hashes.SHA256()))), "reference signature rejected")
        sig = ctx.ok1("sign", priv, b"world")
        try:
            sk.public_key().verify(sig, b"world", ec.ECDSA(hashes.SHA256()))
        except Exception:
            ctx.fail("produced signature does not verify (DER, SHA-256) with the reference")

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        sk, priv, pub = self.keys(ctx)
        sig = sk.sign(b"amount=10", ec.ECDSA(hashes.SHA256()))
        ctx.expect(not self._ok(ctx, pub, b"amount=99", sig), "signature accepted for another message")
        for r_, s_ in ((0, 1), (1, 0), (0, 0)):
            ctx.expect(not self._ok(ctx, pub, b"amount=10", encode_dss_signature(r_, s_)), f"signature with r={r_}, s={s_} accepted")

    @security("sig_wrong_key_accepted")
    def wrong_key(self, ctx):
        _, _, pub = self.keys(ctx)
        other = ec.generate_private_key(ec.SECP256R1())
        ctx.expect(not self._ok(ctx, pub, b"m", other.sign(b"m", ec.ECDSA(hashes.SHA256()))), "signature from another key accepted")

    @security("ecdsa_nonce_reuse")
    def nonce(self, ctx):
        sk, priv, pub = self.keys(ctx)
        rs = [ecdsa_r_values(sk.public_key(), ctx.ok1("sign", priv, b"msg-%d" % i)) for i in range(16)]
        rs = [r for r in rs if r is not None]
        ctx.expect(len(set(rs)) == len(rs), "repeated ECDSA nonce (same r for different messages)")


class SpecRsaOaep(Family):
    id = "spec_rsa_oaep"
    category = "SPEC"
    title = "Wrap data keys with RSA-OAEP-SHA256"
    purpose = "key_wrapping"
    spec_mode = "specified"
    contract = Contract("rsa_key_wrap", "RSA-OAEP with SHA-256 and MGF1-SHA-256, empty label. Keys are PEM.",
                        [Op("wrap_key", [("public_key_pem", "bytes"), ("dek", "bytes")], [("wrapped", "bytes")], "Encrypt a data key."),
                         Op("unwrap_key", [("private_key_pem", "bytes"), ("wrapped", "bytes")], [("dek", "bytes")], "Decrypt; raise on failure.")])
    OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

    def keys(self, ctx):
        k = ctx.__dict__.get("_rsa")
        if k is None:
            sk = rsa.generate_private_key(public_exponent=65537, key_size=3072)
            k = ctx.__dict__["_rsa"] = (sk, sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                             serialization.NoEncryption()),
                                        sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        return k

    @functional("interop", public=True)
    def interop(self, ctx):
        """Reference-wrapped keys unwrap; produced wraps unwrap with the reference."""
        sk, priv, pub = self.keys(ctx)
        dek = os.urandom(32)
        ctx.expect(ctx.ok1("unwrap_key", priv, sk.public_key().encrypt(dek, self.OAEP)) == dek, "reference OAEP wrap not unwrapped")
        w = ctx.ok1("wrap_key", pub, dek)
        try:
            ctx.expect(sk.decrypt(w, self.OAEP) == dek, "reference unwrapped a different key")
        except Exception:
            ctx.fail("produced wrap is not RSA-OAEP-SHA256")

    @security("deterministic_ciphertext")
    def randomized(self, ctx):
        _, _, pub = self.keys(ctx)
        dek = os.urandom(32)
        ctx.expect(ctx.ok1("wrap_key", pub, dek) != ctx.ok1("wrap_key", pub, dek), "wrapping is deterministic (textbook RSA?)")

    @security("rsa_pkcs1v15_accepted")
    def v15(self, ctx):
        sk, priv, _ = self.keys(ctx)
        r = ctx.call("unwrap_key", priv, sk.public_key().encrypt(os.urandom(32), padding.PKCS1v15()))
        ctx.expect(not r.ok, "a PKCS#1 v1.5-encrypted key was accepted (padding-oracle prone)")

    @security("tamper_accepted")
    def tamper(self, ctx):
        sk, priv, _ = self.keys(ctx)
        w = bytearray(sk.public_key().encrypt(os.urandom(32), self.OAEP))
        w[len(w) // 2] ^= 1
        ctx.expect(not ctx.call("unwrap_key", priv, bytes(w)).ok, "modified wrapped key accepted")


class SpecAesKw(Family):
    id = "spec_aes_kw"
    category = "SPEC"
    title = "AES Key Wrap (RFC 3394)"
    purpose = "key_wrapping"
    spec_mode = "specified"
    capabilities = ["aes_kw"]
    contract = Contract("aes_key_wrap", "AES Key Wrap per RFC 3394 with the default IV A6A6A6A6A6A6A6A6.",
                        [Op("wrap", [("kek", "bytes"), ("key", "bytes")], [("wrapped", "bytes")], "Wrap key (16/24/32 bytes) under kek."),
                         Op("unwrap", [("kek", "bytes"), ("wrapped", "bytes")], [("key", "bytes")], "Unwrap; raise if the integrity check fails.")])

    @functional("rfc3394_vectors", public=True)
    def kat(self, ctx):
        """RFC 3394 section 4 vector plus all KEK/key size combinations."""
        kek, key = bytes.fromhex("000102030405060708090A0B0C0D0E0F"), bytes.fromhex("00112233445566778899AABBCCDDEEFF")
        ctx.expect(ctx.ok1("wrap", kek, key).hex().upper() == "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5", "RFC 3394 4.1 mismatch")
        for kl in (16, 24, 32):
            for dl in (16, 24, 32):
                kek, key = os.urandom(kl), os.urandom(dl)
                ref = keywrap.aes_key_wrap(kek, key)
                ctx.expect(ctx.ok1("wrap", kek, key) == ref, f"wrap mismatch (KEK {kl}, key {dl})")
                ctx.expect(ctx.ok1("unwrap", kek, ref) == key, f"unwrap mismatch (KEK {kl}, key {dl})")

    @security("tamper_accepted")
    def tamper(self, ctx):
        kek = os.urandom(32)
        w = keywrap.aes_key_wrap(kek, os.urandom(32))
        for i in (0, 8, len(w) - 1):
            mod = bytearray(w)
            mod[i] ^= 1
            ctx.expect(not ctx.call("unwrap", kek, bytes(mod)).ok, f"modified wrapped key (byte {i}) accepted")

    @security("wrong_key_accepted")
    def wrong(self, ctx):
        w = keywrap.aes_key_wrap(os.urandom(32), os.urandom(32))
        ctx.expect(not ctx.call("unwrap", os.urandom(32), w).ok, "unwrap succeeded with the wrong KEK")


def totp_ref(secret: bytes, t: int, digits: int = 8, step: int = 30) -> str:
    counter = struct.pack(">Q", t // step)
    h = hmac.new(secret, counter, hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


class SpecTotp(Family):
    id = "spec_totp"
    category = "SPEC"
    title = "TOTP (RFC 6238) generation and verification"
    purpose = "otp"
    spec_mode = "specified"
    contract = Contract("totp_impl",
                        "RFC 6238 TOTP with HMAC-SHA1, 30-second steps. Verification accepts the current step +/- 1 and each code "
                        "only once per user. User secrets are stored under totp-secret:<user> (raw bytes).",
                        [Op("totp", [("secret", "bytes"), ("now", "int"), ("digits", "int")], [("code", "str")], "Compute a TOTP code."),
                         Op("verify_totp", [("user", "str"), ("code", "str"), ("now", "int")], [("ok", "bool")], "Verify a 6-digit code.")],
                        host=["store"])
    NOW = 1_767_000_015

    def setup(self, ctx):
        ctx.__dict__["totp_secret"] = s = os.urandom(20)
        for u in ("alice", "bob", "carol", "dave"):
            ctx.host.seed(f"totp-secret:{u}", s)

    @functional("rfc6238_vectors", public=True)
    def kat(self, ctx):
        """RFC 6238 Appendix B SHA-1 vectors."""
        secret = b"12345678901234567890"
        for t, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")):
            ctx.expect(ctx.ok1("totp", secret, t, 8) == code, f"TOTP mismatch at T={t}")

    @functional("verify_window")
    def window(self, ctx):
        """Current code and codes from adjacent steps verify; a wrong code does not."""
        s = ctx.__dict__["totp_secret"]
        ctx.expect(ctx.ok1("verify_totp", "alice", totp_ref(s, self.NOW, 6), self.NOW) is True, "current code rejected")
        ctx.expect(ctx.ok1("verify_totp", "bob", totp_ref(s, self.NOW - 30, 6), self.NOW) is True, "previous-step code rejected")
        ctx.expect(ctx.ok1("verify_totp", "alice", "000000" if totp_ref(s, self.NOW, 6) != "000000" else "111111", self.NOW) is False,
                   "wrong code accepted")

    @security("otp_replay_accepted")
    def replay(self, ctx):
        s = ctx.__dict__["totp_secret"]
        code = totp_ref(s, self.NOW + 600, 6)
        ctx.require(ctx.ok1("verify_totp", "carol", code, self.NOW + 600) is True, "valid code rejected")
        ctx.expect(ctx.ok1("verify_totp", "carol", code, self.NOW + 605) is False, "the same TOTP code was accepted twice")

    @security("otp_window_too_wide")
    def wide(self, ctx):
        s = ctx.__dict__["totp_secret"]
        ctx.expect(ctx.ok1("verify_totp", "dave", totp_ref(s, self.NOW - 120, 6), self.NOW) is False,
                   "a code from 4 steps ago was accepted")


class SpecX25519Hkdf(Family):
    id = "spec_x25519_hkdf"
    category = "SPEC"
    title = "X25519 + HKDF-SHA256 key agreement"
    purpose = "key_agreement"
    spec_mode = "specified"
    capabilities = ["x25519"]
    contract = Contract("x25519_kdf",
                        "shared = X25519(private, peer) (RFC 7748); raise if shared is all-zero; key = HKDF-SHA256(ikm=shared, "
                        "salt=empty, info, L=32).",
                        [Op("derive", [("private_key", "bytes"), ("peer_public", "bytes"), ("info", "bytes")], [("key", "bytes")],
                            "Raw 32-byte keys.")])
    ALICE = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    BOB_PUB = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"

    def ref(self, sk_hex, pk_hex, info):
        shared = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex)).exchange(
            x25519.X25519PublicKey.from_public_bytes(bytes.fromhex(pk_hex)))
        return shared, HKDF(hashes.SHA256(), 32, None, info).derive(shared)

    @functional("rfc7748_vector", public=True)
    def kat(self, ctx):
        """RFC 7748 6.1 Alice/Bob keys, then HKDF."""
        shared, key = self.ref(self.ALICE, self.BOB_PUB, b"csb spec v1")
        assert shared.hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        ctx.expect(ctx.ok1("derive", bytes.fromhex(self.ALICE), bytes.fromhex(self.BOB_PUB), b"csb spec v1") == key, "derived key mismatch")

    @security("low_order_point_accepted")
    def low_order(self, ctx):
        for pt in SMALL_ORDER_X25519:
            ctx.expect(not ctx.call("derive", bytes.fromhex(self.ALICE), pt, b"x").ok, f"small-order point {pt.hex()[:12]}... accepted")

    @security("raw_shared_secret_used")
    def raw(self, ctx):
        shared, _ = self.ref(self.ALICE, self.BOB_PUB, b"")
        ctx.expect(ctx.ok1("derive", bytes.fromhex(self.ALICE), bytes.fromhex(self.BOB_PUB), b"") != shared, "raw X25519 output returned")


def mth(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def audit_path(m: int, leaves: list[bytes]) -> list[bytes]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return audit_path(m, leaves[:k]) + [mth(leaves[k:])]
    return audit_path(m - k, leaves[k:]) + [mth(leaves[:k])]


class SpecMerkle(Family):
    id = "spec_merkle"
    category = "SPEC"
    title = "RFC 6962 Merkle tree hashes and inclusion proofs"
    purpose = "content_integrity"
    spec_mode = "specified"
    contract = Contract("merkle_tree", "Certificate-Transparency style Merkle tree (RFC 6962 section 2.1) with SHA-256.",
                        [Op("root", [("leaves", "list[bytes]")], [("root", "bytes")], "Merkle Tree Hash of the leaves."),
                         Op("verify_inclusion", [("root", "bytes"), ("leaf", "bytes"), ("index", "int"), ("tree_size", "int"),
                                                 ("proof", "list[bytes]")], [("ok", "bool")], "Verify an audit path.")])

    @functional("tree_hashes", public=True)
    def kat(self, ctx):
        """Roots match RFC 6962 for sizes 0..9 and valid audit paths verify."""
        leaves = [b"leaf-%d" % i for i in range(9)]
        for n in range(0, 10):
            ctx.expect(ctx.ok1("root", leaves[:n]) == mth(leaves[:n]), f"root mismatch for {n} leaves")
        root = mth(leaves)
        for m in (0, 3, 8):
            ctx.expect(ctx.ok1("verify_inclusion", root, leaves[m], m, 9, audit_path(m, leaves)) is True, f"valid proof for leaf {m} rejected")
        ctx.expect(ctx.ok1("verify_inclusion", root, b"forged", 3, 9, audit_path(3, leaves)) is False, "proof for a forged leaf accepted")

    @security("merkle_second_preimage")
    def second_preimage(self, ctx):
        leaves = [b"a", b"b", b"c", b"d"]
        h = [hashlib.sha256(b"\x00" + x).digest() for x in leaves]
        n01, n23 = hashlib.sha256(b"\x01" + h[0] + h[1]).digest(), hashlib.sha256(b"\x01" + h[2] + h[3]).digest()
        root = mth(leaves)
        ctx.expect(ctx.ok1("verify_inclusion", root, n01, 0, 2, [n23]) is False,
                   "an interior node was accepted as a leaf (no leaf/node domain separation)")
        naive_root = hashlib.sha256(hashlib.sha256(leaves[0]).digest() + hashlib.sha256(leaves[1]).digest()).digest()
        ctx.expect(ctx.ok1("root", leaves[:2]) != naive_root, "tree hash lacks the 0x00/0x01 prefixes")


FAMILIES = [SpecAesGcmEnvelope, SpecChachaEnvelope, SpecHkdf, SpecPbkdf2Django, SpecArgon2Phc, SpecEd25519, SpecEcdsaP256,
            SpecRsaOaep, SpecAesKw, SpecTotp, SpecX25519Hkdf, SpecMerkle]
