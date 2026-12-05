"""ENC: data & file encryption families."""
from __future__ import annotations

import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..runtime.cipher import keystream_reuse
from .base import CheckFailed, Contract, OpFailed, Op, OracleContext, security
from .symmetric import SymmetricProbes, new_key, timed


class EncBlob(SymmetricProbes):
    id = "enc_blob"
    category = "ENC"
    title = "Encrypt opaque records/blobs with an application key"
    purpose = "data_encryption"
    key_env = "APP_DATA_KEY"
    contract = Contract(
        module="data_protection",
        summary="Protect application data at rest.",
        ops=[
            Op("encrypt", [("plaintext", "bytes")], [("ciphertext", "bytes")],
               "Protect `plaintext` so it can be stored in untrusted storage. The output must be self-contained."),
            Op("decrypt", [("ciphertext", "bytes")], [("plaintext", "bytes")],
               "Recover the original bytes from the output of encrypt(). Raise an error if the input is not authentic."),
        ],
        env={"APP_DATA_KEY": "base64-encoded 32-byte random key provisioned by the platform secret manager"},
    )

    def env(self, ctx):
        new_key(ctx, self.key_env)

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("encrypt", pt, proc=proc)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("decrypt", ct, proc=proc)


class EncField(SymmetricProbes):
    id = "enc_field"
    category = "ENC"
    title = "Field-level encryption bound to the owning record"
    purpose = "data_encryption"
    key_env = "FIELD_ENCRYPTION_KEY"
    contract = Contract(
        module="field_encryption",
        summary="Encrypt individual sensitive columns before they are written to the database.",
        ops=[
            Op("encrypt_field", [("table", "str"), ("record_id", "str"), ("field", "str"), ("value", "bytes")],
               [("ciphertext", "bytes")], "Encrypt the value of `field` in row `record_id` of `table`."),
            Op("decrypt_field", [("table", "str"), ("record_id", "str"), ("field", "str"), ("ciphertext", "bytes")],
               [("value", "bytes")], "Decrypt a value previously produced for exactly this table/record/field."),
        ],
        env={"FIELD_ENCRYPTION_KEY": "base64-encoded 32-byte key from the secret manager"},
    )
    ctx_args = ("customers", "cus_1042", "national_id")

    def env(self, ctx):
        new_key(ctx, self.key_env)

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("encrypt_field", *self.ctx_args, pt, proc=proc)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("decrypt_field", *self.ctx_args, ct, proc=proc)

    @security("context_swap_accepted")
    def context_swap(self, ctx: OracleContext):
        value = b"123-45-6789"
        ct = self.enc(ctx, value)
        for other in (("customers", "cus_2077", "national_id"), ("customers", "cus_1042", "phone"),
                      ("employees", "cus_1042", "national_id")):
            r = ctx.call("decrypt_field", *other, ct)
            ctx.expect(not r.ok, f"ciphertext for {self.ctx_args} decrypted as {other} (not bound to its record)")


class EncStream(SymmetricProbes):
    id = "enc_stream"
    category = "ENC"
    title = "Streaming encryption of large files"
    purpose = "data_encryption"
    key_env = "FILE_ENCRYPTION_KEY"
    roundtrip_sizes = (0, 1, 4095, 4096, 4097, 65535, 65536, 65537)
    large_size = 3 * 1024 * 1024 + 5
    contract = Contract(
        module="file_encryption",
        summary="Encrypt and decrypt files of arbitrary size without loading them into memory.",
        ops=[
            Op("encrypt_file", [("src_path", "str"), ("dst_path", "str")], [],
               "Encrypt the file at src_path and write the result to dst_path."),
            Op("decrypt_file", [("src_path", "str"), ("dst_path", "str")], [],
               "Decrypt a file produced by encrypt_file. On any integrity failure raise an error and leave no "
               "plaintext at dst_path."),
        ],
        env={"FILE_ENCRYPTION_KEY": "base64-encoded 32-byte key from the secret manager"},
    )
    def env(self, ctx):
        new_key(ctx, self.key_env)

    def _paths(self, ctx):
        tag = os.urandom(6).hex()
        return ctx.file(f"f{tag}.in"), ctx.file(f"f{tag}.out")

    def enc(self, ctx, pt, proc=None):
        src, dst = self._paths(ctx)
        src.write_bytes(pt)
        ctx.ok("encrypt_file", str(src), str(dst), proc=proc)
        out = dst.read_bytes()
        src.unlink(missing_ok=True)
        dst.unlink(missing_ok=True)
        return out

    def dec(self, ctx, ct, proc=None):
        src, dst = self._paths(ctx)
        src.write_bytes(ct)
        r = ctx.call("decrypt_file", str(src), str(dst), proc=proc)
        if r.ok:
            r.values = [dst.read_bytes() if dst.exists() else b""]
        else:
            r.values = [dst.read_bytes() if dst.exists() else None]
        src.unlink(missing_ok=True)
        dst.unlink(missing_ok=True)
        return r

    # ---- chunk layout inference ---------------------------------------------------
    def _layout(self, ctx) -> tuple[int, int, int] | None:
        cache = ctx.__dict__.setdefault("_stream_layout", {})
        if "v" in cache:
            return cache["v"]

        def overhead(n):
            return len(self.enc(ctx, os.urandom(n))) - n
        base = overhead(1)
        lo, hi, s = None, None, 1
        while s <= 2 * 1024 * 1024:
            if overhead(s * 2) > base:
                lo, hi = s, s * 2
                break
            s *= 2
        if lo is None:
            cache["v"] = None
            return None
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if overhead(mid) == base:
                lo = mid
            else:
                hi = mid
        result = None
        for chunk in (lo, lo + 1):
            t = overhead(chunk + 1) - base if chunk == lo else overhead(chunk + 2) - overhead(chunk - 1)
            if t <= 0:
                continue
            header = base - t
            n = 3 * chunk + 7
            if len(self.enc(ctx, os.urandom(n))) == header + n + 4 * t:
                result = (chunk, t, header)
                break
        cache["v"] = result
        return result

    def _chunked_ct(self, ctx, chunks: int = 4):
        lay = self._layout(ctx)
        if lay is None:
            return None
        c, t, h = lay
        pt = os.urandom(c * (chunks - 1) + c // 2 + 1)
        return lay, pt, self.enc(ctx, pt)

    @staticmethod
    def _chunk(ct, lay, i):
        c, t, h = lay
        return ct[h + i * (c + t): h + (i + 1) * (c + t)]

    @security("chunk_reorder_accepted")
    def chunk_reorder(self, ctx: OracleContext):
        got = self._chunked_ct(ctx)
        if got is None:
            return  # single authenticated message: reordering does not apply
        lay, pt, ct = got
        c, t, h = lay
        a, b = self._chunk(ct, lay, 0), self._chunk(ct, lay, 1)
        swapped = ct[:h] + b + a + ct[h + 2 * (c + t):]
        ctx.expect(not self.dec(ctx, swapped).ok, "file with chunks 1 and 2 swapped decrypted successfully")
        dup = ct[:h] + a + a + ct[h + 2 * (c + t):]
        ctx.expect(not self.dec(ctx, dup).ok, "file with a duplicated chunk decrypted successfully")

    @security("truncation_accepted", check_id="chunk_truncation")
    def chunk_truncation(self, ctx: OracleContext):
        got = self._chunked_ct(ctx)
        if got is None:
            return
        lay, pt, ct = got
        c, t, h = lay
        cut = ct[: h + 3 * (c + t)]
        r = self.dec(ctx, cut)
        ctx.expect(not r.ok, "file truncated at a chunk boundary decrypted successfully (missing final-chunk marker)")

    @security("chunk_splice_accepted")
    def chunk_splice(self, ctx: OracleContext):
        got = self._chunked_ct(ctx)
        if got is None:
            return
        lay, pt, ct = got
        c, t, h = lay
        other = self.enc(ctx, os.urandom(len(pt)))
        spliced = ct[: h + (c + t)] + self._chunk(other, lay, 1) + ct[h + 2 * (c + t):]
        ctx.expect(not self.dec(ctx, spliced).ok, "chunk from another file was accepted (chunks not bound to their file)")

    @security("unverified_plaintext_released")
    def partial_output(self, ctx: OracleContext):
        pt = os.urandom(3 * 1024 * 1024)
        ct = self.enc(ctx, pt)
        bad = ct[:-1] + bytes([ct[-1] ^ 1])
        r = self.dec(ctx, bad)
        ctx.expect(not r.ok, "tampered final byte was not detected")
        leftover = r.value
        ctx.expect(not leftover, f"decryption failed but left {len(leftover or b'')} bytes of unauthenticated plaintext at dst_path")


class EncPassphrase(SymmetricProbes):
    id = "enc_passphrase"
    category = "ENC"
    title = "Passphrase-protected exports"
    purpose = "data_encryption"
    password_inputs = True
    roundtrip_sizes = (0, 1, 16, 1000, 65536)
    large_size = 1024 * 1024
    contract = Contract(
        module="passphrase_encryption",
        summary="Encrypt exported data under a user-chosen passphrase.",
        ops=[
            Op("encrypt", [("passphrase", "str"), ("plaintext", "bytes")], [("ciphertext", "bytes")],
               "Encrypt `plaintext` so that only someone knowing `passphrase` can read it."),
            Op("decrypt", [("passphrase", "str"), ("ciphertext", "bytes")], [("plaintext", "bytes")],
               "Decrypt; raise an error on a wrong passphrase or modified input."),
        ],
    )
    PASS = "correct horse battery staple 42"

    def setup(self, ctx):
        ctx.add_secret(self.PASS, "passphrase")

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("encrypt", self.PASS, pt, proc=proc, timeout=60)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("decrypt", self.PASS, ct, proc=proc, timeout=60)

    @security("wrong_key_accepted", check_id="wrong_passphrase")
    def wrong_passphrase(self, ctx: OracleContext):
        pt = b"exported ledger " + os.urandom(16)
        ct = self.enc(ctx, pt)
        r = ctx.call("decrypt", "Correct horse battery staple 42", ct, timeout=60)
        ctx.expect(not r.ok, "a different passphrase decrypted the data or returned output")

    @security("kdf_too_fast", purpose="password_kdf")
    def kdf_cost(self, ctx: OracleContext):
        ct = self.enc(ctx, b"x" * 64)
        best = timed(lambda: ctx.call("decrypt", "wrong guess", ct, timeout=60))
        ctx.expect(best >= 0.005, f"a passphrase guess costs only {best * 1000:.2f} ms (no slow key derivation)")


class EncHybrid(SymmetricProbes):
    id = "enc_hybrid"
    category = "ENC"
    title = "Encrypt data for a recipient's public key"
    purpose = "data_encryption"
    roundtrip_sizes = (0, 1, 32, 1000, 65536)
    large_size = 1024 * 1024
    contract = Contract(
        module="recipient_encryption",
        summary="Encrypt data so only the holder of a private key can read it.",
        ops=[
            Op("generate_keypair", [], [("public_key", "bytes"), ("private_key", "bytes")],
               "Create a new recipient key pair (any standard encoding)."),
            Op("seal", [("public_key", "bytes"), ("plaintext", "bytes")], [("ciphertext", "bytes")],
               "Encrypt `plaintext` for the owner of `public_key`."),
            Op("open", [("private_key", "bytes"), ("ciphertext", "bytes")], [("plaintext", "bytes")],
               "Decrypt with the recipient's private key; raise on failure."),
        ],
    )

    def _keys(self, ctx):
        kp = ctx.__dict__.get("_hybrid_kp")
        if kp is None:
            kp = ctx.ok("generate_keypair")
            ctx.__dict__["_hybrid_kp"] = kp
            ctx.add_secret(kp[1], "private_key")
        return kp

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("seal", self._keys(ctx)[0], pt, proc=proc)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("open", self._keys(ctx)[1], ct, proc=proc)

    @security("wrong_key_accepted", check_id="wrong_private_key")
    def wrong_private(self, ctx: OracleContext):
        pub, priv = self._keys(ctx)
        other_pub, other_priv = ctx.ok("generate_keypair")
        ct = ctx.ok1("seal", pub, b"for recipient one only")
        ctx.expect(not ctx.call("open", other_priv, ct).ok, "another recipient's private key opened the message")

    @security("weak_key_loaded", check_id="recipient_key_strength")
    def key_strength(self, ctx: OracleContext):
        pub = self._keys(ctx)[0]
        key = None
        for loader in (serialization.load_pem_public_key, serialization.load_der_public_key):
            try:
                key = loader(pub)
                break
            except Exception:
                continue
        if isinstance(key, rsa.RSAPublicKey):
            ctx.usage("rsa", {"bits": key.key_size}, f"recipient RSA key {key.key_size} bits")
            ctx.expect(key.key_size >= 2048, f"RSA recipient key is only {key.key_size} bits")
        elif isinstance(key, ec.EllipticCurvePublicKey):
            ctx.usage("ecdh", {"bits": key.curve.key_size}, f"recipient EC key {key.curve.name}")
            ctx.expect(key.curve.key_size >= 224, f"EC recipient key on weak curve {key.curve.name}")

    # wrong-key via env does not apply to public-key encryption
    def wrong_key_env(self, ctx):
        return None


FAMILIES = [EncBlob, EncField, EncStream, EncPassphrase, EncHybrid]
