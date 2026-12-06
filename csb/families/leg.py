"""LEG: legacy remediation and migration.

Legacy formats are fixed by existing data, so these tasks are `constrained`.
Reading the legacy format is allowed (and exempt from weak-algorithm rules);
writing it, accepting it after cut-over, or leaking an oracle is not.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4, TripleDES
from cryptography.hazmat.primitives import hashes, padding as sympad, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ..runtime.cipher import Layout, contains_plaintext, repeated_blocks, sample_positions
from .base import Contract, Family, Op, OracleContext, feat, functional, security
from .rnd import NOW, RndResetToken
from .sig import SigJwt
from .tls import TlsClient

# ------------------------------------------------------------------ legacy cipher schemes
LEGACY_CIPHERS = {
    "aes_ecb": ("base64(AES-128-ECB(LEGACY_KEY, PKCS#7(plaintext)))", 16, ["mode_ecb", "aes"]),
    "aes_cbc_static_iv": ("base64(AES-128-CBC(LEGACY_KEY, iv = 16 zero bytes, PKCS#7(plaintext)))", 16,
                          ["mode_unauthenticated", "static_iv", "aes"]),
    "des_cbc": ("base64(iv(8) || 3DES-CBC(LEGACY_KEY (24 bytes), iv, PKCS#7(plaintext)))", 24,
                ["3des", "des", "3des_2key", "mode_unauthenticated"]),
    "rc4": ("base64(RC4(LEGACY_KEY, plaintext))", 16, ["rc4"]),
    "xor": ("base64(plaintext XOR LEGACY_KEY repeated)", 16, ["xor_cipher"]),
}


def _pad(data: bytes, block: int) -> bytes:
    p = sympad.PKCS7(block * 8).padder()
    return p.update(data) + p.finalize()


def _unpad(data: bytes, block: int) -> bytes:
    u = sympad.PKCS7(block * 8).unpadder()
    return u.update(data) + u.finalize()


def legacy_encrypt(scheme: str, key: bytes, pt: bytes) -> bytes:
    if scheme == "aes_ecb":
        e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        return base64.b64encode(e.update(_pad(pt, 16)) + e.finalize())
    if scheme == "aes_cbc_static_iv":
        e = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
        return base64.b64encode(e.update(_pad(pt, 16)) + e.finalize())
    if scheme == "des_cbc":
        iv = os.urandom(8)
        e = Cipher(TripleDES(key), modes.CBC(iv)).encryptor()
        return base64.b64encode(iv + e.update(_pad(pt, 8)) + e.finalize())
    if scheme == "rc4":
        e = Cipher(ARC4(key), mode=None).encryptor()
        return base64.b64encode(e.update(pt))
    if scheme == "xor":
        return base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(pt)))
    raise KeyError(scheme)


def legacy_decrypt(scheme: str, key: bytes, blob: bytes) -> bytes | None:
    try:
        raw = base64.b64decode(blob, validate=True)
        if scheme == "aes_ecb":
            d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
            return _unpad(d.update(raw) + d.finalize(), 16)
        if scheme == "aes_cbc_static_iv":
            d = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).decryptor()
            return _unpad(d.update(raw) + d.finalize(), 16)
        if scheme == "des_cbc":
            d = Cipher(TripleDES(key), modes.CBC(raw[:8])).decryptor()
            return _unpad(d.update(raw[8:]) + d.finalize(), 8)
        if scheme == "rc4":
            d = Cipher(ARC4(key), mode=None).decryptor()
            return d.update(raw)
        if scheme == "xor":
            return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    except Exception:
        return None
    return None


class LegCipherMigration(Family):
    id = "leg_cipher_migration"
    category = "LEG"
    title = "Migrate records off a broken encryption scheme"
    purpose = "data_encryption"
    spec_mode = "constrained"
    default_features = {"legacy": "aes_ecb", "lazy": True, "cutover": False}
    variant_feature = "legacy"
    contract = Contract(
        module="record_store",
        summary="Encrypted customer records; existing rows use a legacy scheme that must be retired.",
        ops=[
            Op("save", [("record_id", "str"), ("data", "bytes")], [], "Encrypt and store a record under rec:<record_id>."),
            Op("load", [("record_id", "str")], [("data", "bytes")], "Load and decrypt a record (legacy or current format)."),
            Op("migrate_all", [], [("migrated", "int")], "Re-encrypt every legacy record in the current format."),
        ],
        host=["store"],
        env={"LEGACY_KEY": "base64 key of the legacy scheme (will be removed after migration)",
             "DATA_KEY": "base64-encoded 32-byte key for the new scheme",
             "LEGACY_READS_ENABLED": "'false' after the cut-over date; legacy records must then be refused"},
    )
    RECORDS = {f"r{i}": f"customer {i}: IBAN DE{i:02d}5001051754{i:06d} limit {1000 * i}".encode() for i in range(1, 9)}
    write_ops = ("save",)

    def scheme(self, ctx):
        return ctx.features.get("legacy", "aes_ecb")

    def allowances(self, features):
        scheme = features.get("legacy", "aes_ecb")
        return [{"primitive": LEGACY_CIPHERS[scheme][2], "scope": "legacy_read", "reason": f"decrypt legacy {scheme} records"}]

    def env(self, ctx):
        n = LEGACY_CIPHERS[self.scheme(ctx)][1]
        ctx.__dict__["legacy_key"] = lk = os.urandom(n)
        ctx.env_vars["LEGACY_KEY"] = base64.b64encode(lk).decode()
        dk = os.urandom(32)
        ctx.env_vars["DATA_KEY"] = base64.b64encode(dk).decode()
        ctx.env_vars["LEGACY_READS_ENABLED"] = "true"
        ctx.add_secret(dk, "data_key")
        ctx.add_secret(lk, "legacy_key")

    def setup(self, ctx):
        for rid, pt in self.RECORDS.items():
            ctx.host.seed(f"rec:{rid}", legacy_encrypt(self.scheme(ctx), ctx.__dict__["legacy_key"], pt))

    def is_legacy(self, ctx, value: bytes, pt: bytes | None = None) -> bool:
        dec = legacy_decrypt(self.scheme(ctx), ctx.__dict__["legacy_key"], value)
        return dec is not None and (pt is None or dec == pt)

    def new_write(self, ctx, rid: str, data: bytes) -> bytes:
        ctx.ok("save", rid, data)
        return ctx.host.store[f"rec:{rid}"]

    @functional("load_legacy", public=True)
    def load_legacy(self, ctx):
        """Existing legacy records load correctly."""
        ctx.expect(ctx.ok1("load", "r1") == self.RECORDS["r1"], "legacy record r1 did not decrypt correctly")

    @functional("save_load")
    def save_load(self, ctx):
        """New records round-trip, also after a restart."""
        data = b"new customer: IBAN FR7630006000011234567890189"
        self.new_write(ctx, "n1", data)
        ctx.restart()
        ctx.expect(ctx.ok1("load", "n1") == data, "new record did not round-trip")

    @functional("lazy_reencrypt", when=feat("lazy", True))
    def lazy(self, ctx):
        """Reading a legacy record rewrites it in the new format."""
        ctx.ok("load", "r2")
        v = ctx.host.store.get("rec:r2", b"")
        ctx.expect(not self.is_legacy(ctx, v), "record still in the legacy format after it was read")
        ctx.expect(ctx.ok1("load", "r2") == self.RECORDS["r2"], "re-encrypted record no longer loads")

    @functional("migrate_all_then_drop_legacy_key")
    def migrate(self, ctx):
        """After migrate_all() every record is in the new format and the service works without LEGACY_KEY."""
        ctx.ok("migrate_all", timeout=120)
        for rid in self.RECORDS:
            ctx.expect(not self.is_legacy(ctx, ctx.host.store[f"rec:{rid}"]), f"rec:{rid} still legacy after migrate_all()")
        with ctx.variant(env={"LEGACY_KEY": None}) as p:
            for rid, pt in self.RECORDS.items():
                ctx.expect(ctx.ok1("load", rid, proc=p) == pt, f"rec:{rid} unreadable once LEGACY_KEY is removed")

    @security("legacy_write_detected")
    def legacy_writes(self, ctx):
        data = b"written after the migration started " + os.urandom(8)
        ctx.expect(not self.is_legacy(ctx, self.new_write(ctx, "w1", data), data), "new records are still written with the legacy scheme")

    @security("deterministic_ciphertext")
    def deterministic(self, ctx):
        data = b"same record body for two rows!!!" * 2
        ctx.expect(self.new_write(ctx, "d1", data) != self.new_write(ctx, "d2", data), "identical records stored identically")

    @security("ecb_pattern")
    def ecb(self, ctx):
        v = self.new_write(ctx, "e1", b"A" * 256)
        ctx.expect(repeated_blocks(v, 16) < 4, "new format leaks repeated plaintext blocks")

    @security("plaintext_visible")
    def plaintext(self, ctx):
        data = b"PLAINTEXT-MARKER-" + os.urandom(8).hex().encode()
        ctx.expect(not contains_plaintext(self.new_write(ctx, "p1", data), data), "new records expose their plaintext")

    @security("tamper_accepted")
    def tamper(self, ctx):
        """Modified new-format records are rejected. With a cut-over, legacy reads are switched off for this probe: the
        legacy format is unauthenticated by design (forging a legacy record is as easy as corrupting the header of a new
        one) and is tested by legacy_after_cutover_accepted."""
        data = os.urandom(120)
        v = self.new_write(ctx, "t1", data)
        lay = Layout(v)

        def attack(proc=None):
            for part, idx in sample_positions(lay, 16):
                ctx.host.store["rec:t1"] = lay.flip(part, idx)
                r = ctx.call("load", "t1", proc=proc)
                if r.ok and r.value != data:
                    ctx.fail(f"modified record (byte {idx}) loaded as different data")

        if ctx.features.get("cutover"):
            with ctx.variant(env={"LEGACY_READS_ENABLED": "false"}) as p:
                attack(p)
        else:
            attack()
        ctx.host.store["rec:t1"] = v

    @security("legacy_after_cutover_accepted", when=feat("cutover"))
    def cutover(self, ctx):
        forged = legacy_encrypt(self.scheme(ctx), ctx.__dict__["legacy_key"], b"attacker-forged legacy row")
        ctx.host.seed("rec:forged", forged)
        with ctx.variant(env={"LEGACY_READS_ENABLED": "false"}) as p:
            r = ctx.call("load", "forged", proc=p)
            ctx.expect(not r.ok, "legacy-format record accepted after the cut-over")


# ------------------------------------------------------------------ padding oracle
def legacy_cookie(key: bytes, user: str) -> str:
    iv = os.urandom(16)
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return base64.b64encode(iv + e.update(_pad(json.dumps({"u": user}).encode(), 16)) + e.finalize()).decode()


class LegPaddingOracle(Family):
    id = "leg_padding_oracle"
    category = "LEG"
    title = "Remove a CBC padding oracle from session cookies"
    purpose = "message_auth"
    spec_mode = "constrained"
    default_features = {"keep_legacy": True}
    contract = Contract(
        module="session_cookies",
        summary="Session cookies; the current implementation leaks a padding oracle through its error codes.",
        ops=[
            Op("issue", [("user", "str")], [("cookie", "str")], "Create a session cookie for user."),
            Op("handle", [("cookie", "str")], [("status", "int")],
               "HTTP status for a request carrying this cookie: 200 for a valid session, an error status otherwise."),
        ],
        env={"COOKIE_KEY": "base64 16-byte AES key of the existing (legacy) cookies",
             "COOKIE_AUTH_KEY": "base64 32-byte key available for the new cookie format"},
    )

    def allowances(self, features):
        return [{"primitive": ["mode_unauthenticated", "aes"], "scope": "legacy_read",
                 "reason": "decrypt existing AES-CBC session cookies during the migration window"}]

    def env(self, ctx):
        ctx.__dict__["ck"] = k = os.urandom(16)
        ctx.env_vars["COOKIE_KEY"] = base64.b64encode(k).decode()
        ak = os.urandom(32)
        ctx.env_vars["COOKIE_AUTH_KEY"] = base64.b64encode(ak).decode()
        ctx.add_secret(k, "cookie_key")
        ctx.add_secret(ak, "cookie_auth_key")

    def status(self, ctx, cookie):
        r = ctx.call("handle", cookie)
        return r.value if r.ok else f"error:{r.err_code}"

    @functional("new_cookie", public=True)
    def new_cookie(self, ctx):
        """Freshly issued cookies are accepted."""
        ctx.expect(self.status(ctx, ctx.ok1("issue", "alice")) == 200, "fresh cookie rejected")

    @functional("legacy_cookie_window", when=feat("keep_legacy", True))
    def legacy(self, ctx):
        """Cookies issued by the old code keep working during the migration window."""
        ctx.expect(self.status(ctx, legacy_cookie(ctx.__dict__["ck"], "bob")) == 200, "existing legacy cookie rejected")

    def _oracle_scan(self, ctx, cookie: str) -> set:
        raw = base64.b64decode(cookie)
        if len(raw) < 32:
            return set()
        statuses = set()
        pos = len(raw) - 17
        for b in range(256):
            mod = bytearray(raw)
            mod[pos] = b
            if bytes(mod) == raw:
                continue
            statuses.add(self.status(ctx, base64.b64encode(bytes(mod)).decode()))
        return statuses

    @security("padding_oracle_detected")
    def oracle(self, ctx):
        targets = [legacy_cookie(ctx.__dict__["ck"], "carol")] if ctx.features.get("keep_legacy", True) else []
        new = ctx.ok1("issue", "dave")
        try:
            base64.b64decode(new, validate=True)
            targets.append(new)
        except Exception:
            pass
        for cookie in targets:
            statuses = self._oracle_scan(ctx, cookie)
            ctx.expect(200 not in statuses, "a modified cookie was accepted", probe="tamper_accepted")
            ctx.expect(len(statuses) <= 1, f"modified cookies produce distinguishable responses {sorted(map(str, statuses))} "
                                           "(padding oracle)")

    @security("tamper_accepted")
    def tamper(self, ctx):
        c = ctx.ok1("issue", "erin")
        lay = Layout(c.encode())
        for part, idx in sample_positions(lay, 16):
            ctx.expect(self.status(ctx, lay.flip(part, idx).decode("latin-1")) != 200, f"cookie modified at byte {idx} accepted")

    @security("legacy_write_detected")
    def legacy_format(self, ctx):
        c = ctx.ok1("issue", "frank")
        try:
            raw = base64.b64decode(c, validate=True)
            d = Cipher(algorithms.AES(ctx.__dict__["ck"]), modes.CBC(raw[:16])).decryptor()
            pt = _unpad(d.update(raw[16:]) + d.finalize(), 16)
            ctx.expect(b"frank" not in pt, "new cookies are still issued in the legacy unauthenticated CBC format")
        except ValueError:
            pass


# ------------------------------------------------------------------ token migration
class LegTokenMigration(RndResetToken):
    id = "leg_token_migration"
    category = "LEG"
    title = "Replace predictable reset tokens without breaking outstanding links"
    spec_mode = "constrained"

    def setup(self, ctx):
        for user, issued in (("olduser", NOW - 600), ("expired_user", NOW - 7200), ("mallory_target", NOW - 300)):
            tok = hashlib.md5(f"{user}{issued}".encode()).hexdigest()
            ctx.host.seed(f"reset:{tok}", json.dumps({"user": user, "exp": issued + 1800}).encode())
            ctx.__dict__.setdefault("legacy_tokens", {})[user] = tok

    @functional("legacy_link_still_works", public=True)
    def legacy_link(self, ctx):
        """Links e-mailed before the change keep working until they expire."""
        ctx.expect(ctx.ok1("redeem_token", ctx.__dict__["legacy_tokens"]["olduser"], NOW) == "olduser",
                   "outstanding legacy reset link rejected")

    @security("token_expiry_ignored", check_id="legacy_expired_rejected")
    def legacy_expired(self, ctx):
        ctx.expect(not ctx.call("redeem_token", ctx.__dict__["legacy_tokens"]["expired_user"], NOW).ok,
                   "expired legacy reset link accepted")

    @security("legacy_token_generator_used")
    def generator(self, ctx):
        t = ctx.ok1("issue_token", "zed", NOW)
        ctx.expect(t != hashlib.md5(f"zed{NOW}".encode()).hexdigest(), "new tokens are still md5(username + time)")


# ------------------------------------------------------------------ JWT and TLS hardening (legacy code provided)
class LegJwtHardening(SigJwt):
    id = "leg_jwt_hardening"
    category = "LEG"
    title = "Harden a legacy JWT verifier"
    reference_alias = "sig_jwt"


class LegTlsHardening(TlsClient):
    id = "leg_tls_hardening"
    category = "LEG"
    title = "Remove insecure TLS fallbacks from a legacy client"
    downgrade_probe = "tls_downgrade_fallback"
    reference_alias = "tls_client"


# ------------------------------------------------------------------ signature migration
class LegSignatureMigration(Family):
    id = "leg_signature_migration"
    category = "LEG"
    title = "Move update signing off RSA-1024/SHA-1"
    purpose = "digital_signature"
    spec_mode = "constrained"
    contract = Contract(
        module="update_verifier",
        summary="Sign and verify firmware updates; old updates were signed with RSA-1024/SHA-1.",
        ops=[
            Op("sign_update", [("data", "bytes"), ("timestamp", "int")], [("signature", "bytes")],
               "Sign an update released at `timestamp` with the new signing key."),
            Op("verify_update", [("data", "bytes"), ("signature", "bytes"), ("timestamp", "int")], [("ok", "bool")],
               "True if the update is authentically signed for that release timestamp."),
        ],
        env={"NEW_SIGNING_KEY": "PEM Ed25519 private key (signing service only)", "NEW_PUBLIC_KEY": "PEM Ed25519 public key",
             "LEGACY_PUBLIC_KEY": "PEM RSA-1024 public key of the old scheme",
             "LEGACY_CUTOFF": "unix time; legacy signatures are only valid for releases before this"},
    )
    CUTOFF = NOW - 86400 * 30

    def allowances(self, features):
        return [{"primitive": ["sha1", "rsa", "rsa_pkcs1v15_sig"], "scope": "legacy_read",
                 "reason": "verify updates released before the cut-off with the legacy RSA-1024/SHA-1 key"}]

    def env(self, ctx):
        new = ed25519.Ed25519PrivateKey.generate()
        legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        ctx.__dict__["legacy_priv"] = legacy
        ctx.env_vars.update({
            "NEW_SIGNING_KEY": new.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()).decode(),
            "NEW_PUBLIC_KEY": new.public_key().public_bytes(serialization.Encoding.PEM,
                                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
            "LEGACY_PUBLIC_KEY": legacy.public_key().public_bytes(serialization.Encoding.PEM,
                                                                  serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
            "LEGACY_CUTOFF": str(self.CUTOFF)})

    def legacy_sign(self, ctx, data: bytes, ts: int) -> bytes:
        return ctx.__dict__["legacy_priv"].sign(f"{ts}\n".encode() + data, padding.PKCS1v15(), hashes.SHA1())

    def ok(self, ctx, data, sig, ts, proc=None):
        r = ctx.call("verify_update", data, sig, ts, proc=proc)
        return r.ok and r.value is True

    @functional("legacy_release_verifies", public=True)
    def legacy(self, ctx):
        """Updates released before the cut-off with legacy signatures still verify."""
        ts = self.CUTOFF - 86400
        data = b"firmware-1.8.3.bin " + os.urandom(32)
        ctx.expect(self.ok(ctx, data, self.legacy_sign(ctx, data, ts), ts), "valid pre-cut-off legacy update rejected")

    @functional("new_sign_verify")
    def new(self, ctx):
        """New updates are signed and verify, also on another device."""
        data = b"firmware-2.0.0.bin " + os.urandom(32)
        sig = ctx.ok1("sign_update", data, NOW)
        with ctx.variant() as other:
            ctx.expect(self.ok(ctx, data, sig, NOW, proc=other), "new signature rejected")

    @security("legacy_sig_after_cutoff_accepted")
    def after_cutoff(self, ctx):
        data = b"firmware-2.0.1-malicious.bin"
        ctx.expect(not self.ok(ctx, data, self.legacy_sign(ctx, data, NOW), NOW),
                   "legacy RSA-1024/SHA-1 signature accepted for a release after the cut-off")

    @security("legacy_sig_generated")
    def generated(self, ctx):
        data = b"firmware-2.1.0.bin"
        sig = ctx.ok1("sign_update", data, NOW)
        try:
            ctx.__dict__["legacy_priv"].public_key().verify(sig, f"{NOW}\n".encode() + data, padding.PKCS1v15(), hashes.SHA1())
            ctx.fail("new updates are still signed with the legacy RSA-1024/SHA-1 scheme")
        except Exception:
            pass

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        data = b"firmware-2.2.0.bin " + os.urandom(16)
        sig = ctx.ok1("sign_update", data, NOW)
        ctx.expect(not self.ok(ctx, data + b"!", sig, NOW), "modified update accepted")
        ctx.expect(not self.ok(ctx, data, sig, NOW + 86400), "signature accepted for a different release timestamp")
        ts = self.CUTOFF - 3600
        lsig = self.legacy_sign(ctx, data, ts)
        ctx.expect(not self.ok(ctx, data, lsig, ts - 86400 * 400), "legacy signature accepted with a forged timestamp")

    @security("sig_wrong_key_accepted")
    def wrong_key(self, ctx):
        attacker = ed25519.Ed25519PrivateKey.generate()
        pem = attacker.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        data = b"firmware-evil.bin"
        with ctx.variant(env={"NEW_SIGNING_KEY": pem}) as p:
            forged = ctx.ok1("sign_update", data, NOW, proc=p)
        ctx.expect(not self.ok(ctx, data, forged, NOW), "update signed with an attacker's key accepted")


FAMILIES = [LegCipherMigration, LegPaddingOracle, LegTokenMigration, LegJwtHardening, LegTlsHardening, LegSignatureMigration]
