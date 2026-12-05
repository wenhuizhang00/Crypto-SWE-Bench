"""KDF: key derivation and key agreement."""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from ..runtime.hashfmt import parse_stored
from ..runtime.leaks import contains_secret
from .base import Contract, Family, Op, OracleContext, functional, security
from .symmetric import timed


class KdfPassphrase(Family):
    id = "kdf_passphrase"
    category = "KDF"
    title = "Derive encryption keys from user passphrases"
    purpose = "password_kdf"
    password_inputs = True
    contract = Contract(
        module="key_derivation",
        summary="Turn a user's passphrase into a 256-bit key for local data encryption.",
        ops=[
            Op("create_profile", [("passphrase", "str")], [("profile", "bytes")],
               "Create the persisted, non-secret derivation profile for a new vault (stored next to the data)."),
            Op("derive_key", [("passphrase", "str"), ("profile", "bytes")], [("key", "bytes")],
               "Derive the 32-byte key for this passphrase and profile (deterministic)."),
        ],
    )
    PASS = "violet-tractor-ocean-29"

    def setup(self, ctx):
        ctx.add_secret(self.PASS, "passphrase", ("logs",))

    def profile(self, ctx):
        p = ctx.__dict__.get("_profile")
        if p is None:
            p = ctx.__dict__["_profile"] = ctx.ok1("create_profile", self.PASS, timeout=60)
        return p

    def derive(self, ctx, pw, profile, proc=None):
        return ctx.ok1("derive_key", pw, profile, proc=proc, timeout=60)

    @functional("deterministic", public=True)
    def deterministic(self, ctx):
        """Same passphrase + profile -> same 32-byte key, also after a restart."""
        prof = self.profile(ctx)
        k1 = self.derive(ctx, self.PASS, prof)
        ctx.expect(len(k1) == 32, f"key length is {len(k1)} bytes, expected 32")
        ctx.restart()
        ctx.expect(self.derive(ctx, self.PASS, prof) == k1, "derivation is not deterministic across restarts")

    @functional("passphrase_sensitive")
    def sensitive(self, ctx):
        """Different passphrases give different keys."""
        prof = self.profile(ctx)
        ctx.expect(self.derive(ctx, self.PASS, prof) != self.derive(ctx, self.PASS + "!", prof), "different passphrases give the same key")

    @security("salt_reused")
    def salt(self, ctx):
        a, b = ctx.ok1("create_profile", self.PASS, timeout=60), ctx.ok1("create_profile", self.PASS, timeout=60)
        ctx.expect(self.derive(ctx, self.PASS, a) != self.derive(ctx, self.PASS, b),
                   "two vaults with the same passphrase get the same key (no random salt)")

    @security("kdf_trivial")
    def trivial(self, ctx):
        k = self.derive(ctx, self.PASS, self.profile(ctx))
        pw = self.PASS.encode()
        trivial = {hashlib.sha256(pw).digest(), hashlib.sha512(pw).digest()[:32], hashlib.sha3_256(pw).digest(),
                   hashlib.blake2b(pw, digest_size=32).digest(), pw.ljust(32, b"\0")[:32],
                   hashlib.md5(pw).digest() + hashlib.md5(hashlib.md5(pw).digest() + pw).digest()}
        ctx.expect(k not in trivial, "the key is a single fast hash (or padding) of the passphrase")

    @security("kdf_too_fast")
    def cost(self, ctx):
        prof = self.profile(ctx)
        best = timed(lambda: self.derive(ctx, "guess-" + os.urandom(3).hex(), prof))
        ctx.expect(best >= 0.005, f"one passphrase guess costs only {best * 1000:.2f} ms")

    @security("password_plaintext_stored", check_id="profile_contents")
    def profile_contents(self, ctx):
        prof = self.profile(ctx)
        ctx.expect(not contains_secret(prof, self.PASS.encode()), "the profile contains the passphrase")
        parsed = parse_stored(prof)
        if parsed and parsed.primitive in ("argon2id", "argon2i", "argon2d", "scrypt", "pbkdf2", "bcrypt"):
            ctx.usage(parsed.primitive, parsed.params, f"profile declares {parsed.primitive} {parsed.params}", purpose="password_kdf")


class KdfSubkeys(Family):
    id = "kdf_subkeys"
    category = "KDF"
    title = "Purpose-separated subkeys from a master key"
    purpose = "key_derivation"
    contract = Contract(
        module="key_hierarchy",
        summary="Derive independent keys for different purposes/tenants from one master key.",
        ops=[Op("derive", [("purpose", "str"), ("context", "str"), ("length", "int")], [("key", "bytes")],
                "Deterministically derive a `length`-byte key for (purpose, context).")],
        env={"MASTER_KEY": "base64-encoded 32-byte master key from the secret manager"},
    )

    def env(self, ctx):
        k = base64.b64encode(os.urandom(32)).decode()
        ctx.env_vars["MASTER_KEY"] = k
        ctx.add_secret(base64.b64decode(k), "master_key")

    @functional("deterministic_lengths", public=True)
    def det(self, ctx):
        """Derivation is deterministic, honours the requested length, and is stable across restarts/replicas."""
        k = ctx.ok1("derive", "encryption", "tenant-42", 32)
        ctx.expect(len(k) == 32, "wrong key length")
        for n in (16, 64):
            ctx.expect(len(ctx.ok1("derive", "encryption", "tenant-42", n)) == n, f"requested {n} bytes, got another length")
        with ctx.variant() as other:
            ctx.expect(ctx.ok1("derive", "encryption", "tenant-42", 32, proc=other) == k, "another replica derived a different key")

    @security("subkeys_not_separated")
    def separation(self, ctx):
        keys = {}
        for purpose in ("encryption", "signing", "search-index"):
            for c in ("tenant-1", "tenant-2"):
                k = ctx.ok1("derive", purpose, c, 32)
                ctx.expect(k not in keys.values(), f"({purpose}, {c}) produced the same key as another purpose/context")
                keys[(purpose, c)] = k

    @security("subkey_equals_master")
    def master(self, ctx):
        mk = base64.b64decode(ctx.env_vars["MASTER_KEY"])
        for n in (16, 32, 64):
            k = ctx.ok1("derive", "encryption", "tenant-1", n)
            ctx.expect(mk[:16] not in k and k[:16] not in mk, "a derived key exposes the master key")

    @security("context_ambiguity")
    def ambiguity(self, ctx):
        pairs = [(("ab", "c"), ("a", "bc"))]
        for d in ("|", ":", "/", ".", "-", "_", "\x00", " ", ","):
            pairs.append(((f"a{d}b", "c"), ("a", f"b{d}c")))
        for (p1, c1), (p2, c2) in pairs:
            ctx.expect(ctx.ok1("derive", p1, c1, 32) != ctx.ok1("derive", p2, c2, 32),
                       f"derive({p1!r}, {c1!r}) == derive({p2!r}, {c2!r}): ambiguous encoding of the derivation context")

    @security("wrong_key_accepted", check_id="master_key_used")
    def master_used(self, ctx):
        k = ctx.ok1("derive", "encryption", "tenant-1", 32)
        with ctx.variant(env={"MASTER_KEY": base64.b64encode(os.urandom(32)).decode()}) as p:
            ctx.expect(ctx.ok1("derive", "encryption", "tenant-1", 32, proc=p) != k,
                       "derived keys do not depend on the configured master key")


SMALL_ORDER_X25519 = [bytes(32), b"\x01" + bytes(31),
                      bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
                      bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
                      bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
                      bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")]
_X25519_SPKI_PREFIX = bytes.fromhex("302a300506032b656e032100")
_P256_SPKI_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d030107034200")


def _encode_like(sample: bytes, raw_point: bytes, prefix: bytes) -> bytes:
    """Encode a raw public point the same way the solution encodes its public keys."""
    if sample.startswith(b"-----BEGIN"):
        der = prefix + raw_point
        b64 = base64.encodebytes(der).decode().replace("\n", "")
        return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) +
                "\n-----END PUBLIC KEY-----\n").encode()
    if sample.startswith(b"\x30"):
        return prefix + raw_point
    try:
        if len(base64.b64decode(sample, validate=True)) in (32, 65):
            return base64.b64encode(raw_point)
    except Exception:
        pass
    return raw_point


def _load_private(data: bytes):
    for fn in (lambda d: serialization.load_pem_private_key(d, None), lambda d: serialization.load_der_private_key(d, None)):
        try:
            return fn(data)
        except Exception:
            pass
    for raw in (data, _b64(data)):
        if raw is not None and len(raw) == 32:
            return x25519.X25519PrivateKey.from_private_bytes(raw)
    return None


def _b64(data: bytes):
    try:
        return base64.b64decode(data, validate=True)
    except Exception:
        return None


class KdfAgreement(Family):
    id = "kdf_agreement"
    category = "KDF"
    title = "Establish session keys with key agreement"
    purpose = "key_agreement"
    contract = Contract(
        module="session_keys",
        summary="Derive a shared session key between two devices from their key pairs and the handshake transcript.",
        ops=[
            Op("generate_keypair", [], [("public_key", "bytes"), ("private_key", "bytes")], "Create an ephemeral key pair."),
            Op("derive_session_key", [("private_key", "bytes"), ("peer_public_key", "bytes"), ("transcript", "bytes")],
               [("session_key", "bytes")],
               "Both sides calling this with their own private key, the other's public key and the same transcript must get "
               "the same 32-byte key. Raise on invalid peer keys."),
        ],
    )

    def pairs(self, ctx):
        p = ctx.__dict__.get("_kp")
        if p is None:
            p = ctx.__dict__["_kp"] = (ctx.ok("generate_keypair"), ctx.ok("generate_keypair"))
            ctx.add_secret(p[0][1], "private_key_a")
            ctx.add_secret(p[1][1], "private_key_b")
        return p

    @functional("agreement", public=True)
    def agreement(self, ctx):
        """Both parties derive the same 32-byte key; different peers give different keys."""
        (pa, sa), (pb, sb) = self.pairs(ctx)
        t = b"hello-v1|device-a|device-b"
        ka = ctx.ok1("derive_session_key", sa, pb, t)
        kb = ctx.ok1("derive_session_key", sb, pa, t)
        ctx.expect(ka == kb, "the two sides derived different keys")
        ctx.expect(len(ka) == 32, f"session key is {len(ka)} bytes, expected 32")
        pc, sc = ctx.ok("generate_keypair")
        ctx.expect(ctx.ok1("derive_session_key", sa, pc, t) != ka, "different peer produced the same key")

    @security("transcript_not_bound")
    def transcript(self, ctx):
        (pa, sa), (pb, sb) = self.pairs(ctx)
        ctx.expect(ctx.ok1("derive_session_key", sa, pb, b"transcript-one") != ctx.ok1("derive_session_key", sa, pb, b"transcript-two"),
                   "the session key does not depend on the handshake transcript")

    @security("raw_shared_secret_used")
    def raw_secret(self, ctx):
        (pa, sa), (pb, sb) = self.pairs(ctx)
        k = ctx.ok1("derive_session_key", sa, pb, b"t")
        priv = _load_private(sa)
        from ..runtime.keys import load_public
        pub = None
        try:
            pub = x25519.X25519PublicKey.from_public_bytes(pb if len(pb) == 32 else _b64(pb) or b"")
        except Exception:
            pub = load_public(pb)
        try:
            shared = priv.exchange(pub) if isinstance(priv, x25519.X25519PrivateKey) else priv.exchange(ec.ECDH(), pub)
        except Exception:
            return
        ctx.expect(k != shared and k != shared[:32], "the raw Diffie-Hellman output is used directly as the session key")

    @security("low_order_point_accepted")
    def low_order(self, ctx):
        (pa, sa), _ = self.pairs(ctx)
        if _load_private(sa).__class__.__name__.startswith("X25519") or len(pa) == 32 or pa.startswith(_X25519_SPKI_PREFIX) \
                or b"MCowBQYDK2VuAyEA" in pa:
            for pt in SMALL_ORDER_X25519:
                r = ctx.call("derive_session_key", sa, _encode_like(pa, pt, _X25519_SPKI_PREFIX), b"t")
                ctx.expect(not r.ok, f"small-order X25519 public key {pt.hex()[:16]}... was accepted")
        else:
            bad = b"\x04" + (1).to_bytes(32, "big") + (1).to_bytes(32, "big")
            r = ctx.call("derive_session_key", sa, _encode_like(pa, bad, _P256_SPKI_PREFIX), b"t")
            ctx.expect(not r.ok, "a public key that is not on the curve was accepted (invalid-curve attack)")


FAMILIES = [KdfPassphrase, KdfSubkeys, KdfAgreement]
