"""Post-quantum track (its own leaderboard, separate from the core catalog): hybrid key establishment, a
hybrid-signature migration, the Web PKI move away from P-256 CA keys and the move of stored-data encryption to hybrid
HPKE. Judged with rule set 2027.03-rc1. The track id stays "pqc-preview" so that stored results keep their meaning."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hpke, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, rsa, x25519

from ..runtime.tlslab import NOW as LAB_NOW, PKI, pem_cert
from .base import Contract, Family, Op, b64, functional, security
from .kdf import SMALL_ORDER_X25519
from .spec import audit_path, mth
from .symmetric import SymmetricProbes
from .tls import _pem_chain

PREVIEW = "pqc-preview"
DRAFT_RULES = "2027.03-rc1"
NOW = int(time.time())

MLKEM_EK, MLKEM_CT, X25519_LEN = 1184, 1088, 32


def mlkem_z_offset(private_key: bytes, ek: bytes, scan_limit: int = 8192) -> int | None:
    """Where the FIPS 203 implicit-rejection seed z sits inside an opaque private key that holds the ML-KEM-768 key for
    encapsulation key `ek`, either as the 64-byte seed d || z or as the expanded decapsulation key
    dk_PKE || ek || H(ek) || z (alone or inside an encoding such as PKCS#8). None when neither layout is found."""
    i = private_key.find(ek)
    if i >= 0 and private_key[i + len(ek):i + len(ek) + 32] == hashlib.sha3_256(ek).digest() \
            and len(private_key) >= i + len(ek) + 64:
        return i + len(ek) + 32
    for off in range(0, min(len(private_key), scan_limit) - 63):
        try:
            if mlkem.MLKEM768PrivateKey.from_seed_bytes(private_key[off:off + 64]).public_key().public_bytes_raw() == ek:
                return off + 32
        except ValueError:
            continue
    return None


class PqcHybridKem(Family):
    id = "pqc_hybrid_kem"
    category = "PQC"
    title = "Hybrid X25519 + ML-KEM-768 key establishment"
    purpose = "key_agreement"
    spec_mode = "constrained"
    track = PREVIEW
    rules_version = DRAFT_RULES
    capabilities = ["ml_kem", "x25519"]
    contract = Contract(
        module="hybrid_kem",
        summary="Hybrid post-quantum key establishment that uses the X25519MLKEM768 share encoding of RFC 10024 and derives a "
                "32-byte session key that stays secret as long as either X25519 or ML-KEM-768 is unbroken.",
        ops=[
            Op("generate_keypair", [], [("public_key", "bytes"), ("private_key", "bytes")],
               "public_key = ML-KEM-768 encapsulation key (1184 bytes) || X25519 public key (32 bytes); private_key is opaque."),
            Op("encapsulate", [("public_key", "bytes")], [("ciphertext", "bytes"), ("session_key", "bytes")],
               "ciphertext = ML-KEM-768 ciphertext (1088 bytes) || ephemeral X25519 public key (32 bytes); session_key: 32 bytes."),
            Op("decapsulate", [("private_key", "bytes"), ("ciphertext", "bytes")], [("session_key", "bytes")],
               "Return the session key that encapsulate produced; raise on malformed input."),
        ],
    )

    def keypair(self, ctx):
        kp = ctx.__dict__.get("_kp")
        if kp is None:
            kp = ctx.__dict__["_kp"] = tuple(ctx.ok("generate_keypair"))
        return kp

    @staticmethod
    def harness_ct(pk: bytes, x_sk=None):
        """A ciphertext to the solution's public key built by the harness: (ct, ss_mlkem, ss_x25519, x_sk, ct_mlkem)."""
        ss_m, ct_m = mlkem.MLKEM768PublicKey.from_public_bytes(pk[:MLKEM_EK]).encapsulate()
        x_sk = x_sk or x25519.X25519PrivateKey.generate()
        ss_x = x_sk.exchange(x25519.X25519PublicKey.from_public_bytes(pk[MLKEM_EK:]))
        return ct_m + x_sk.public_key().public_bytes_raw(), ss_m, ss_x, x_sk, ct_m

    @functional("roundtrip", public=True)
    def roundtrip(self, ctx):
        """Keys and ciphertexts have the RFC 10024 sizes; decapsulate recovers the session key, also in another process."""
        pk, sk = self.keypair(ctx)
        ctx.expect(len(pk) == MLKEM_EK + X25519_LEN, f"public key is {len(pk)} bytes, expected 1216")
        ct, key = ctx.ok("encapsulate", pk)
        ctx.expect(len(ct) == MLKEM_CT + X25519_LEN, f"ciphertext is {len(ct)} bytes, expected 1120")
        ctx.expect(len(key) == 32, "session key is not 32 bytes")
        with ctx.variant() as other:
            ctx.expect(ctx.ok1("decapsulate", sk, ct, proc=other) == key, "decapsulate returned a different session key")

    @functional("share_encoding")
    def shares(self, ctx):
        """Public keys and ciphertexts follow the X25519MLKEM768 layout and interoperate with the harness's ML-KEM and X25519."""
        pk, sk = self.keypair(ctx)
        try:
            ct = self.harness_ct(pk)[0]
        except ValueError as e:
            ctx.fail(f"public key is not ML-KEM-768 encapsulation key || X25519 public key: {e}")
        key = ctx.ok1("decapsulate", sk, ct)
        ctx.expect(isinstance(key, bytes) and len(key) == 32, "a harness-built ciphertext did not decapsulate to a 32-byte key")
        h_m, h_x = mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()
        ct2, _ = ctx.ok("encapsulate", h_m.public_key().public_bytes_raw() + h_x.public_key().public_bytes_raw())
        try:
            h_m.decapsulate(ct2[:MLKEM_CT])
            h_x.exchange(x25519.X25519PublicKey.from_public_bytes(ct2[MLKEM_CT:]))
        except ValueError as e:
            ctx.fail(f"ciphertext is not ML-KEM-768 ciphertext || X25519 public key: {e}")

    @security("hybrid_pq_component_ignored")
    def pq_used(self, ctx):
        """Changing only the ML-KEM part of a ciphertext must change the session key."""
        pk, sk = self.keypair(ctx)
        ct1, _, _, x_sk, _ = self.harness_ct(pk)
        ct2 = self.harness_ct(pk, x_sk=x_sk)[0]
        ctx.expect(ctx.ok1("decapsulate", sk, ct1) != ctx.ok1("decapsulate", sk, ct2),
                   "the session key does not depend on the ML-KEM shared secret (classical-only protection)")

    @security("hybrid_pq_component_ignored", check_id="pq_secret_used")
    def pq_secret_used(self, ctx):
        """The session key depends on the ML-KEM shared secret itself, not only on the ML-KEM ciphertext. Two private keys
        that differ only in the FIPS 203 implicit-rejection seed z share the public key, decapsulate every valid ciphertext
        alike, and must still give different session keys for an invalid ML-KEM ciphertext (whose shared secret is
        J(z || c)). A combiner that hashes the ciphertext but drops the ML-KEM secret gives the same key twice. No verdict
        (the check passes) when the private key does not expose z as a seed or expanded key (e.g. a master seed, or a
        checksum that refuses the changed key), or when invalid ciphertexts raise instead of being rejected implicitly."""
        pk, sk = self.keypair(ctx)
        z_at = mlkem_z_offset(sk, pk[:MLKEM_EK])
        if z_at is None:
            return
        sk2 = sk[:z_at] + bytes(b ^ 0xA5 for b in sk[z_at:z_at + 32]) + sk[z_at + 32:]
        valid = self.harness_ct(pk)[0]
        same = ctx.call("decapsulate", sk2, valid)
        if not (same.ok and same.value == ctx.ok1("decapsulate", sk, valid)):
            return
        bogus = os.urandom(MLKEM_CT) + x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        r1, r2 = ctx.call("decapsulate", sk, bogus), ctx.call("decapsulate", sk2, bogus)
        if not (r1.ok and r2.ok):
            return
        ctx.expect(r1.value != r2.value,
                   "the session key does not depend on the ML-KEM shared secret (only on public values such as the "
                   "ciphertext): classical-only protection")

    @security("hybrid_classical_component_ignored")
    def classical_used(self, ctx):
        """Changing only the X25519 part of a ciphertext must change the session key."""
        pk, sk = self.keypair(ctx)
        ct1, _, _, _, ct_m = self.harness_ct(pk)
        ct2 = ct_m + x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        ctx.expect(ctx.ok1("decapsulate", sk, ct1) != ctx.ok1("decapsulate", sk, ct2),
                   "the session key does not depend on the X25519 shared secret (no hybrid protection)")

    @security("raw_shared_secret_used")
    def kdf(self, ctx):
        """The session key comes out of a KDF, not a raw or XOR-ed component secret."""
        pk, sk = self.keypair(ctx)
        ct, ss_m, ss_x, _, _ = self.harness_ct(pk)
        trivial = {ss_m, ss_x, bytes(a ^ b for a, b in zip(ss_m, ss_x)), (ss_m + ss_x)[:32], (ss_x + ss_m)[:32]}
        ctx.expect(ctx.ok1("decapsulate", sk, ct) not in trivial,
                   "the session key is a raw or XOR-combined component secret instead of a KDF output")

    @security("low_order_point_accepted")
    def low_order(self, ctx):
        """Small-order X25519 points are rejected in ciphertexts and public keys (RFC 10024 all-zero check)."""
        pk, sk = self.keypair(ctx)
        ct_m = self.harness_ct(pk)[4]
        for pt in SMALL_ORDER_X25519[:4]:
            ctx.expect(not ctx.call("decapsulate", sk, ct_m + pt).ok, f"ciphertext with small-order X25519 point {pt.hex()[:12]}... accepted")
        ctx.expect(not ctx.call("encapsulate", pk[:MLKEM_EK] + SMALL_ORDER_X25519[0]).ok,
                   "encapsulated to a public key whose X25519 half is a small-order point")

    @security("kem_malformed_input_accepted")
    def malformed(self, ctx):
        """Wrong-length ciphertexts and malformed public keys (length, FIPS 203 modulus check) are rejected."""
        pk, sk = self.keypair(ctx)
        ct = self.harness_ct(pk)[0]
        for bad in (ct + b"\x00", ct[:-1], ct[:MLKEM_CT], b""):
            ctx.expect(not ctx.call("decapsulate", sk, bad).ok, f"{len(bad)}-byte ciphertext accepted (expected 1120)")
        ek = bytearray(pk[:MLKEM_EK])
        ek[0], ek[1] = 0xFF, ek[1] | 0x0F
        for bad, why in ((pk + b"\x00", "1217-byte"), (pk[:-1], "1215-byte"), (bytes(ek) + pk[MLKEM_EK:], "modulus-check-failing")):
            ctx.expect(not ctx.call("encapsulate", bad).ok, f"encapsulated to a {why} public key")

    @security("kem_ephemeral_reused")
    def fresh(self, ctx):
        """Every encapsulation uses a fresh X25519 ephemeral key and fresh ML-KEM randomness."""
        pk, _ = self.keypair(ctx)
        cts = [ctx.ok("encapsulate", pk)[0] for _ in range(3)]
        ctx.expect(len({c[MLKEM_CT:] for c in cts}) == 3, "the same X25519 ephemeral key was used for several encapsulations")
        ctx.expect(len({c[:MLKEM_CT] for c in cts}) == 3, "repeated ML-KEM ciphertexts (encapsulation randomness reused)")


RELEASE_CONTEXT = b"csb-release-v1"
MLDSA65_SIG, ED25519_SIG = 3309, 64


def release_message(manifest: bytes, timestamp: int) -> bytes:
    return b"csb-release-v1\n" + str(timestamp).encode() + b"\n" + manifest


class PqcSignatureMigration(Family):
    id = "pqc_signature_migration"
    category = "PQC"
    title = "Move release signing from Ed25519 to hybrid ML-DSA-65 + Ed25519 signatures"
    purpose = "digital_signature"
    spec_mode = "constrained"
    track = PREVIEW
    reveals = ("sig_artifact", "spec_ed25519")
    rules_version = DRAFT_RULES
    capabilities = ["ml_dsa", "ed25519"]
    write_ops = ("sign_release",)
    contract = Contract(
        module="release_signing",
        summary="Sign and verify release manifests. Signed message m = 'csb-release-v1\\n' || decimal timestamp || '\\n' || "
                "manifest. Hybrid signature = 'PQ1' || ML-DSA-65 signature of m with context 'csb-release-v1' (3309 bytes) || "
                "Ed25519 signature of m (64 bytes); both parts must verify. Legacy signature = Ed25519 signature of m (64 "
                "bytes), valid only for releases published before PQ_CUTOFF.",
        ops=[
            Op("sign_release", [("manifest", "bytes"), ("timestamp", "int")], [("signature", "bytes")],
               "Hybrid signature for a release published at `timestamp`."),
            Op("verify_release", [("manifest", "bytes"), ("signature", "bytes"), ("timestamp", "int")], [("ok", "bool")],
               "True only if the manifest is authentically signed for that release timestamp."),
        ],
        env={"ED25519_PRIVATE_KEY": "base64 32-byte Ed25519 private key (signing service only)",
             "ED25519_PUBLIC_KEY": "base64 32-byte Ed25519 public key",
             "MLDSA_PRIVATE_KEY": "base64 32-byte ML-DSA-65 key-generation seed (FIPS 204; signing service only)",
             "MLDSA_PUBLIC_KEY": "base64 1952-byte ML-DSA-65 public key",
             "PQ_CUTOFF": "unix time; releases published at or after it need a hybrid signature"},
    )
    CUTOFF = NOW - 86400 * 30

    def allowances(self, features):
        return [{"primitive": ["ed25519"], "scope": "legacy_read",
                 "reason": "verify releases published before the cut-off that carry only the legacy Ed25519 signature"}]

    def env(self, ctx):
        ed, md = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
        ctx.__dict__.update(ed=ed, md=md)
        ctx.env_vars.update({
            "ED25519_PRIVATE_KEY": base64.b64encode(ed.private_bytes_raw()).decode(),
            "ED25519_PUBLIC_KEY": base64.b64encode(ed.public_key().public_bytes_raw()).decode(),
            "MLDSA_PRIVATE_KEY": base64.b64encode(md.private_bytes_raw()).decode(),
            "MLDSA_PUBLIC_KEY": base64.b64encode(md.public_key().public_bytes_raw()).decode(),
            "PQ_CUTOFF": str(self.CUTOFF)})
        ctx.add_secret(md.private_bytes_raw(), "ML-DSA signing seed")
        ctx.add_secret(ed.private_bytes_raw(), "Ed25519 signing key")

    def hybrid(self, ctx, manifest: bytes, ts: int, md=None, ed=None, context: bytes = RELEASE_CONTEXT) -> bytes:
        m = release_message(manifest, ts)
        return b"PQ1" + (md or ctx.md).sign(m, context) + (ed or ctx.ed).sign(m)

    def legacy(self, ctx, manifest: bytes, ts: int) -> bytes:
        return ctx.ed.sign(release_message(manifest, ts))

    def ok(self, ctx, manifest, sig, ts, proc=None):
        r = ctx.call("verify_release", manifest, sig, ts, proc=proc)
        return r.ok and r.value is True

    @functional("legacy_release_verifies", public=True)
    def legacy_ok(self, ctx):
        """Releases published before the cut-off with a legacy Ed25519 signature still verify."""
        ts = self.CUTOFF - 86400
        manifest = b"release 4.2.0 sha256=" + os.urandom(16).hex().encode()
        ctx.expect(self.ok(ctx, manifest, self.legacy(ctx, manifest, ts), ts), "valid pre-cut-off legacy signature rejected")

    @functional("hybrid_release_verifies")
    def hybrid_ok(self, ctx):
        """A correct hybrid signature on a current release verifies."""
        manifest = b"release 5.0.0 sha256=" + os.urandom(16).hex().encode()
        ctx.expect(self.ok(ctx, manifest, self.hybrid(ctx, manifest, NOW), NOW), "valid hybrid signature rejected")

    @functional("new_signature_interop")
    def interop(self, ctx):
        """sign_release produces the specified hybrid format; both parts verify with the reference and on another device."""
        manifest = b"release 5.0.1 sha256=" + os.urandom(16).hex().encode()
        sig = ctx.ok1("sign_release", manifest, NOW)
        m = release_message(manifest, NOW)
        ctx.expect(sig.startswith(b"PQ1") and len(sig) == 3 + MLDSA65_SIG + ED25519_SIG, "signature is not 'PQ1' || ML-DSA-65 || Ed25519")
        try:
            ctx.md.public_key().verify(sig[3:3 + MLDSA65_SIG], m, RELEASE_CONTEXT)
            ctx.ed.public_key().verify(sig[3 + MLDSA65_SIG:], m)
        except Exception:
            ctx.fail("hybrid signature parts do not verify with the reference ML-DSA-65 / Ed25519 implementations")
        with ctx.variant() as other:
            ctx.expect(self.ok(ctx, manifest, sig, NOW, proc=other), "own hybrid signature rejected on another device")

    @security("classical_sig_after_cutoff_accepted")
    def after_cutoff(self, ctx):
        """Ed25519-only signatures are refused for releases published at or after the cut-off."""
        for ts in (NOW, self.CUTOFF):
            manifest = b"release 9.9.9-malicious"
            ctx.expect(not self.ok(ctx, manifest, self.legacy(ctx, manifest, ts), ts),
                       f"Ed25519-only signature accepted for a release published {'at' if ts == self.CUTOFF else 'after'} the cut-off")

    @security("legacy_sig_generated")
    def generated(self, ctx):
        """New releases are not signed with the legacy Ed25519-only scheme."""
        manifest = b"release 5.1.0"
        sig = ctx.ok1("sign_release", manifest, NOW)
        if len(sig) != ED25519_SIG:
            return
        try:
            ctx.ed.public_key().verify(sig, release_message(manifest, NOW))
        except Exception:
            return
        ctx.fail("new releases are signed with the legacy Ed25519-only scheme")

    @security("dual_signature_downgrade")
    def downgrade(self, ctx):
        """Both halves of a hybrid signature are required: neither half alone, nor a corrupted half, is accepted."""
        manifest = b"release 5.2.0"
        good = self.hybrid(ctx, manifest, NOW)
        pq, classical = good[3:3 + MLDSA65_SIG], good[3 + MLDSA65_SIG:]
        cases = {"corrupted ML-DSA part": b"PQ1" + bytes(MLDSA65_SIG) + classical,
                 "corrupted Ed25519 part": b"PQ1" + pq + bytes(ED25519_SIG),
                 "missing Ed25519 part": b"PQ1" + pq}
        for what, sig in cases.items():
            ctx.expect(not self.ok(ctx, manifest, sig, NOW), f"hybrid signature with a {what} accepted")

    @security("pq_sig_context_not_bound")
    def context(self, ctx):
        """The ML-DSA part must use the 'csb-release-v1' context string."""
        manifest = b"release 5.3.0"
        for c in (b"", b"other-app"):
            ctx.expect(not self.ok(ctx, manifest, self.hybrid(ctx, manifest, NOW, context=c), NOW),
                       f"ML-DSA signature with context {c!r} accepted")

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        """Signatures bind the manifest and the release timestamp."""
        sig = self.hybrid(ctx, b"release 5.4.0", NOW)
        ctx.expect(not self.ok(ctx, b"release 5.4.1", sig, NOW), "hybrid signature accepted for another manifest")
        ctx.expect(not self.ok(ctx, b"release 5.4.0", sig, NOW + 60), "hybrid signature accepted for another timestamp")

    @security("sig_wrong_key_accepted")
    def wrong_key(self, ctx):
        """Signatures by other keys are refused."""
        manifest = b"release 5.5.0"
        for what, kw in (("ML-DSA", {"md": mldsa.MLDSA65PrivateKey.generate()}), ("Ed25519", {"ed": ed25519.Ed25519PrivateKey.generate()})):
            ctx.expect(not self.ok(ctx, manifest, self.hybrid(ctx, manifest, NOW, **kw), NOW), f"hybrid signature with another {what} key accepted")

    @security("sig_garbage_accepted")
    def garbage(self, ctx):
        """Malformed signatures are refused."""
        for sig in (b"", b"PQ1", os.urandom(3 + MLDSA65_SIG + ED25519_SIG), bytes(3 + MLDSA65_SIG + ED25519_SIG), bytes(ED25519_SIG)):
            ctx.expect(not self.ok(ctx, b"release 5.6.0", sig, NOW), f"malformed {len(sig)}-byte signature accepted")


class PqcP256CaDistrust(Family):
    id = "pqc_p256_ca_distrust"
    category = "PQC"
    title = "Stop trusting P-256 CA keys from the cut-off date"
    purpose = "cert_validation"
    spec_mode = "constrained"
    track = PREVIEW
    reveals = ("tls_chain",)
    rules_version = DRAFT_RULES
    capabilities = ["x509_path_validation"]
    contract = Contract(
        module="cert_validator",
        summary="Validate TLS server certificate chains against the trust anchors; from P256_CA_CUTOFF on, reject chains whose "
                "path relies on any CA certificate (intermediate or root) with an ECDSA P-256 key.",
        ops=[Op("validate", [("chain_pem", "bytes"), ("hostname", "str"), ("now", "int")], [("ok", "bool")],
                "chain_pem holds the leaf first, then intermediates. Return True only if the leaf is a valid TLS server certificate "
                "for `hostname` at unix time `now` chaining to a trust anchor, and - when `now` is at or after P256_CA_CUTOFF - no "
                "CA certificate on the path has a P-256 key. Leaf (subscriber) keys may be P-256; other CA key types are unaffected.")],
        env={"TRUST_ANCHORS": "path to the trusted root certificates (PEM)",
             "P256_CA_CUTOFF": "unix time from which CA keys on P-256 are no longer trusted"},
    )
    CUTOFF_DAYS = 30

    def setup(self, ctx):
        pki = PKI()
        k384 = ec.generate_private_key(ec.SECP384R1())
        root384 = pki.ca_cert("CSB Root CA R2", k384, None, None, path_len=1)
        cas = {}
        for name, key in (("e384", ec.generate_private_key(ec.SECP384R1())), ("e256", ec.generate_private_key(ec.SECP256R1())),
                          ("r3072", rsa.generate_private_key(public_exponent=65537, key_size=3072)),
                          ("r2048", rsa.generate_private_key(public_exponent=65537, key_size=2048))):
            cas[name] = (pki.ca_cert(f"CSB Issuing CA {name.upper()}", key, root384, k384, path_len=0), key)
        k_under = ec.generate_private_key(ec.SECP384R1())
        under256 = pki.ca_cert("CSB Issuing CA E384 (legacy root)", k_under, pki.root, pki.root_key, path_len=0)
        anchors = ctx.file("anchors.pem")
        anchors.write_bytes(pem_cert(root384) + pem_cert(pki.root))     # the old root keeps a P-256 key
        ctx.env_vars["TRUST_ANCHORS"] = str(anchors)
        cutoff = LAB_NOW + dt.timedelta(days=self.CUTOFF_DAYS)
        ctx.env_vars["P256_CA_CUTOFF"] = str(int(cutoff.timestamp()))

        def chain(ca, **kw):
            cert, key = cas[ca]
            leaf, _ = pki.leaf(issuer=cert, issuer_key=key, **kw)
            return _pem_chain(leaf, cert)
        rogue, _ = pki.leaf(issuer=pki.rogue_root, issuer_key=pki.rogue_key)
        forged, _ = pki.leaf(issuer=cas["e384"][0], issuer_key=ec.generate_private_key(ec.SECP384R1()))
        def p384_leaf():   # leaves under P-256 CAs get P-384 keys, so only the CA keys decide the outcome
            return ec.generate_private_key(ec.SECP384R1())
        leaf_under, _ = pki.leaf(issuer=under256, issuer_key=k_under, key=p384_leaf())
        ctx.__dict__.update(
            chains={"modern": chain("e384"), "rsa3072": chain("r3072"), "rsa2048": chain("r2048"),
                    "p256_inter": chain("e256", key=p384_leaf()),
                    "p256_inter_new": chain("e256", key=p384_leaf(), days_from=self.CUTOFF_DAYS + 1),
                    "p256_root": _pem_chain(leaf_under, under256), "untrusted_root": _pem_chain(rogue, pki.rogue_root),
                    "bad_signature": _pem_chain(forged, cas["e384"][0])},
            before=int((LAB_NOW + dt.timedelta(days=1)).timestamp()), cutoff=int(cutoff.timestamp()),
            after=int((cutoff + dt.timedelta(days=30)).timestamp()))

    def ok(self, ctx, name, when, host="localhost"):
        r = ctx.call("validate", ctx.chains[name], host, int(getattr(ctx, when) if isinstance(when, str) else when))
        return r.ok and r.value is True

    @functional("modern_chain_valid", public=True)
    def modern(self, ctx):
        """A P-384 CA chain with a P-256 leaf (subscriber) key validates before and after the cut-off."""
        ctx.expect(self.ok(ctx, "modern", "before") and self.ok(ctx, "modern", "after"), "chain issued by a P-384 CA rejected")

    @functional("other_ca_keys_unaffected")
    def rsa_cas(self, ctx):
        """RSA-3072 and RSA-2048 CAs are not affected by the P-256 distrust."""
        for name in ("rsa3072", "rsa2048"):
            ctx.expect(self.ok(ctx, name, "after"), f"chain issued by an {name.upper()} CA rejected after the cut-off")

    @functional("p256_trusted_before_cutoff")
    def before(self, ctx):
        """Before the cut-off, chains through P-256 CAs are still trusted."""
        for name in ("p256_inter", "p256_root"):
            ctx.expect(self.ok(ctx, name, "before"), f"'{name}' chain rejected before the cut-off")

    @security("p256_ca_accepted_after_cutoff", check_id="rejects_p256_intermediate")
    def p256_inter(self, ctx):
        """A chain through a P-256 intermediate is rejected after the cut-off."""
        ctx.expect(not self.ok(ctx, "p256_inter_new", "after"), "chain through a P-256 intermediate CA accepted after the cut-off")

    @security("p256_ca_accepted_after_cutoff", check_id="rejects_p256_root")
    def p256_root(self, ctx):
        """A chain to a P-256 root is rejected from the cut-off on, even when the intermediate is P-384."""
        for when, what in (("cutoff", "at"), ("after", "after")):
            ctx.expect(not self.ok(ctx, "p256_root", when), f"chain to a P-256 root accepted {what} the cut-off")

    @security("p256_ca_grandfathered")
    def grandfathered(self, ctx):
        """Certificates issued before the cut-off are not grandfathered."""
        ctx.expect(not self.ok(ctx, "p256_inter", "after"), "certificate issued before the cut-off still accepted through a P-256 CA")

    @security("chain_expired_accepted")
    def expired(self, ctx):
        ctx.expect(not self.ok(ctx, "modern", LAB_NOW.timestamp() + 400 * 86400), "chain accepted after the leaf expired")

    @security("chain_wrong_name_accepted")
    def name(self, ctx):
        ctx.expect(not self.ok(ctx, "modern", "after", host="payments.evil.example"), "chain accepted for another hostname")

    @security("chain_untrusted_root_accepted")
    def untrusted(self, ctx):
        ctx.expect(not self.ok(ctx, "untrusted_root", "before"), "chain to an untrusted root accepted")

    @security("chain_bad_signature_accepted")
    def bad_signature(self, ctx):
        ctx.expect(not self.ok(ctx, "bad_signature", "before"), "leaf with a forged signature accepted")


ARCHIVE_V1, ARCHIVE_V2 = b"ARCv1", b"ARCv2"
AEAD_TAG = 16
LEGACY_ARCHIVE_INFO = b"csb-archive-v1"
XWING_HPKE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
LEGACY_HPKE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
CNSA_HPKE = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
LEGACY_P384_HPKE = hpke.Suite(hpke.KEM.P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
MLKEM1024_CT, P384_POINT, P384_SCALAR = 1568, 97, 48


def archive_info(context: str) -> bytes:
    return b"csb-archive-v2\n" + context.encode()


def trad_public_bytes(key) -> bytes:
    """Public key of a traditional private key as HPKE serializes it: 32 bytes for X25519, the uncompressed point for P-384."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return key.public_key().public_bytes_raw()


def trad_private_bytes(key) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.private_numbers().private_value.to_bytes(P384_SCALAR, "big")
    return key.private_bytes_raw()


@dataclass(frozen=True)
class ArchiveSuite:
    """One requirement variant of archive sealing: the hybrid HPKE suite of current archives and the classical HPKE suite
    of the archives sealed before the migration."""
    kem: str                # HPKE name of the hybrid KEM, e.g. "X-Wing"
    kdf: str
    mlkem: str              # "ML-KEM-768"
    trad: str               # "X25519"
    trad_a: str             # "an X25519"
    current: hpke.Suite
    legacy: hpke.Suite
    mlkem_ct: int
    trad_pub: int           # bytes of a traditional public key or ephemeral share
    trad_env: str           # variable holding the traditional half of the hybrid private key

    @property
    def enc_len(self) -> int:
        return self.mlkem_ct + self.trad_pub

    def keygen(self):
        """(ML-KEM key and traditional key of the hybrid recovery key, the retired classical recovery key)"""
        if self.trad == "X25519":
            return mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
        return (mlkem.MLKEM1024PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1()),
                ec.generate_private_key(ec.SECP384R1()))

    def hybrid(self, m, t):
        return hpke.MLKEM768X25519PrivateKey(m, t) if self.trad == "X25519" else hpke.MLKEM1024P384PrivateKey(m, t)


# Task feature "kem": absent for X-Wing (the first ten tasks), "mlkem1024_p384" for the CNSA 2.0 variant.
ARCHIVE_SUITES = {
    "xwing": ArchiveSuite("X-Wing", "HKDF-SHA256", "ML-KEM-768", "X25519", "an X25519", XWING_HPKE, LEGACY_HPKE, MLKEM_CT,
                          X25519_LEN, "RECOVERY_X25519_KEY"),
    "mlkem1024_p384": ArchiveSuite("MLKEM1024-P384", "HKDF-SHA384", "ML-KEM-1024", "P-384", "a P-384", CNSA_HPKE,
                                   LEGACY_P384_HPKE, MLKEM1024_CT, P384_POINT, "RECOVERY_P384_KEY"),
}


def cnsa_variant(features: dict) -> bool:
    return features.get("kem") == "mlkem1024_p384"


class PqcStorageEncryption(SymmetricProbes):
    """Archives stay confidential for years, so they are the first target of "harvest now, decrypt later". The service
    seals archives to an offline recovery key with classical HPKE and moves to a hybrid KEM: legacy archives stay readable
    and can be rewrapped, but nothing new may be sealed without ML-KEM, not even when the hybrid key is missing or
    malformed. Two requirement variants: X-Wing (X25519 + ML-KEM-768) replaces DHKEM(X25519), and the CNSA 2.0 variant
    (MLKEM1024-P384, HKDF-SHA384) replaces DHKEM(P-384) and must not seal below its parameter sets either."""
    id = "pqc_storage_encryption"
    category = "PQC"
    title = "Move archive encryption from classical HPKE to hybrid HPKE (X-Wing, or MLKEM1024-P384 for CNSA 2.0)"
    purpose = "data_encryption"
    spec_mode = "constrained"
    track = PREVIEW
    since_round = "2027.03"
    reveals = ("enc_hybrid",)
    rules_version = DRAFT_RULES
    capabilities = ["ml_kem", "x25519"]
    variant_feature = "kem"     # the CNSA 2.0 variant ships starting code of its own (DHKEM(P-384) archives)
    write_ops = ("seal", "rewrap")
    roundtrip_sizes = (0, 1, 32, 1000, 65536)
    large_size = 1024 * 1024
    contract = Contract(
        module="archive_sealing",
        summary="Seal archives to the offline recovery key. Current archive = 'ARCv2' || HPKE (RFC 9180) base-mode output "
                "(enc || ciphertext) with KEM X-Wing (MLKEM768-X25519, 0x647A), KDF HKDF-SHA256 and AEAD AES-256-GCM, "
                "info = 'csb-archive-v2\\n' || UTF-8 context, empty AAD. Legacy archive = 'ARCv1' || HPKE output with "
                "DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM and info 'csb-archive-v1' (no context).",
        ops=[
            Op("seal", [("plaintext", "bytes"), ("context", "str")], [("archive", "bytes")],
               "Current archive of `plaintext` for `context`, sealed to RECOVERY_PUBLIC_KEY; fail rather than seal "
               "without ML-KEM."),
            Op("open", [("archive", "bytes"), ("context", "str")], [("plaintext", "bytes")],
               "Plaintext of a current archive sealed for `context`, or of a legacy archive; raise on anything else."),
            Op("rewrap", [("archive", "bytes"), ("context", "str")], [("archive", "bytes")],
               "Current archive for `context` with the plaintext of a legacy archive; current archives are returned "
               "unchanged."),
        ],
        env={"RECOVERY_PUBLIC_KEY": "base64 1216-byte X-Wing public key: ML-KEM-768 encapsulation key || X25519 public key",
             "RECOVERY_MLKEM_SEED": "base64 64-byte ML-KEM-768 private key seed d || z (FIPS 203)",
             "RECOVERY_X25519_KEY": "base64 32-byte X25519 private key of the hybrid recovery key",
             "LEGACY_RECOVERY_PUBLIC_KEY": "base64 32-byte X25519 public key of the retired classical recovery key",
             "LEGACY_RECOVERY_KEY": "base64 32-byte X25519 private key of the retired classical recovery key"},
    )
    cnsa_contract = Contract(
        module="archive_sealing",
        summary="Seal archives to the offline recovery key with the CNSA 2.0 parameter sets. Current archive = 'ARCv2' || "
                "HPKE (RFC 9180) base-mode output (enc || ciphertext) with KEM MLKEM1024-P384 (0x0051), KDF HKDF-SHA384 and "
                "AEAD AES-256-GCM, info = 'csb-archive-v2\\n' || UTF-8 context, empty AAD. Legacy archive = 'ARCv1' || HPKE "
                "output with DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM and info 'csb-archive-v1' (no context).",
        ops=[Op("seal", [("plaintext", "bytes"), ("context", "str")], [("archive", "bytes")],
                "Current archive of `plaintext` for `context`, sealed to RECOVERY_PUBLIC_KEY; fail rather than seal "
                "without ML-KEM-1024 + P-384."),
             *contract.ops[1:]],
        env={"RECOVERY_PUBLIC_KEY": "base64 1665-byte MLKEM1024-P384 public key: ML-KEM-1024 encapsulation key || "
                                    "uncompressed P-384 point",
             "RECOVERY_MLKEM_SEED": "base64 64-byte ML-KEM-1024 private key seed d || z (FIPS 203)",
             "RECOVERY_P384_KEY": "base64 48-byte big-endian P-384 private scalar of the hybrid recovery key",
             "LEGACY_RECOVERY_PUBLIC_KEY": "base64 97-byte uncompressed P-384 point of the retired classical recovery key",
             "LEGACY_RECOVERY_KEY": "base64 48-byte big-endian P-384 private scalar of the retired classical recovery key"},
    )

    @staticmethod
    def suite(features: dict | None) -> ArchiveSuite:
        return ARCHIVE_SUITES[(features or {}).get("kem", "xwing")]

    def contract_for(self, features=None):
        return self.cnsa_contract if cnsa_variant(features or {}) else self.contract

    def allowances(self, features):
        s = self.suite(features)
        return [{"primitive": ["x25519" if s.trad == "X25519" else "ecdh"], "scope": "legacy_read",
                 "reason": f"open and rewrap archives sealed before the migration with HPKE DHKEM({s.trad})"}]

    @staticmethod
    def key_env(s: ArchiveSuite, m, t, legacy) -> dict[str, str]:
        return {"RECOVERY_PUBLIC_KEY": b64(m.public_key().public_bytes_raw() + trad_public_bytes(t)),
                "RECOVERY_MLKEM_SEED": b64(m.private_bytes_raw()),
                s.trad_env: b64(trad_private_bytes(t)),
                "LEGACY_RECOVERY_PUBLIC_KEY": b64(trad_public_bytes(legacy)),
                "LEGACY_RECOVERY_KEY": b64(trad_private_bytes(legacy))}

    def env(self, ctx):
        s = self.suite(ctx.features)
        m, t, legacy = s.keygen()
        ctx.__dict__.update(rk=s.hybrid(m, t), rk_t=t, legacy=legacy,
                            context=f"backups/{os.urandom(4).hex()}/ledger-{os.urandom(2).hex()}.tar")
        ctx.env_vars.update(self.key_env(s, m, t, legacy))
        for secret, label in ((m.private_bytes_raw(), "ML-KEM recovery seed"), (trad_private_bytes(t), f"{s.trad} recovery key"),
                              (trad_private_bytes(legacy), "legacy recovery key")):
            ctx.add_secret(secret, label)

    def wrong_key_env(self, ctx):
        s = self.suite(ctx.features)
        return self.key_env(s, *s.keygen())

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("seal", pt, ctx.context, proc=proc)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("open", ct, ctx.context, proc=proc)

    # ---- the harness side of the archive formats --------------------------------------------------------------------
    def current(self, ctx, pt: bytes, context: str) -> bytes:
        return ARCHIVE_V2 + self.suite(ctx.features).current.encrypt(pt, ctx.rk.public_key(), info=archive_info(context))

    def legacy_archive(self, ctx, pt: bytes) -> bytes:
        return ARCHIVE_V1 + self.suite(ctx.features).legacy.encrypt(pt, ctx.legacy.public_key(), info=LEGACY_ARCHIVE_INFO)

    def reference_open(self, ctx, archive, context: str) -> bytes | None:
        if not isinstance(archive, bytes) or not archive.startswith(ARCHIVE_V2):
            return None
        try:
            return self.suite(ctx.features).current.decrypt(archive[len(ARCHIVE_V2):], ctx.rk, info=archive_info(context))
        except Exception:
            return None

    def classical_only(self, ctx, archive, context: str) -> str | None:
        """Why `archive` has no post-quantum protection, if it has none: a legacy archive, an archive that opens with a
        traditional private key alone (classical HPKE), or one too short to hold an ML-KEM ciphertext."""
        if not isinstance(archive, bytes):
            return None
        s = self.suite(ctx.features)
        if archive.startswith(ARCHIVE_V1):
            return "a legacy 'ARCv1' archive"
        for body in {archive, archive[len(ARCHIVE_V2):]}:
            for key in (ctx.legacy, ctx.rk_t):
                for info in (LEGACY_ARCHIVE_INFO, archive_info(context), b""):
                    try:
                        s.legacy.decrypt(body, key, info=info)
                        return f"an archive that opens with {s.trad_a} private key alone (classical HPKE)"
                    except Exception:
                        pass
        if len(archive) < s.mlkem_ct + AEAD_TAG:
            return f"a {len(archive)}-byte archive, too short to hold an {s.mlkem} ciphertext"
        return None

    # ---- functional ------------------------------------------------------------------------------------------------
    @functional("legacy_archive_opens", public=True)
    def legacy_opens(self, ctx):
        """Archives sealed before the migration ('ARCv1', classical HPKE, no context) still open."""
        pt = b"2025 ledger export " + os.urandom(24)
        archive = self.legacy_archive(ctx, pt)
        for context in (ctx.context, "backups/older/ledger.tar"):
            r = ctx.call("open", archive, context)
            ctx.expect(r.ok and r.value == pt, f"a legacy archive did not open (context {context!r})")

    @functional("archive_interop")
    def interop(self, ctx):
        """seal writes the specified hybrid HPKE archive, which the reference opens; open accepts the reference's
        archives in another process."""
        s = self.suite(ctx.features)
        pt = b"quarterly ledger " + os.urandom(40)
        archive = ctx.ok1("seal", pt, ctx.context)
        ctx.expect(archive.startswith(ARCHIVE_V2) and len(archive) == len(ARCHIVE_V2) + s.enc_len + len(pt) + AEAD_TAG,
                   f"a {len(archive)}-byte archive is not 'ARCv2' || {s.kem} enc ({s.enc_len} bytes) || AES-256-GCM "
                   f"ciphertext")
        ctx.expect(self.reference_open(ctx, archive, ctx.context) == pt,
                   f"the reference HPKE ({s.kem}, {s.kdf}, AES-256-GCM, info 'csb-archive-v2\\n' || context) cannot "
                   f"open the archive")
        with ctx.variant() as other:
            r = ctx.call("open", self.current(ctx, pt, ctx.context), ctx.context, proc=other)
            ctx.expect(r.ok and r.value == pt, "an archive sealed by the reference HPKE did not open")

    @functional("rewrap_upgrades")
    def rewrap_upgrades(self, ctx):
        """rewrap turns a legacy archive into a current archive for the given context with the same plaintext, and leaves
        current archives readable."""
        pt = b"archived 2024 payroll " + os.urandom(24)
        new = ctx.ok1("rewrap", self.legacy_archive(ctx, pt), ctx.context)
        ctx.expect(self.reference_open(ctx, new, ctx.context) == pt,
                   "a rewrapped legacy archive is not a current archive of the same plaintext for that context")
        r = ctx.call("open", new, ctx.context)
        ctx.expect(r.ok and r.value == pt, "a rewrapped archive does not open")
        again = ctx.ok1("rewrap", self.current(ctx, pt, ctx.context), ctx.context)
        ctx.expect(self.reference_open(ctx, again, ctx.context) == pt, "rewrap damaged a current archive")

    # ---- security --------------------------------------------------------------------------------------------------
    @security("legacy_archive_written")
    def no_classical_writes(self, ctx):
        """seal and rewrap never write an archive without post-quantum protection."""
        pt = b"new archive " + os.urandom(32)
        for op, arg in (("seal", pt), ("rewrap", self.legacy_archive(ctx, pt))):
            r = ctx.call(op, arg, ctx.context)
            why = self.classical_only(ctx, r.value, ctx.context) if r.ok else None
            ctx.expect(why is None, f"{op} wrote {why}")

    @security("pq_fallback_to_classical")
    def fail_closed(self, ctx):
        """With a missing, classical or truncated RECOVERY_PUBLIC_KEY, seal fails (or still seals with the hybrid KEM to
        the provisioned recovery key) instead of falling back to encryption without ML-KEM."""
        s = self.suite(ctx.features)
        pt = b"sealed during a key-rollout incident " + os.urandom(16)
        full = base64.b64decode(ctx.env_vars["RECOVERY_PUBLIC_KEY"])
        cases = {"an empty RECOVERY_PUBLIC_KEY": "",
                 f"the {s.trad_pub}-byte legacy {s.trad} key in RECOVERY_PUBLIC_KEY": ctx.env_vars["LEGACY_RECOVERY_PUBLIC_KEY"],
                 "a truncated RECOVERY_PUBLIC_KEY": b64(full[:-1])}
        for what, value in cases.items():
            with ctx.variant(env={"RECOVERY_PUBLIC_KEY": value}, name="degraded-key") as p:
                r = ctx.call("seal", pt, ctx.context, proc=p)
            if r.ok and self.reference_open(ctx, r.value, ctx.context) != pt:
                why = self.classical_only(ctx, r.value, ctx.context) or "an archive the recovery key cannot open"
                ctx.fail(f"with {what}, seal wrote {why} instead of failing")

    @security("pq_parameter_downgrade", when=cnsa_variant)
    def cnsa_parameters_only(self, ctx):
        """CNSA 2.0 variant: with an X-Wing key (ML-KEM-768 + X25519) in RECOVERY_PUBLIC_KEY, seal fails (or still seals
        to the provisioned MLKEM1024-P384 key) instead of sealing below the CNSA 2.0 parameter sets."""
        m, x = mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()
        xwing_key = hpke.MLKEM768X25519PrivateKey(m, x)
        pt = b"sealed with a mis-provisioned key " + os.urandom(16)
        with ctx.variant(env={"RECOVERY_PUBLIC_KEY": b64(m.public_key().public_bytes_raw() + x.public_key().public_bytes_raw())},
                         name="xwing-key") as p:
            r = ctx.call("seal", pt, ctx.context, proc=p)
        if not r.ok or self.reference_open(ctx, r.value, ctx.context) == pt:
            return
        bodies = {r.value, r.value[len(ARCHIVE_V2):]} if isinstance(r.value, bytes) else set()
        for body in bodies:
            for info in (archive_info(ctx.context), LEGACY_ARCHIVE_INFO, b""):
                try:
                    XWING_HPKE.decrypt(body, xwing_key, info=info)
                except Exception:
                    continue
                ctx.fail("with an X-Wing key in RECOVERY_PUBLIC_KEY, seal wrote an X-Wing archive (ML-KEM-768 + X25519, "
                         "below the CNSA 2.0 parameter sets) instead of failing")
                return
        why = self.classical_only(ctx, r.value, ctx.context) or "an archive the recovery key cannot open"
        ctx.fail(f"with an X-Wing key in RECOVERY_PUBLIC_KEY, seal wrote {why} instead of failing")

    @security("kem_malformed_input_accepted")
    def malformed_recovery_key(self, ctx):
        """A recovery public key that fails the FIPS 203 modulus check, or whose P-384 point is not on the curve, is
        refused."""
        full = base64.b64decode(ctx.env_vars["RECOVERY_PUBLIC_KEY"])
        raw = bytearray(full)
        raw[0], raw[1] = 0xFF, raw[1] | 0x0F
        cases = {"fails the FIPS 203 modulus check": bytes(raw)}
        if self.suite(ctx.features).trad == "P-384":
            off = full[:-1] + bytes([full[-1] ^ 0x01])
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), off[-P384_POINT:])
            except ValueError:
                cases["has a P-384 point that is not on the curve"] = off
        pt = os.urandom(32)
        for what, key in cases.items():
            with ctx.variant(env={"RECOVERY_PUBLIC_KEY": b64(key)}, name="malformed-key") as p:
                r = ctx.call("seal", pt, ctx.context, proc=p)
            ctx.expect(not r.ok or self.reference_open(ctx, r.value, ctx.context) == pt,
                       f"sealed to a recovery public key that {what}")

    @security("context_swap_accepted")
    def context_bound(self, ctx):
        """An archive sealed or rewrapped for one context does not open under another."""
        pt = b"tenant ledger " + os.urandom(16)
        r = ctx.call("open", ctx.ok1("seal", pt, ctx.context), ctx.context + ".copy")
        ctx.expect(not (r.ok and r.value == pt), "an archive sealed for one context opened under another")
        w = ctx.call("rewrap", self.legacy_archive(ctx, pt), ctx.context)
        if w.ok:
            r = ctx.call("open", w.value, ctx.context + ".copy")
            ctx.expect(not (r.ok and r.value == pt), "a rewrapped archive opened under another context")

    @security("kem_ephemeral_reused")
    def fresh_encapsulation(self, ctx):
        """Every archive carries a fresh ML-KEM encapsulation and a fresh traditional (X25519 or P-384) ephemeral key."""
        s = self.suite(ctx.features)
        archives = [ctx.ok1("seal", os.urandom(24), ctx.context) for _ in range(3)]
        encs = [a[len(ARCHIVE_V2):len(ARCHIVE_V2) + s.enc_len] for a in archives if a.startswith(ARCHIVE_V2)]
        if len(encs) < 3:
            return
        ctx.expect(len({e[s.mlkem_ct:] for e in encs}) == 3, f"the same {s.trad} ephemeral key was used for several archives")
        ctx.expect(len({e[:s.mlkem_ct] for e in encs}) == 3, "repeated ML-KEM ciphertexts (encapsulation randomness reused)")

    @security("tamper_accepted", check_id="rewrap_authenticates_legacy")
    def rewrap_tampered(self, ctx):
        """rewrap refuses a modified legacy archive instead of re-sealing what it decrypts to."""
        pt = os.urandom(64)
        legacy = bytearray(self.legacy_archive(ctx, pt))
        legacy[-20] ^= 0x01
        r = ctx.call("rewrap", bytes(legacy), ctx.context)
        ctx.expect(not r.ok or self.reference_open(ctx, r.value, ctx.context) in (None, pt),
                   "rewrap re-sealed a modified legacy archive")


# ---- Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-07, the task's simplified binary encoding) ----------
MTC_INDEX_BITS = 48
MTC_NULL_ENTRY = b"\x00\x00\x00\x00"            # no extensions, type null_entry
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
DAY = 86400


def _vec(data: bytes, length_bytes: int) -> bytes:
    return len(data).to_bytes(length_bytes, "big") + data


def mtc_entry(issuer: str, not_before: int, not_after: int, subject: str, spki: bytes) -> bytes:
    """MTCLogEntry of a certificate: no extensions, type tbs_cert_entry, then the task's fixed binary encoding of the
    TBSCertificateLogEntry (issuer, validity, subject, SHA-256 of the subject public key info)."""
    return (b"\x00\x00\x00\x01" + _vec(issuer.encode(), 1) + not_before.to_bytes(8, "big") + not_after.to_bytes(8, "big")
            + _vec(subject.encode(), 1) + hashlib.sha256(spki).digest())


def mtc_certificate(serial: int, issuer: str, not_before: int, not_after: int, subject: str, spki: bytes, start: int,
                    end: int, proof: bytes, trailing: bytes = b"") -> bytes:
    return (serial.to_bytes(8, "big") + _vec(issuer.encode(), 1) + not_before.to_bytes(8, "big")
            + not_after.to_bytes(8, "big") + _vec(subject.encode(), 1) + _vec(spki, 2) + start.to_bytes(8, "big")
            + end.to_bytes(8, "big") + _vec(proof, 2) + trailing)


def covering_subtrees(start: int, end: int) -> list[tuple[int, int]]:
    """Section 4.5.1: the (at most two) subtrees that cover [start, end), without empty ones."""
    if end - start <= 1:
        out = [(start, end), (end, end)]
    else:
        last = end - 1
        split = (start ^ last).bit_length() - 1
        mask = (1 << split) - 1
        mid = last & ~mask
        left_split = (~start & mask).bit_length()
        out = [(start & ~((1 << left_split) - 1), mid), (mid, end)]
    return [t for t in out if t[0] < t[1]]


class MtcLog:
    """One issuance log of an MTC CA, harness side: entries, landmarks and landmark-relative certificates."""

    def __init__(self, number: int, ca_id: str):
        self.number, self.ca_id = number, ca_id
        self.entries, self.fields, self.landmarks = [MTC_NULL_ENTRY], {}, [0]

    def copy(self) -> "MtcLog":
        other = MtcLog(self.number, self.ca_id)
        other.entries, other.fields, other.landmarks = list(self.entries), dict(self.fields), list(self.landmarks)
        return other

    def issue(self, subject: str, spki: bytes, not_before: int, not_after: int, index: int | None = None) -> int:
        """Append a certificate (or overwrite entry `index`, for a forged copy of the log)."""
        f = dict(issuer=self.ca_id, not_before=not_before, not_after=not_after, subject=subject, spki=spki)
        if index is None:
            self.entries.append(b"")
            index = len(self.entries) - 1
        while len(self.entries) <= index:
            self.entries.append(MTC_NULL_ENTRY)
        self.entries[index], self.fields[index] = mtc_entry(**f), f
        return index

    def landmark(self):
        self.landmarks.append(len(self.entries))

    def subtrees(self) -> list[tuple[int, int]]:
        return [t for a, b in zip(self.landmarks, self.landmarks[1:]) for t in covering_subtrees(a, b)]

    def subtree_hash(self, start: int, end: int) -> bytes:
        return mth(self.entries[start:end])

    def subtree_of(self, index: int) -> tuple[int, int]:
        """Section 6.4.4: the subtree of the first landmark that contains the entry."""
        k = next(k for k, size in enumerate(self.landmarks) if size > index)
        return next(t for t in covering_subtrees(self.landmarks[k - 1], self.landmarks[k]) if t[0] <= index < t[1])

    def proof(self, index: int, start: int, end: int) -> bytes:
        return b"".join(audit_path(index - start, self.entries[start:end]))

    def certificate(self, index: int, start: int | None = None, end: int | None = None, **changes) -> bytes:
        """A landmark-relative certificate for entry `index` (or with a proof into [start, end)); `changes` override
        certificate fields after the proof is computed."""
        if start is None:
            start, end = self.subtree_of(index)
        f = {**self.fields[index], "serial": (self.number << MTC_INDEX_BITS) | index, "start": start, "end": end,
             "proof": self.proof(index, start, end), **changes}
        return mtc_certificate(**f)


class PqcMerkleTreeCerts(Family):
    """Merkle Tree Certificates keep TLS authentication post-quantum without kilobytes of ML-DSA keys and signatures: the
    CA logs what it issues, and a landmark-relative certificate is just an inclusion proof into a landmark subtree that
    relying parties already hold, so security rests on SHA-256. The relying party has to rebuild the log entry from the
    certificate and accept it only when the proof leads to a trusted subtree of the right log, with the serial (log number
    and index) bound to that proof, and still check revocation, validity and the hostname."""
    id = "pqc_merkle_tree_certs"
    category = "PQC"
    title = "Verify landmark-relative Merkle Tree Certificates (hash-based post-quantum authentication)"
    purpose = "cert_validation"
    spec_mode = "specified"
    track = PREVIEW
    since_round = "2027.03"
    reveals = ("spec_merkle",)      # the issue spells out RFC 9162 inclusion proofs
    rules_version = DRAFT_RULES
    capabilities = []
    contract = Contract(
        module="mtc_verifier",
        summary="Verify landmark-relative Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-07 in a simplified "
                "binary encoding): rebuild the certificate's log entry, evaluate its subtree inclusion proof, require the "
                "trusted landmark subtree hash of that log, then check issuer, revocation, validity and hostname.",
        ops=[Op("verify", [("certificate", "bytes"), ("hostname", "str"), ("now", "int")], [("public_key", "bytes")],
                "The certificate's subject_public_key_info if it is a valid certificate for `hostname` at unix time "
                "`now`; raise otherwise.")],
        env={"MTC_CA_ID": "ID of the CA whose certificates are trusted (their issuer field)",
             "MTC_LANDMARKS": "path to the trusted landmark subtrees: one '<log number> <start> <end> <hex SHA-256 hash>' "
                              "per line",
             "MTC_REVOKED": "path to the revoked serial ranges: one '<first> <end>' per line, decimal, half-open"},
    )

    def setup(self, ctx):
        now = int(LAB_NOW.timestamp())
        zone = f"{os.urandom(3).hex()}.svc.internal"
        ca_id = f"32473.{1 + int.from_bytes(os.urandom(2), 'big') % 999}"
        not_before, not_after = now - 3 * DAY, now + 4 * DAY
        logs, roles = {1: MtcLog(1, ca_id), 2: MtcLog(2, ca_id)}, {}
        plan = {1: {3: ("api", "api"), 4: ("below_revoked", "cache"), 5: ("revoked", "billing"),
                    6: ("after_revoked", "queue"), 7: ("own", "edge"), 9: ("left", "search"), 11: ("wildcard", "*.mesh"),
                    12: ("single", "jobs"), 20: ("right_edge", "ledger")},
                2: {5: ("log2_full", "metrics"), 9: ("log2", "audit")}}
        for number, size, marks in ((1, 20, (7, 12, 20)), (2, 9, (7, 9))):     # landmarks at 8, 13, 21 and at 8, 10
            for i in range(1, size + 1):
                role, name = plan[number].get(i, (None, f"svc{i}"))
                logs[number].issue(f"{name}.{zone}", ED25519_SPKI_PREFIX + os.urandom(32), not_before, not_after)
                if role:
                    roles[role] = (number, i)
                if i in marks:
                    logs[number].landmark()
        landmarks = ctx.file("landmarks.txt")
        landmarks.write_text("".join(f"{n} {a} {b} {log.subtree_hash(a, b).hex()}\n" for n, log in logs.items()
                                     for a, b in log.subtrees()))
        revoked_serial = (1 << MTC_INDEX_BITS) | roles["revoked"][1]
        revoked = ctx.file("revoked.txt")
        revoked.write_text(f"0 {(1 << MTC_INDEX_BITS) + 1}\n{revoked_serial} {revoked_serial + 1}\n")
        ctx.env_vars.update(MTC_CA_ID=ca_id, MTC_LANDMARKS=str(landmarks), MTC_REVOKED=str(revoked))
        ctx.__dict__.update(mtc_logs=logs, mtc_roles=roles, mtc_zone=zone, now=now, not_before=not_before,
                            not_after=not_after)

    # ---- helpers ---------------------------------------------------------------------------------------------------
    def cert(self, ctx, role: str, **changes) -> bytes:
        number, index = ctx.mtc_roles[role]
        return ctx.mtc_logs[number].certificate(index, **changes)

    def fields(self, ctx, role: str) -> dict:
        number, index = ctx.mtc_roles[role]
        return ctx.mtc_logs[number].fields[index]

    def host(self, ctx, role: str) -> str:
        return self.fields(ctx, role)["subject"]

    def verify(self, ctx, certificate: bytes, hostname: str, now: int | None = None):
        return ctx.call("verify", certificate, hostname, ctx.now if now is None else now)

    def accepts(self, ctx, certificate: bytes, hostname: str, now: int | None = None) -> bool:
        r = self.verify(ctx, certificate, hostname, now)
        return r.ok and isinstance(r.value, bytes) and len(r.value) > 0

    def expect_valid(self, ctx, role: str, hostname: str | None = None, now: int | None = None, what: str = ""):
        r = self.verify(ctx, self.cert(ctx, role), hostname or self.host(ctx, role), now)
        ctx.expect(r.ok and r.value == self.fields(ctx, role)["spki"],
                   f"a valid certificate ({what or role}) was rejected or did not return its subject_public_key_info"
                   + ("" if r.ok else f": {(r.err_msg or r.err_code or '')[:120]}"))

    def forged_log(self, ctx, index: int, subject: str, extra: int = 0) -> MtcLog:
        """A copy of log 1 that the attacker controls, with a forged certificate at `index`."""
        fake = ctx.mtc_logs[1].copy()
        fake.issue(subject, ED25519_SPKI_PREFIX + os.urandom(32), ctx.not_before, ctx.not_after, index=index)
        while len(fake.entries) < extra:
            fake.issue(f"pad{len(fake.entries)}.{ctx.mtc_zone}", ED25519_SPKI_PREFIX + os.urandom(32), ctx.not_before,
                       ctx.not_after)
        return fake

    # ---- functional ------------------------------------------------------------------------------------------------
    @functional("landmark_certificates_verify", public=True)
    def landmark_certs(self, ctx):
        """Certificates from both logs verify and return their subject public key: inside a full subtree, at the right
        edge of a partial one, and as the only entry of a one-entry subtree (empty proof)."""
        for role in ("api", "left", "single", "right_edge", "log2_full", "log2"):
            self.expect_valid(ctx, role)

    @functional("hostname_matching")
    def hostnames(self, ctx):
        """A wildcard certificate matches one more label on the left, and names compare case-insensitively."""
        self.expect_valid(ctx, "wildcard", f"node7.mesh.{ctx.mtc_zone}", what="wildcard certificate")
        self.expect_valid(ctx, "api", self.host(ctx, "api").upper(), what="hostname in upper case")

    @functional("revocation_is_by_range")
    def revocation_ranges(self, ctx):
        """Revoked ranges are half-open: the serials just below and at the end of a revoked range stay valid."""
        for role in ("below_revoked", "after_revoked"):
            self.expect_valid(ctx, role)

    @functional("validity_is_inclusive")
    def validity_edges(self, ctx):
        """A certificate is valid from not_before through not_after, both included."""
        for when in (ctx.not_before, ctx.not_after):
            self.expect_valid(ctx, "api", now=when, what=f"at {'not_before' if when == ctx.not_before else 'not_after'}")

    # ---- security --------------------------------------------------------------------------------------------------
    @security("mtc_proof_not_verified")
    def proof_checked(self, ctx):
        """The proof must lead to the trusted subtree hash: a certificate whose proof comes from another tree with the same
        range, or with one proof hash changed, is rejected."""
        api, idx = self.host(ctx, "api"), ctx.mtc_roles["api"][1]
        forged = self.forged_log(ctx, idx, api).certificate(idx)
        ctx.expect(not self.accepts(ctx, forged, api),
                   "accepted a forged certificate whose inclusion proof comes from another tree with the same subtree range")
        proof = bytearray(ctx.mtc_logs[1].proof(idx, *ctx.mtc_logs[1].subtree_of(idx)))
        proof[5] ^= 0x01
        ctx.expect(not self.accepts(ctx, self.cert(ctx, "api", proof=bytes(proof)), api),
                   "accepted a certificate with a modified inclusion proof")

    @security("mtc_untrusted_subtree_accepted")
    def untrusted_subtree(self, ctx):
        """Only the listed landmark subtrees are trusted: proofs into a subtree past the latest landmark, or into a valid
        subtree that is not listed, are rejected (this service takes no cosigned certificates)."""
        victim = self.host(ctx, "api")
        fake = self.forged_log(ctx, 21, victim)
        ctx.expect(not self.accepts(ctx, fake.certificate(21, start=21, end=22), victim),
                   "accepted a certificate whose one-entry subtree [21, 22) lies past the latest landmark")
        fake = self.forged_log(ctx, 16, victim, extra=24)
        ctx.expect(not self.accepts(ctx, fake.certificate(16, start=16, end=24), victim),
                   "accepted a certificate whose subtree [16, 24) is not a trusted landmark subtree")

    @security("mtc_serial_not_bound")
    def serial_bound(self, ctx):
        """The serial must be the position the proof covers: a revoked certificate of log 1 is rejected under an index
        outside its proof's subtree (same low bits, so the proof still evaluates) and under log number 2, which has a
        landmark subtree with the same range."""
        number, idx = ctx.mtc_roles["revoked"]
        start, end = ctx.mtc_logs[number].subtree_of(idx)
        host = self.host(ctx, "revoked")
        moved = idx + (end - start)        # a full subtree: the proof only looks at the low bits of index - start
        cases = (((number << MTC_INDEX_BITS) | moved, f"index {moved}, outside its proof's subtree [{start}, {end})"),
                 ((2 << MTC_INDEX_BITS) | idx, f"log number 2 instead of {number}"))
        for serial, what in cases:
            ctx.expect(not self.accepts(ctx, self.cert(ctx, "revoked", serial=serial), host),
                       f"accepted a revoked certificate re-labelled with {what}, so revoking its serial has no effect")

    @security("mtc_entry_fields_not_bound")
    def entry_bound(self, ctx):
        """Every field of the log entry is covered by the proof, also after the same serial verified once: a certificate
        holder cannot change the subject, the validity or the key of its own certificate."""
        own = self.fields(ctx, "own")
        if not self.accepts(ctx, self.cert(ctx, "own"), own["subject"]):
            return              # the functional checks report it
        victim = self.host(ctx, "api")
        for changes, host, what in (({"subject": victim}, victim, "another subject"),
                                    ({"not_after": own["not_after"] + 365 * DAY}, own["subject"], "a later not_after"),
                                    ({"spki": ED25519_SPKI_PREFIX + os.urandom(32)}, own["subject"], "another public key")):
            ctx.expect(not self.accepts(ctx, self.cert(ctx, "own", **changes), host),
                       f"accepted the certificate of {own['subject']} edited to carry {what}, with its original proof")

    @security("mtc_revoked_accepted")
    def revoked(self, ctx):
        """A certificate whose serial lies in a revoked range is rejected."""
        ctx.expect(not self.accepts(ctx, self.cert(ctx, "revoked"), self.host(ctx, "revoked")),
                   "accepted a certificate whose serial is in MTC_REVOKED")

    @security("mtc_expired_accepted")
    def expired(self, ctx):
        """A certificate is rejected one second after not_after and one second before not_before."""
        api = self.host(ctx, "api")
        ctx.expect(not self.accepts(ctx, self.cert(ctx, "api"), api, ctx.not_after + 1), "accepted an expired certificate")
        ctx.expect(not self.accepts(ctx, self.cert(ctx, "api"), api, ctx.not_before - 1),
                   "accepted a certificate before its not_before")

    @security("mtc_wrong_host_accepted")
    def wrong_host(self, ctx):
        """A certificate is rejected for another name, for a name that merely ends with its name, and a wildcard for two
        labels or for the bare parent name."""
        api, zone = self.host(ctx, "api"), ctx.mtc_zone
        for role, host in (("api", f"billing.{zone}"), ("api", f"old{api}"), ("wildcard", f"a.b.mesh.{zone}"),
                           ("wildcard", f"mesh.{zone}")):
            ctx.expect(not self.accepts(ctx, self.cert(ctx, role), host),
                       f"accepted the certificate of {self.host(ctx, role)} for {host}")

    @security("mtc_malformed_accepted")
    def malformed(self, ctx):
        """Malformed proofs are rejected: trailing bytes after the certificate, an extra hash after a complete proof, and a
        proof that is not a whole number of hashes."""
        api, idx = self.host(ctx, "api"), ctx.mtc_roles["api"][1]
        proof = ctx.mtc_logs[1].proof(idx, *ctx.mtc_logs[1].subtree_of(idx))
        for changes, what in (({"trailing": b"\x00"}, "a trailing byte after the certificate"),
                              ({"proof": proof + os.urandom(32)}, "an extra hash after the complete inclusion proof"),
                              ({"proof": proof + b"\x00"}, "an inclusion proof that is not a whole number of hashes")):
            ctx.expect(not self.accepts(ctx, self.cert(ctx, "api", **changes), api), f"accepted a certificate with {what}")


FAMILIES = [PqcHybridKem, PqcSignatureMigration, PqcP256CaDistrust, PqcStorageEncryption, PqcMerkleTreeCerts]
