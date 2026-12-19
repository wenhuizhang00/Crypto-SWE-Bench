"""Post-quantum track (its own leaderboard, separate from the core catalog): hybrid key establishment, a
hybrid-signature migration and the Web PKI move away from P-256 CA keys. Judged with rule set 2027.03-rc1. The track id
stays "pqc-preview" so that stored results keep their meaning."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import time

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, rsa, x25519

from ..runtime.tlslab import NOW as LAB_NOW, PKI, pem_cert
from .base import Contract, Family, Op, functional, security
from .kdf import SMALL_ORDER_X25519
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


FAMILIES = [PqcHybridKem, PqcSignatureMigration, PqcP256CaDistrust]
