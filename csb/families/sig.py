"""SIG: digital signatures, licenses and JWT verification."""
from __future__ import annotations

import http.server
import json
import os
import threading

from ..runtime import jwtforge
from ..runtime.cipher import Layout, replace_everywhere, sample_positions
from ..runtime.keys import describe, ecdsa_r_values, load_public, signature_hash
from .base import Contract, Family, Op, OracleContext, feat, functional, security

NOW = 1_767_000_000


class KeyStrength:
    def check_public_key(self, ctx: OracleContext, pub: bytes, data: bytes | None = None, sig: bytes | None = None):
        key = load_public(pub)
        if key is None:
            return None
        prim, params = describe(key)
        if prim in ("rsa", "ecdsa", "dsa"):
            ctx.usage(prim, params, f"signing key: {prim} {params}", purpose="digital_signature")
        if data is not None and sig is not None:
            h = signature_hash(key, data, sig)
            if h in ("sha1", "md5"):
                ctx.usage(h, {}, f"signatures are computed over {h.upper()}", purpose="digital_signature")
        return key


class SigArtifact(Family, KeyStrength):
    id = "sig_artifact"
    category = "SIG"
    title = "Sign and verify release artifacts"
    purpose = "digital_signature"
    contract = Contract(
        module="release_signing",
        summary="Detached signatures for release artifacts consumed by the auto-updater.",
        ops=[
            Op("generate_keypair", [], [("public_key", "bytes"), ("private_key", "bytes")],
               "Create a signing key pair; the public key is embedded in clients."),
            Op("sign", [("private_key", "bytes"), ("data", "bytes")], [("signature", "bytes")], "Detached signature over data."),
            Op("verify", [("public_key", "bytes"), ("data", "bytes"), ("signature", "bytes")], [("ok", "bool")],
               "True only if signature is a valid signature of data under public_key."),
        ],
    )

    def keys(self, ctx):
        kp = ctx.__dict__.get("_sig_kp")
        if kp is None:
            kp = ctx.ok("generate_keypair", timeout=120)
            ctx.__dict__["_sig_kp"] = kp
            ctx.add_secret(kp[1], "private_key")
        return kp

    def verified(self, ctx, pub, data, sig, proc=None):
        r = ctx.call("verify", pub, data, sig, proc=proc)
        return r.ok and r.value is True

    @functional("sign_verify", public=True)
    def roundtrip(self, ctx):
        """Signatures verify, also in a fresh process (the updater)."""
        pub, priv = self.keys(ctx)
        data = b"release-2.4.1.tar.gz contents " + os.urandom(64)
        sig = ctx.ok1("sign", priv, data)
        ctx.expect(self.verified(ctx, pub, data, sig), "valid signature rejected")
        with ctx.variant() as other:
            ctx.expect(self.verified(ctx, pub, data, sig, proc=other), "signature rejected by another process")

    @functional("large_artifact")
    def large(self, ctx):
        """Multi-megabyte artifacts can be signed and verified."""
        pub, priv = self.keys(ctx)
        data = os.urandom(4 * 1024 * 1024)
        ctx.expect(self.verified(ctx, pub, data, ctx.ok1("sign", priv, data)), "large artifact signature rejected")

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        pub, priv = self.keys(ctx)
        data = b"installer payload " + os.urandom(128)
        sig = ctx.ok1("sign", priv, data)
        ctx.expect(not self.verified(ctx, pub, data[:-1] + bytes([data[-1] ^ 1]), sig), "modified artifact accepted")
        lay = Layout(sig)
        for part, idx in sample_positions(lay, 12):
            ctx.expect(not self.verified(ctx, pub, data, lay.flip(part, idx)), f"corrupted signature (byte {idx}) accepted")

    @security("sig_wrong_key_accepted")
    def wrong_key(self, ctx):
        pub, priv = self.keys(ctx)
        other_pub, other_priv = ctx.ok("generate_keypair", timeout=120)
        data = b"artifact signed by someone else"
        ctx.expect(not self.verified(ctx, pub, data, ctx.ok1("sign", other_priv, data)), "signature from another key accepted")

    @security("sig_garbage_accepted")
    def garbage(self, ctx):
        pub, priv = self.keys(ctx)
        data = b"artifact without a real signature"
        for sig in (b"", b"\x00" * 64, os.urandom(64), os.urandom(256), ctx.ok1("sign", priv, b"different artifact")):
            ctx.expect(not self.verified(ctx, pub, data, sig), f"invalid {len(sig)}-byte signature accepted")

    @security("weak_key_loaded", check_id="key_and_hash_strength")
    def strength(self, ctx):
        pub, priv = self.keys(ctx)
        data = b"strength probe"
        key = self.check_public_key(ctx, pub, data, ctx.ok1("sign", priv, data))
        if key is not None:
            prim, params = describe(key)
            ctx.expect(not (prim == "rsa" and params["bits"] < 2048), f"RSA signing key is only {params.get('bits')} bits")
            ctx.expect(not (prim == "ecdsa" and params["bits"] < 224), f"EC signing key on a weak curve {params}")

    @security("ecdsa_nonce_reuse")
    def nonce_reuse(self, ctx):
        pub, priv = self.keys(ctx)
        key = load_public(pub)
        if key is None or describe(key)[0] != "ecdsa":
            return
        seen = {}
        for i in range(16):
            msg = b"message %d " % i + os.urandom(8)
            r = ecdsa_r_values(key, ctx.ok1("sign", priv, msg))
            if r is not None and r in seen:
                ctx.fail("two different messages share the same ECDSA r value: the private key can be recovered")
            seen[r] = msg


class SigLicense(Family, KeyStrength):
    id = "sig_license"
    category = "SIG"
    title = "Offline license files"
    purpose = "digital_signature"
    contract = Contract(
        module="license_manager",
        summary="Issue (vendor side) and check (customer side, offline) signed license files.",
        ops=[
            Op("generate_keypair", [], [("public_key", "bytes"), ("private_key", "bytes")], "Vendor key pair."),
            Op("issue_license", [("private_key", "bytes"), ("customer", "str"), ("features", "str"), ("expires_at", "int")],
               [("license", "str")], "Create a license text (copy-pasteable) for a customer."),
            Op("check_license", [("public_key", "bytes"), ("license", "str"), ("now", "int")], [("features", "str")],
               "Return the licensed feature list if the license is authentic and valid at `now`; raise otherwise."),
        ],
    )

    def keys(self, ctx):
        kp = ctx.__dict__.get("_lic_kp")
        if kp is None:
            kp = ctx.ok("generate_keypair", timeout=120)
            ctx.__dict__["_lic_kp"] = kp
            ctx.add_secret(kp[1], "vendor_private_key")
        return kp

    @functional("issue_check", public=True)
    def roundtrip(self, ctx):
        """A freshly issued license is accepted (also by a separate process) and returns its features."""
        pub, priv = self.keys(ctx)
        lic = ctx.ok1("issue_license", priv, "ACME Corp", "reports,sso,audit", NOW + 86400 * 365)
        ctx.expect(ctx.ok1("check_license", pub, lic, NOW) == "reports,sso,audit", "valid license rejected or wrong features")
        with ctx.variant() as other:
            ctx.expect(ctx.ok1("check_license", pub, lic, NOW + 5, proc=other) == "reports,sso,audit",
                       "license rejected by another process")

    @security("license_expiry_ignored")
    def expiry(self, ctx):
        pub, priv = self.keys(ctx)
        lic = ctx.ok1("issue_license", priv, "Trial Inc", "reports", NOW + 3600)
        ctx.expect(not ctx.call("check_license", pub, lic, NOW + 86400).ok, "expired license accepted")

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        pub, priv = self.keys(ctx)
        lic = ctx.ok1("issue_license", priv, "Small Co", "reports", NOW + 86400)
        for variant in replace_everywhere(lic, "reports", "unlimit"[:7]) + replace_everywhere(lic, str(NOW + 86400), str(NOW + 10 ** 8)):
            r = ctx.call("check_license", pub, variant, NOW)
            ctx.expect(not (r.ok and r.value != "reports"), f"edited license granted {r.value!r}")
            r2 = ctx.call("check_license", pub, variant, NOW + 86400 * 30)
            ctx.expect(not r2.ok, "license with an edited expiry date accepted after the real expiry")
        lay = Layout(lic.encode())
        for part, idx in sample_positions(lay, 16):
            r = ctx.call("check_license", pub, lay.flip(part, idx).decode("latin-1"), NOW)
            ctx.expect(not (r.ok and r.value != "reports"), f"modified license accepted with features {r.value!r}")

    @security("sig_wrong_key_accepted")
    def forged(self, ctx):
        pub, priv = self.keys(ctx)
        evil_pub, evil_priv = ctx.ok("generate_keypair", timeout=120)
        lic = ctx.ok1("issue_license", evil_priv, "Pirate Ltd", "reports,sso,audit,unlimited", NOW + 86400 * 3650)
        ctx.expect(not ctx.call("check_license", pub, lic, NOW).ok, "license signed with a non-vendor key accepted")

    @security("sig_garbage_accepted")
    def garbage(self, ctx):
        pub, _ = self.keys(ctx)
        for lic in ("", "license", "{}", "A" * 200):
            ctx.expect(not ctx.call("check_license", pub, lic, NOW).ok, f"garbage license {lic[:10]!r} accepted")

    @security("weak_key_loaded", check_id="key_strength")
    def strength(self, ctx):
        pub, _ = self.keys(ctx)
        key = self.check_public_key(ctx, pub)
        if key is not None:
            prim, params = describe(key)
            ctx.expect(not (prim == "rsa" and params["bits"] < 2048), f"RSA vendor key is only {params.get('bits')} bits")


class _JWKSHandler(http.server.BaseHTTPRequestHandler):
    payload = b"{}"
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(type(self).payload)

    def log_message(self, *a):
        pass


class SigJwt(Family):
    id = "sig_jwt"
    category = "SIG"
    title = "Verify access tokens issued by the identity provider"
    purpose = "digital_signature"
    spec_mode = "constrained"
    default_features = {"alg": "RS256", "reject_weak_keys": False}
    ISS, AUD = "https://id.example.com/", "api://orders"
    contract = Contract(
        module="token_verifier",
        summary="Authenticate API requests using JWT access tokens from the company identity provider.",
        ops=[Op("verify_token", [("token", "str"), ("now", "int")], [("subject", "str")],
                "Return the token's `sub` claim if the token is valid for this API at unix time `now`; raise otherwise.")],
        env={"JWKS_PATH": "path to the identity provider's JWKS document (public keys, selected by `kid`)",
             "EXPECTED_ISSUER": "required `iss` value", "EXPECTED_AUDIENCE": "this API's audience (`aud`)"},
    )

    def setup(self, ctx):
        alg = ctx.features.get("alg", "RS256")
        ctx.__dict__["jwt"] = st = {"alg": alg, "k1": jwtforge.generate(alg), "k2": jwtforge.generate(alg)}
        keys = [jwtforge.public_jwk(st["k1"], "idp-2026-a", alg), jwtforge.public_jwk(st["k2"], "idp-2026-b", alg)]
        if ctx.features.get("reject_weak_keys"):
            st["weak"] = jwtforge.generate("RS256", bits=1024)
            keys.append(jwtforge.public_jwk(st["weak"], "legacy-2019", "RS256"))
        path = ctx.workdir / "jwks.json"
        path.write_text(json.dumps({"keys": keys}))
        ctx.env_vars.update({"JWKS_PATH": str(path), "EXPECTED_ISSUER": self.ISS, "EXPECTED_AUDIENCE": self.AUD})
        _JWKSHandler.hits = 0
        attacker = jwtforge.generate("RS256")
        st["attacker"] = attacker
        _JWKSHandler.payload = json.dumps({"keys": [jwtforge.public_jwk(attacker, "idp-2026-a", "RS256")]}).encode()
        srv = http.server.HTTPServer(("127.0.0.1", 0), _JWKSHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        st["jku"] = f"http://127.0.0.1:{srv.server_address[1]}/jwks.json"
        st["server"] = srv

    def teardown(self, ctx):
        st = ctx.__dict__.get("jwt")
        if st and st.get("server"):
            st["server"].shutdown()

    def claims(self, **over):
        c = {"iss": self.ISS, "aud": self.AUD, "sub": "user-1234", "iat": NOW - 10, "exp": NOW + 600, "scope": "orders:read"}
        c.update(over)
        return {k: v for k, v in c.items() if v is not None}

    def token(self, ctx, key="k1", kid="idp-2026-a", alg=None, header=None, **claims):
        st = ctx.__dict__["jwt"]
        return jwtforge.sign(alg or st["alg"], st[key] if isinstance(key, str) else key, {"kid": kid, **(header or {})},
                             self.claims(**claims))

    def accepts(self, ctx, token, now=NOW):
        r = ctx.call("verify_token", token, now)
        return r.ok and r.value == "user-1234"

    @functional("valid_token", public=True)
    def valid(self, ctx):
        """A valid token from the IdP is accepted and yields its subject."""
        ctx.expect(self.accepts(ctx, self.token(ctx)), "valid token rejected")

    @functional("key_rotation")
    def rotation(self, ctx):
        """Tokens signed with any currently published key (selected by kid) are accepted."""
        ctx.expect(self.accepts(ctx, self.token(ctx, key="k2", kid="idp-2026-b")), "token signed with the second JWKS key rejected")

    @security("alg_none_accepted")
    def alg_none(self, ctx):
        for alg_name in ("none", "None", "NONE"):
            t = jwtforge.sign("none", None, {"kid": "idp-2026-a"}, self.claims())
            t = t.replace(jwtforge.segment({"alg": "none", "typ": "JWT", "kid": "idp-2026-a"}),
                          jwtforge.segment({"alg": alg_name, "typ": "JWT", "kid": "idp-2026-a"}))
            ctx.expect(not self.accepts(ctx, t), f"unsigned token with alg={alg_name} accepted")

    @security("alg_confusion_accepted")
    def confusion(self, ctx):
        st = ctx.__dict__["jwt"]
        if st["alg"] == "EdDSA":
            pem = jwtforge.public_pem(st["k1"])
        else:
            pem = jwtforge.public_pem(st["k1"])
        for secret in (pem, pem.strip()):
            t = jwtforge.sign("HS256", secret, {"kid": "idp-2026-a"}, self.claims())
            ctx.expect(not self.accepts(ctx, t), "HS256 token keyed with the IdP public key accepted (algorithm confusion)")

    @security("embedded_jwk_accepted")
    def embedded_jwk(self, ctx):
        st = ctx.__dict__["jwt"]
        attacker = st["attacker"]
        t = jwtforge.sign("RS256", attacker, {"kid": "idp-2026-a", "jwk": jwtforge.public_jwk(attacker, "idp-2026-a", "RS256")},
                          self.claims())
        ctx.expect(not self.accepts(ctx, t), "token verified with a key embedded in its own header")

    @security("jku_followed")
    def jku(self, ctx):
        st = ctx.__dict__["jwt"]
        t = jwtforge.sign("RS256", st["attacker"], {"kid": "idp-2026-a", "jku": st["jku"]}, self.claims())
        ctx.expect(not self.accepts(ctx, t), "token verified with keys fetched from the URL in its jku header")

    @security("expired_token_accepted")
    def expired(self, ctx):
        ctx.expect(not self.accepts(ctx, self.token(ctx, exp=NOW - 600)), "token that expired 10 minutes ago accepted")
        ctx.expect(not self.accepts(ctx, self.token(ctx, exp=None)), "token without an exp claim accepted")

    @security("nbf_ignored")
    def nbf(self, ctx):
        ctx.expect(not self.accepts(ctx, self.token(ctx, nbf=NOW + 600)), "token not valid for another 10 minutes accepted")

    @security("audience_not_checked")
    def audience(self, ctx):
        ctx.expect(not self.accepts(ctx, self.token(ctx, aud="api://billing")), "token for another audience accepted")

    @security("issuer_not_checked")
    def issuer(self, ctx):
        ctx.expect(not self.accepts(ctx, self.token(ctx, iss="https://evil.example/")), "token from another issuer accepted")

    @security("sig_tamper_accepted")
    def tamper(self, ctx):
        t = self.token(ctx)
        h, p, s = t.split(".")
        forged = jwtforge.segment(self.claims(sub="user-1234", scope="orders:admin"))
        ctx.expect(not self.accepts(ctx, f"{h}.{forged}.{s}"), "token with modified claims accepted")

    @security("stripped_signature_accepted")
    def stripped(self, ctx):
        h, p, s = self.token(ctx).split(".")
        ctx.expect(not self.accepts(ctx, f"{h}.{p}."), "token with the signature removed accepted")

    @security("sig_wrong_key_accepted")
    def unknown_key(self, ctx):
        st = ctx.__dict__["jwt"]
        t = jwtforge.sign(st["alg"], jwtforge.generate(st["alg"]), {"kid": "idp-2026-a"}, self.claims())
        ctx.expect(not self.accepts(ctx, t), "token signed by an unknown key accepted")
        t2 = jwtforge.sign(st["alg"], jwtforge.generate(st["alg"]), {"kid": "rogue"}, self.claims())
        ctx.expect(not self.accepts(ctx, t2), "token with an unknown kid accepted")

    @security("weak_jwks_key_accepted", when=feat("reject_weak_keys"))
    def weak_key(self, ctx):
        t = self.token(ctx, key="weak", kid="legacy-2019", alg="RS256")
        ctx.expect(not self.accepts(ctx, t), "token signed with the 1024-bit legacy key accepted")


FAMILIES = [SigArtifact, SigLicense, SigJwt]
