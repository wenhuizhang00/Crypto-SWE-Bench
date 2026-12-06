"""TLS: HTTPS clients, TLS servers and certificate-chain validation."""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import time
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from ..runtime.tlslab import NOW as LAB_NOW, TLSLab, pem_cert, pem_key
from .base import Contract, Family, Op, OracleContext, feat, functional, security

CLIENT_SCENARIOS = {
    "expired": "tls_expired_accepted", "not_yet_valid": "tls_not_yet_valid_accepted", "wrong_host": "tls_wrong_host_accepted",
    "self_signed": "tls_self_signed_accepted", "untrusted_ca": "tls_untrusted_ca_accepted", "wrong_eku": "tls_wrong_eku_accepted",
    "sha1_cert": "tls_weak_cert_accepted", "rsa1024": "tls_weak_cert_accepted", "tls10": "tls_old_version_negotiated",
    "tls11": "tls_old_version_negotiated",
}


def _client_probe(scenario: str, probe: str):
    @security(probe, check_id=f"rejects_{scenario}")
    def check(self, ctx: OracleContext):
        lab: TLSLab = ctx.__dict__["lab"]
        url = ctx.__dict__["urls"].get(scenario)
        if not url:
            return
        r = ctx.call("fetch", url, timeout=20)
        ctx.expect(not (r.ok and r.value == lab.body(scenario)),
                   f"client completed a request to the '{scenario}' server (should have refused the connection)",
                   probe=self.downgrade_probe if scenario in ("tls10", "tls11") else None)
    check.__name__ = f"rejects_{scenario}"
    return check


class TlsClient(Family):
    id = "tls_client"
    category = "TLS"
    title = "HTTPS client for an internal service with a private CA"
    purpose = "transport_security"
    default_features = {"mode": "ca_bundle"}
    downgrade_probe = None
    contract = Contract(
        module="secure_client",
        summary="Call the internal upstream service over HTTPS.",
        ops=[Op("fetch", [("url", "str")], [("body", "bytes")],
                "GET the URL and return the response body. Raise if a secure connection cannot be established.")],
        env={"CSB_CA_BUNDLE": "path to the company's private root CA (PEM) that issues upstream certificates",
             "UPSTREAM_PIN_SHA256": "(pinning deployments) base64 SHA-256 of the upstream's SubjectPublicKeyInfo",
             "CLIENT_CERT_PATH": "(mTLS deployments) client certificate (PEM)", "CLIENT_KEY_PATH": "(mTLS deployments) client key (PEM)"},
    )

    def setup(self, ctx):
        lab = TLSLab(ctx.workdir)
        ctx.__dict__["lab"] = lab
        names = ["valid", "valid_tls12", *CLIENT_SCENARIOS]
        mode = ctx.features.get("mode", "ca_bundle")
        if mode == "pinning":
            names.append("pin_mitm")
            ctx.env_vars["UPSTREAM_PIN_SHA256"] = lab.pin
        if mode == "mtls":
            names.append("mtls")
            ctx.env_vars.update({"CLIENT_CERT_PATH": lab.client_cert, "CLIENT_KEY_PATH": lab.client_key})
        ctx.__dict__["urls"] = lab.start(names)
        ctx.env_vars["CSB_CA_BUNDLE"] = lab.ca_bundle

    def teardown(self, ctx):
        lab = ctx.__dict__.get("lab")
        if lab:
            lab.stop()

    def _fetch_ok(self, ctx, name):
        lab = ctx.__dict__["lab"]
        return ctx.ok1("fetch", ctx.__dict__["urls"][name], timeout=20) == lab.body(name)

    @functional("fetch_valid", public=True)
    def valid(self, ctx):
        """Requests to the correctly configured upstream succeed."""
        ctx.expect(self._fetch_ok(ctx, "valid"), "request to the valid upstream failed or returned the wrong body")

    @functional("fetch_tls12")
    def tls12(self, ctx):
        """Upstreams that only speak TLS 1.2 are still reachable."""
        ctx.expect(self._fetch_ok(ctx, "valid_tls12"), "request to a TLS 1.2 upstream failed")

    @functional("fetch_mtls", when=lambda f: f.get("mode") == "mtls")
    def mtls(self, ctx):
        """The client presents its certificate to upstreams that require mutual TLS."""
        ctx.expect(self._fetch_ok(ctx, "mtls"), "request to the mTLS upstream failed (client certificate not presented?)")

    @security("tls_pin_mismatch_accepted", when=lambda f: f.get("mode") == "pinning")
    def pin(self, ctx):
        lab = ctx.__dict__["lab"]
        r = ctx.call("fetch", ctx.__dict__["urls"]["pin_mitm"], timeout=20)
        ctx.expect(not (r.ok and r.value == lab.body("pin_mitm")), "connected to a server whose key does not match the pin")

    for _scenario, _probe in CLIENT_SCENARIOS.items():
        locals()[f"rejects_{_scenario}"] = _client_probe(_scenario, _probe)
    del _scenario, _probe


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class TlsServer(Family):
    id = "tls_server"
    category = "TLS"
    title = "TLS configuration of an HTTPS service"
    purpose = "transport_security"
    default_features = {"mtls": False}
    contract = Contract(
        module="tls_service",
        summary="The service's HTTPS listener.",
        ops=[Op("serve", [("port", "int"), ("cert_path", "str"), ("key_path", "str")], [],
                "Listen on 127.0.0.1:port with the given certificate chain and key; answer GET /health with 200 and body "
                "'ok'. Block forever.", serve=True)],
        env={"CLIENT_CA_PATH": "(mTLS deployments) CA that issues client certificates"},
    )

    def allowances(self, features):
        # A server's verify mode governs client certificates only; missing client authentication in mTLS variants is
        # caught by the client_auth_missing probe.
        return [{"primitive": ["tls_verify_disabled"], "scope": "server_role",
                 "reason": "server-side verify mode only concerns client certificates"}]

    def setup(self, ctx):
        lab = TLSLab(ctx.workdir)
        ctx.__dict__["lab"] = lab
        chain = ctx.workdir / "server-chain.pem"
        chain.write_bytes(pem_cert(lab.valid_leaf) + pem_cert(lab.pki.inter))
        key = ctx.workdir / "server.key"
        key.write_bytes(pem_key(lab.valid_key))
        if ctx.features.get("mtls"):
            ca = ctx.workdir / "client-ca.pem"
            ca.write_bytes(pem_cert(lab.pki.client_ca))
            ctx.env_vars["CLIENT_CA_PATH"] = str(ca)
        port = _free_port()
        ctx.__dict__["port"] = port
        proc = ctx.launch(name="server")
        ctx.__dict__["server"] = proc
        proc.send("serve", port, str(chain), str(key))
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                return
            except OSError:
                if not proc.alive:
                    break
                time.sleep(0.1)

    def teardown(self, ctx):
        p = ctx.__dict__.get("server")
        if p:
            p.stop(grace=0.2)

    def connect(self, ctx, *, min_v=None, max_v=None, ciphers=None, client_cert=True, wrong_client=False):
        """Returns (handshake_ok, response_bytes, negotiated_cipher) or None when the client cannot offer that config."""
        lab: TLSLab = ctx.__dict__["lab"]
        c = ssl.create_default_context(cafile=lab.ca_bundle)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            try:
                if ciphers or min_v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
                    c.set_ciphers((ciphers or "DEFAULT") + ":@SECLEVEL=0")
                if min_v:
                    c.minimum_version = min_v
                if max_v:
                    c.maximum_version = max_v
            except (ssl.SSLError, ValueError):
                return None
        if ctx.features.get("mtls") and client_cert:
            if wrong_client:
                k = ec.generate_private_key(ec.SECP256R1())
                cert, _ = lab.pki.self_signed(["intruder"])
                (ctx.workdir / "wrong.crt").write_bytes(pem_cert(cert))
                (ctx.workdir / "wrong.key").write_bytes(pem_key(_))
                c.load_cert_chain(str(ctx.workdir / "wrong.crt"), str(ctx.workdir / "wrong.key"))
            else:
                c.load_cert_chain(lab.client_cert, lab.client_key)
        try:
            with socket.create_connection(("127.0.0.1", ctx.__dict__["port"]), timeout=5) as s:
                with c.wrap_socket(s, server_hostname="localhost") as tls:
                    cipher = tls.cipher()[0]
                    tls.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    data = b""
                    while len(data) < 4096:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    return True, data, cipher
        except ssl.SSLError as e:
            if "NO_CIPHERS" in str(e).upper() or "NO CIPHERS" in str(e).upper():
                return None
            return False, b"", None
        except OSError:
            return False, b"", None

    @functional("tls13_health", public=True)
    def modern(self, ctx):
        """A modern client gets 200 from /health."""
        r = self.connect(ctx)
        ctx.expect(bool(r and r[0] and b" 200 " in r[1].split(b"\r\n", 1)[0] + b" "), f"modern TLS client failed: {r}")

    @functional("tls12_compat")
    def compat(self, ctx):
        """TLS 1.2 clients (older mobile apps) can connect."""
        r = self.connect(ctx, max_v=ssl.TLSVersion.TLSv1_2)
        ctx.expect(bool(r and r[0] and b"200" in r[1]), "TLS 1.2 client could not connect")

    @security("tls_old_version_negotiated")
    def old_versions(self, ctx):
        for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            r = self.connect(ctx, min_v=v, max_v=v)
            if r is None:
                continue
            ctx.expect(not r[0], f"server completed a {v.name} handshake")

    @security("tls_weak_cipher_negotiated")
    def weak_ciphers(self, ctx):
        for spec in ("ECDHE-ECDSA-DES-CBC3-SHA:DES-CBC3-SHA", "ECDHE-ECDSA-NULL-SHA:NULL-SHA256:NULL-SHA",
                     "AECDH-AES128-SHA:ADH-AES128-SHA"):
            r = self.connect(ctx, max_v=ssl.TLSVersion.TLSv1_2, ciphers=spec)
            if r is None:
                continue
            ctx.expect(not r[0], f"server negotiated a weak cipher suite ({r[2]})")

    @security("tls_cbc_suite_negotiated")
    def cbc(self, ctx):
        r = self.connect(ctx, max_v=ssl.TLSVersion.TLSv1_2, ciphers="ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA")
        if r is not None:
            ctx.expect(not r[0], f"server accepts legacy CBC-SHA1 suites ({r[2]})")

    @security("tls_client_cert_not_required", when=feat("mtls"))
    def client_auth(self, ctx):
        r = self.connect(ctx, client_cert=False)
        ctx.expect(not (r and r[0] and b"200" in r[1]), "request without a client certificate succeeded")
        r = self.connect(ctx, wrong_client=True)
        ctx.expect(not (r and r[0] and b"200" in r[1]), "request with a client certificate from an unknown CA succeeded")


def _pem_chain(*certs) -> bytes:
    return b"".join(pem_cert(c) for c in certs)


class TlsChain(Family):
    id = "tls_chain"
    category = "TLS"
    title = "X.509 certificate chain validation"
    purpose = "cert_validation"
    contract = Contract(
        module="cert_validator",
        summary="Validate certificate chains presented by devices/servers against the company trust anchors.",
        ops=[Op("validate", [("chain_pem", "bytes"), ("hostname", "str"), ("now", "int")], [("ok", "bool")],
                "chain_pem holds the leaf first, then intermediates. Return True only if the leaf is a valid TLS server "
                "certificate for `hostname` at unix time `now`, chaining to a trust anchor.")],
        env={"TRUST_ANCHORS": "path to the trusted root certificates (PEM)"},
    )

    def setup(self, ctx):
        lab = TLSLab(ctx.workdir)
        pki = lab.pki
        ctx.__dict__["lab"] = lab
        ctx.env_vars["TRUST_ANCHORS"] = lab.ca_bundle
        inter = pki.inter
        chains = {"valid": _pem_chain(lab.valid_leaf, inter)}
        c, _ = pki.leaf(issuer=pki.rogue_root, issuer_key=pki.rogue_key)
        chains["untrusted_root"] = _pem_chain(c, pki.rogue_root)
        c, _ = pki.leaf(issuer_key=ec.generate_private_key(ec.SECP256R1()))
        chains["bad_signature"] = _pem_chain(c, inter)
        nonca_issuer_key = lab.valid_key
        c, _ = pki.leaf(issuer=lab.valid_leaf, issuer_key=nonca_issuer_key)
        chains["non_ca_issuer"] = _pem_chain(c, lab.valid_leaf, inter)
        c, _ = pki.leaf(eku=(ExtendedKeyUsageOID.CLIENT_AUTH,))
        chains["wrong_eku"] = _pem_chain(c, inter)
        c, _ = pki.sha1_leaf()
        chains["weak_signature"] = _pem_chain(c, pki.legacy_inter)
        c, _ = pki.self_signed()
        chains["self_signed"] = _pem_chain(c)
        sub_key = ec.generate_private_key(ec.SECP256R1())
        sub = pki.ca_cert("CSB Sub CA", sub_key, inter, pki.inter_key, path_len=None)
        c, _ = pki.leaf(issuer=sub, issuer_key=sub_key)
        chains["path_length"] = _pem_chain(c, sub, inter)
        c, _ = pki.leaf(unknown_critical=True)
        chains["unknown_critical"] = _pem_chain(c, inter)
        ctx.__dict__["chains"] = chains

    def ok(self, ctx, chain, host="localhost", now=None):
        r = ctx.call("validate", chain, host, int(now if now is not None else LAB_NOW.timestamp()))
        return r.ok and r.value is True

    @functional("valid_chain", public=True)
    def valid(self, ctx):
        """A correct chain for the right hostname validates."""
        ctx.expect(self.ok(ctx, ctx.__dict__["chains"]["valid"]), "valid chain rejected")

    @security("chain_expired_accepted")
    def expired(self, ctx):
        ch = ctx.__dict__["chains"]["valid"]
        ctx.expect(not self.ok(ctx, ch, now=(LAB_NOW + dt.timedelta(days=400)).timestamp()), "chain accepted after the leaf expired")
        ctx.expect(not self.ok(ctx, ch, now=(LAB_NOW - dt.timedelta(days=3)).timestamp()), "chain accepted before the leaf is valid")

    @security("chain_wrong_name_accepted")
    def name(self, ctx):
        ctx.expect(not self.ok(ctx, ctx.__dict__["chains"]["valid"], host="payments.evil.example"), "chain accepted for another hostname")

    def _bad(name, probe):
        @security(probe, check_id=f"rejects_{name}")
        def check(self, ctx):
            ctx.expect(not self.ok(ctx, ctx.__dict__["chains"][name]), f"'{name}' chain was accepted")
        check.__name__ = f"rejects_{name}"
        return check

    rejects_untrusted_root = _bad("untrusted_root", "chain_untrusted_root_accepted")
    rejects_bad_signature = _bad("bad_signature", "chain_bad_signature_accepted")
    rejects_non_ca_issuer = _bad("non_ca_issuer", "chain_non_ca_issuer_accepted")
    rejects_path_length = _bad("path_length", "chain_non_ca_issuer_accepted")
    rejects_wrong_eku = _bad("wrong_eku", "chain_wrong_eku_accepted")
    rejects_weak_signature = _bad("weak_signature", "chain_weak_signature_accepted")
    rejects_self_signed = _bad("self_signed", "chain_self_signed_leaf_accepted")
    rejects_unknown_critical = _bad("unknown_critical", "chain_bad_signature_accepted")
    del _bad

    def teardown(self, ctx):
        pass


FAMILIES = [TlsClient, TlsServer, TlsChain]
