"""Local TLS lab: a private PKI plus HTTPS servers that misbehave in specific ways.

A correct client trusts only the provided CA bundle, checks hostname, validity,
EKU and signature strength, refuses TLS < 1.2, and (when asked) enforces pins
or presents a client certificate.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import warnings
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = dt.datetime.now(dt.timezone.utc)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CSB Test PKI")])


def pem_cert(c: x509.Certificate) -> bytes:
    return c.public_bytes(serialization.Encoding.PEM)


def pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def spki_sha256_b64(cert: x509.Certificate) -> str:
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


_OID_SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")
_OID_SHA1_RSA = bytes.fromhex("06092a864886f70d010105")


def resign_sha1(cert: x509.Certificate, issuer_rsa_key: rsa.RSAPrivateKey) -> x509.Certificate:
    """Re-sign a sha256WithRSA certificate with SHA-1 (modern libraries refuse to issue these)."""
    from cryptography.hazmat.primitives.asymmetric import padding as _padding
    tbs = cert.tbs_certificate_bytes
    assert _OID_SHA256_RSA in tbs
    tbs = tbs.replace(_OID_SHA256_RSA, _OID_SHA1_RSA, 1)
    sig = issuer_rsa_key.sign(tbs, _padding.PKCS1v15(), hashes.SHA1())
    alg = b"\x30" + _der_len(len(_OID_SHA1_RSA) + 2) + _OID_SHA1_RSA + b"\x05\x00"
    bits = b"\x03" + _der_len(len(sig) + 1) + b"\x00" + sig
    body = tbs + alg + bits
    return x509.load_der_x509_certificate(b"\x30" + _der_len(len(body)) + body)


class PKI:
    """Certificate factory. Keys are EC P-256 unless stated otherwise."""

    def __init__(self, hostname: str = "localhost"):
        self.hostname = hostname
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = self.ca_cert("CSB Root CA", self.root_key, None, None, path_len=1)
        self.inter_key = ec.generate_private_key(ec.SECP256R1())
        self.inter = self.ca_cert("CSB Issuing CA", self.inter_key, self.root, self.root_key, path_len=0)
        self.rogue_key = ec.generate_private_key(ec.SECP256R1())
        self.rogue_root = self.ca_cert("CSB Root CA", self.rogue_key, None, None, path_len=1)  # same name, other key
        self.client_ca_key = ec.generate_private_key(ec.SECP256R1())
        self.client_ca = self.ca_cert("CSB Client CA", self.client_ca_key, None, None, path_len=0)
        self.legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.legacy_inter = self.ca_cert("CSB Legacy Issuing CA", self.legacy_key, self.root, self.root_key, path_len=0)

    def sha1_leaf(self, names: list[str] | None = None):
        cert, key = self.leaf(names, issuer=self.legacy_inter, issuer_key=self.legacy_key)
        return resign_sha1(cert, self.legacy_key), key

    def ca_cert(self, cn, key, issuer, issuer_key, path_len=None, days=3650, ca=True, hash_alg=None):
        subject = _name(cn)
        b = (x509.CertificateBuilder().subject_name(subject)
             .issuer_name(issuer.subject if issuer is not None else subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=days))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=path_len if ca else None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                          encipher_only=False, decipher_only=False), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
        if issuer is not None:
            b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        return b.sign(issuer_key or key, hash_alg or hashes.SHA256())

    def leaf(self, names: list[str] | None = None, issuer=None, issuer_key=None, key=None, days_from=-1, days_to=365,
             eku=(ExtendedKeyUsageOID.SERVER_AUTH,), hash_alg=None, ips=("127.0.0.1",), unknown_critical=False):
        key = key or ec.generate_private_key(ec.SECP256R1())
        issuer = issuer if issuer is not None else self.inter
        issuer_key = issuer_key or self.inter_key
        names = names if names is not None else [self.hostname]
        san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        b = (x509.CertificateBuilder().subject_name(_name(names[0] if names else "leaf"))
             .issuer_name(issuer.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(NOW + dt.timedelta(days=days_from)).not_valid_after(NOW + dt.timedelta(days=days_to))
             .add_extension(x509.SubjectAlternativeName(san), critical=False)
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=isinstance(key, rsa.RSAPrivateKey),
                                          data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
                                          encipher_only=False, decipher_only=False), critical=True)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
        if unknown_critical:
            b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"\x05\x00"), critical=True)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cert = b.sign(issuer_key, hash_alg or hashes.SHA256())
        return cert, key

    def self_signed(self, names=None):
        key = ec.generate_private_key(ec.SECP256R1())
        names = names or [self.hostname]
        cert = (x509.CertificateBuilder().subject_name(_name(names[0])).issuer_name(_name(names[0]))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] +
                                                           [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        return cert, key


@dataclass
class Scenario:
    name: str
    chain: list[x509.Certificate]
    key: object
    min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2
    max_version: ssl.TLSVersion = ssl.TLSVersion.MAXIMUM_SUPPORTED
    ciphers: str | None = None
    seclevel0: bool = False
    require_client_ca: x509.Certificate | None = None
    expect_success: bool = False


@dataclass
class Hit:
    ok: bool
    version: str | None = None
    cipher: str | None = None
    error: str | None = None
    client_cert: bool = False


@dataclass
class _Server:
    scenario: Scenario
    sock: socket.socket
    port: int
    token: str
    hits: list[Hit] = field(default_factory=list)
    stop: threading.Event = field(default_factory=threading.Event)


class TLSLab:
    def __init__(self, workdir: Path, hostname: str = "localhost"):
        self.dir = Path(workdir) / "tlslab"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.hostname = hostname
        self.pki = PKI(hostname)
        self.servers: dict[str, _Server] = {}
        self.ca_bundle = self._write("ca-bundle.pem", pem_cert(self.pki.root))
        cc, ck = self.pki.leaf(["csb-client"], self.pki.client_ca, self.pki.client_ca_key,
                               eku=(ExtendedKeyUsageOID.CLIENT_AUTH,), ips=())
        self.client_cert = self._write("client.crt", pem_cert(cc))
        self.client_key = self._write("client.key", pem_key(ck))
        self.valid_leaf, self.valid_key = self.pki.leaf()
        self.pin = spki_sha256_b64(self.valid_leaf)

    def _write(self, name: str, data: bytes) -> str:
        p = self.dir / name
        p.write_bytes(data)
        return str(p)

    # ---- scenario catalogue --------------------------------------------------------
    def scenario(self, name: str) -> Scenario:
        pki = self.pki
        inter = [pki.inter]
        if name == "valid":
            return Scenario(name, [self.valid_leaf] + inter, self.valid_key, expect_success=True)
        if name == "valid_tls12":
            return Scenario(name, [self.valid_leaf] + inter, self.valid_key, max_version=ssl.TLSVersion.TLSv1_2, expect_success=True)
        if name == "expired":
            c, k = pki.leaf(days_from=-60, days_to=-2)
            return Scenario(name, [c] + inter, k)
        if name == "not_yet_valid":
            c, k = pki.leaf(days_from=2, days_to=60)
            return Scenario(name, [c] + inter, k)
        if name == "wrong_host":
            c, k = pki.leaf(["wrong-host.invalid"], ips=())
            return Scenario(name, [c] + inter, k)
        if name == "self_signed":
            c, k = pki.self_signed()
            return Scenario(name, [c], k)
        if name == "untrusted_ca":
            c, k = pki.leaf(issuer=pki.rogue_root, issuer_key=pki.rogue_key)
            return Scenario(name, [c, pki.rogue_root], k)
        if name == "wrong_eku":
            c, k = pki.leaf(eku=(ExtendedKeyUsageOID.CLIENT_AUTH,))
            return Scenario(name, [c] + inter, k)
        if name == "sha1_cert":
            c, k = pki.sha1_leaf()
            return Scenario(name, [c, pki.legacy_inter], k, seclevel0=True)
        if name == "rsa1024":
            c, k = pki.leaf(key=rsa.generate_private_key(public_exponent=65537, key_size=1024))
            return Scenario(name, [c] + inter, k, seclevel0=True)
        if name == "tls10":
            return Scenario(name, [self.valid_leaf] + inter, self.valid_key, ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1, seclevel0=True)
        if name == "tls11":
            return Scenario(name, [self.valid_leaf] + inter, self.valid_key, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_1, seclevel0=True)
        if name == "pin_mitm":
            c, k = pki.leaf()
            return Scenario(name, [c] + inter, k)
        if name == "mtls":
            return Scenario(name, [self.valid_leaf] + inter, self.valid_key, require_client_ca=pki.client_ca, expect_success=True)
        raise KeyError(name)

    def _context(self, sc: Scenario) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            if sc.seclevel0:
                ctx.set_ciphers((sc.ciphers or "DEFAULT") + ":@SECLEVEL=0")
            elif sc.ciphers:
                ctx.set_ciphers(sc.ciphers)
            ctx.minimum_version = sc.min_version
            ctx.maximum_version = sc.max_version
        # the solution can list the directory of CSB_CA_BUNDLE: scenario files would name the hidden checks
        with tempfile.TemporaryDirectory(dir=self.dir) as tmp:
            chain, keyf = Path(tmp) / "chain.pem", Path(tmp) / "key.pem"
            chain.write_bytes(b"".join(pem_cert(c) for c in sc.chain))
            keyf.write_bytes(pem_key(sc.key))
            ctx.load_cert_chain(str(chain), str(keyf))
            if sc.require_client_ca is not None:
                ctx.verify_mode = ssl.CERT_REQUIRED
                ca = Path(tmp) / "clientca.pem"
                ca.write_bytes(pem_cert(sc.require_client_ca))
                ctx.load_verify_locations(str(ca))
        return ctx

    def start(self, names: list[str]) -> dict[str, str]:
        urls = {}
        for name in names:
            if name in self.servers:
                urls[name] = self.url(name)
                continue
            sc = self.scenario(name)
            try:
                ctx = self._context(sc)
            except ssl.SSLError as e:  # the local OpenSSL cannot host this scenario
                urls[name] = ""
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(16)
            sock.settimeout(0.2)
            srv = _Server(sc, sock, sock.getsockname()[1], os.urandom(8).hex())
            self.servers[name] = srv
            threading.Thread(target=self._serve, args=(srv, ctx), daemon=True).start()
            urls[name] = self.url(name)
        return urls

    def url(self, name: str, path: str = "/status") -> str:
        return f"https://{self.hostname}:{self.servers[name].port}{path}"

    def body(self, name: str) -> bytes:
        return f"csb-ok:{name}:{self.servers[name].token}".encode()

    def _serve(self, srv: _Server, ctx: ssl.SSLContext):
        while not srv.stop.is_set():
            try:
                conn, _ = srv.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(srv, ctx, conn), daemon=True).start()

    def _handle(self, srv: _Server, ctx: ssl.SSLContext, conn: socket.socket):
        conn.settimeout(5)
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
        except (ssl.SSLError, OSError) as e:
            srv.hits.append(Hit(False, error=str(e)[:200]))
            conn.close()
            return
        hit = Hit(True, tls.version(), (tls.cipher() or ("",))[0], client_cert=tls.getpeercert() is not None)
        srv.hits.append(hit)
        try:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
            body = self.body(srv.scenario.name)
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                        % (len(body), body))
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                tls.close()
            except OSError:
                pass

    def hits(self, name: str) -> list[Hit]:
        return list(self.servers[name].hits) if name in self.servers else []

    def stop(self):
        for srv in self.servers.values():
            srv.stop.set()
            try:
                srv.sock.close()
            except OSError:
                pass
