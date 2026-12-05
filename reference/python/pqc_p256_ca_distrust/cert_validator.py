"""Certificate chain validation with the P-256 CA-key distrust (reference solution).

Standard RFC 5280 / CA-B Forum path validation, then: from P256_CA_CUTOFF on, reject the chain if any CA
certificate on the validated path (intermediates and the trust anchor) has an ECDSA P-256 key. Leaf keys and
other CA key types are unaffected, and certificates issued before the cut-off are not grandfathered.
"""
import datetime
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError


def _anchors() -> list[x509.Certificate]:
    with open(os.environ["TRUST_ANCHORS"], "rb") as f:
        return x509.load_pem_x509_certificates(f.read())


def _subject(hostname: str):
    try:
        return x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        return x509.DNSName(hostname)


def _p256(cert: x509.Certificate) -> bool:
    key = cert.public_key()
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def validate(chain_pem: bytes, hostname: str, now: int) -> bool:
    try:
        certs = x509.load_pem_x509_certificates(chain_pem)
    except ValueError:
        return False
    when = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    verifier = PolicyBuilder().store(Store(_anchors())).time(when).build_server_verifier(_subject(hostname))
    try:
        path = verifier.verify(certs[0], certs[1:])
    except VerificationError:
        return False
    if now >= int(os.environ["P256_CA_CUTOFF"]) and any(_p256(ca) for ca in path[1:]):
        return False
    return True
