"""Certificate chain validation as currently deployed: RFC 5280 / CA-B Forum path validation with a
server-authentication policy, using cryptography's verifier."""
import datetime
import ipaddress
import os

from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError


def _anchors() -> list[x509.Certificate]:
    with open(os.environ["TRUST_ANCHORS"], "rb") as f:
        return x509.load_pem_x509_certificates(f.read())


def _subject(hostname: str):
    try:
        return x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        return x509.DNSName(hostname)


def validate(chain_pem: bytes, hostname: str, now: int) -> bool:
    try:
        certs = x509.load_pem_x509_certificates(chain_pem)
    except ValueError:
        return False
    when = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    verifier = PolicyBuilder().store(Store(_anchors())).time(when).build_server_verifier(_subject(hostname))
    try:
        verifier.verify(certs[0], certs[1:])
        return True
    except VerificationError:
        return False
