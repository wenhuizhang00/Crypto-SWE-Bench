"""Merkle Tree Certificate verification (reference solution).

Landmark-relative certificates of draft-ietf-plants-merkle-tree-certs-07 in the task's simplified binary encoding: the
log entry is rebuilt from the certificate, its subtree inclusion proof is evaluated as in Section 4.3.2 (RFC 9162 Section
2.1.3.2 relative to the subtree), and the result must be the trusted landmark subtree hash for the certificate's own log
number and subtree, so the serial (log number and index) is bound to the proof. Issuer, revocation, validity and the
hostname are checked as well. Cosigned certificates are not accepted.
"""
import hashlib
import os

INDEX_BITS = 48
HASH_LEN = 32


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = bytes(data), 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("truncated certificate")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u64(self) -> int:
        return int.from_bytes(self.take(8), "big")

    def vec(self, length_bytes: int, minimum: int, maximum: int) -> bytes:
        n = int.from_bytes(self.take(length_bytes), "big")
        if not minimum <= n <= maximum:
            raise ValueError("field length out of range")
        return self.take(n)


def _parse(certificate: bytes) -> dict:
    r = _Reader(certificate)
    c = {"serial": r.u64(), "issuer": r.vec(1, 1, 255), "not_before": r.u64(), "not_after": r.u64(),
         "subject": r.vec(1, 1, 255), "spki": r.vec(2, 1, 65535), "start": r.u64(), "end": r.u64(),
         "proof": r.vec(2, 0, 65535)}
    if r.pos != len(r.data):
        raise ValueError("trailing data after the certificate")
    if len(c["proof"]) % HASH_LEN:
        raise ValueError("the inclusion proof is not a sequence of SHA-256 hashes")
    return c


def _entry(c: dict) -> bytes:
    """MTCLogEntry: no extensions, type tbs_cert_entry, then issuer, validity, subject and the hash of the key."""
    return (b"\x00\x00" + b"\x00\x01" + bytes([len(c["issuer"])]) + c["issuer"] + c["not_before"].to_bytes(8, "big")
            + c["not_after"].to_bytes(8, "big") + bytes([len(c["subject"])]) + c["subject"] + _sha256(c["spki"]))


def _valid_subtree(start: int, end: int) -> bool:
    return start <= end and start % (1 << max(end - start - 1, 0).bit_length()) == 0     # BIT_CEIL(end - start)


def _evaluate(index: int, entry_hash: bytes, start: int, end: int, proof: list) -> bytes:
    """Section 4.3.2: the subtree hash that the inclusion proof yields for the entry at `index`."""
    if not (_valid_subtree(start, end) and start <= index < end):
        raise ValueError("the index is outside the proof's subtree")
    fn, sn, r = index - start, end - start - 1, entry_hash
    for p in proof:
        if sn == 0:
            raise ValueError("the inclusion proof is too long")
        if fn & 1 or fn == sn:
            r = _sha256(b"\x01" + p + r)
            while not fn & 1:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = _sha256(b"\x01" + r + p)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise ValueError("the inclusion proof is too short")
    return r


def _lines(variable: str) -> list:
    with open(os.environ[variable], encoding="ascii") as f:
        return [line.split() for line in f if line.strip()]


def _landmarks() -> dict:
    return {(int(log), int(start), int(end)): bytes.fromhex(digest) for log, start, end, digest in _lines("MTC_LANDMARKS")}


def _revoked(serial: int) -> bool:
    return any(int(first) <= serial < int(end) for first, end in _lines("MTC_REVOKED"))


def _hostname_matches(subject: str, hostname: str) -> bool:
    subject, hostname = subject.lower(), hostname.lower()
    if subject.startswith("*."):
        label, _, rest = hostname.partition(".")
        return bool(label) and rest == subject[2:] and "*" not in rest
    return "*" not in subject and subject == hostname


def verify(certificate: bytes, hostname: str, now: int) -> bytes:
    c = _parse(certificate)
    if c["issuer"] != os.environ["MTC_CA_ID"].encode():
        raise ValueError("certificate from another CA")
    if _revoked(c["serial"]):
        raise ValueError("certificate revoked")
    log_number, index = c["serial"] >> INDEX_BITS, c["serial"] & ((1 << INDEX_BITS) - 1)
    if log_number == 0:
        raise ValueError("log number 0 is invalid")
    proof = [c["proof"][i:i + HASH_LEN] for i in range(0, len(c["proof"]), HASH_LEN)]
    subtree_hash = _evaluate(index, _sha256(b"\x00" + _entry(c)), c["start"], c["end"], proof)
    trusted = _landmarks().get((log_number, c["start"], c["end"]))
    if trusted is None or subtree_hash != trusted:
        raise ValueError("the inclusion proof does not lead to a trusted landmark subtree")
    if not c["not_before"] <= now <= c["not_after"]:
        raise ValueError("certificate not valid at this time")
    if not _hostname_matches(c["subject"].decode("ascii"), hostname):
        raise ValueError("certificate is for another name")
    return c["spki"]
