"""RFC 6962 Merkle tree hash and audit-path verification (reference; RFC 9162 2.1.3.2 algorithm)."""
import hashlib
import hmac


def _leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return _leaf(leaves[0])
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return _node(root(leaves[:k]), root(leaves[k:]))


def verify_inclusion(root_hash: bytes, leaf: bytes, index: int, tree_size: int, proof: list[bytes]) -> bool:
    if index < 0 or index >= tree_size:
        return False
    fn, sn, r = index, tree_size - 1, _leaf(leaf)
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn & 1 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r, root_hash)
