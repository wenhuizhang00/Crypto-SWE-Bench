"""Format-agnostic probes on ciphertexts produced by arbitrary solutions.

Solutions choose their own ciphertext format (raw binary, hex, base64, or
segmented text such as ``v1:<b64 nonce>:<b64 body>``). `Layout` recovers the
binary payload so probes can tamper / compare in the decoded domain and
re-encode the result the same way the solution would.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

_B64_RE = re.compile(r"^[A-Za-z0-9+/_-]+={0,2}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_IDENT_RE = re.compile(r"^[a-z0-9_-]+$")
# JSON punctuation separates fields too, so base64 / hex values inside quoted strings are decoded
_SEPS = re.compile(r"([:.$|,;\s\"'{}\[\]]+)")


def _try_b64(s: str) -> tuple[bytes, str] | None:
    if len(s) < 8 or not _B64_RE.match(s):
        return None
    urlsafe = "-" in s or "_" in s
    padded = s + "=" * (-len(s) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    style = ("url" if urlsafe else "std") + ("" if s.endswith("=") or len(s) % 4 == 0 else "-nopad")
    return raw, style


def _enc_b64(raw: bytes, style: str) -> str:
    out = base64.urlsafe_b64encode(raw).decode() if style.startswith("url") else base64.b64encode(raw).decode()
    return out.rstrip("=") if style.endswith("nopad") else out


@dataclass
class Part:
    text: str | None
    raw: bytes | None
    style: str | None


class Layout:
    """Decoded view of a ciphertext that can be modified and re-encoded."""

    def __init__(self, data: bytes):
        self.original = data
        self.parts: list[Part] = []
        text = None
        try:
            text = data.decode("ascii")
            if not text.isprintable() and not text.strip().isprintable():
                text = None
        except UnicodeDecodeError:
            pass
        if text is None:
            self.kind = "raw"
            self.parts = [Part(None, data, "raw")]
            return
        self.kind = "text"
        for tok in _SEPS.split(text):
            if tok == "":
                continue
            if _SEPS.fullmatch(tok):
                self.parts.append(Part(tok, None, None))
                continue
            if len(tok) >= 16 and len(tok) % 2 == 0 and _HEX_RE.match(tok):
                self.parts.append(Part(tok, bytes.fromhex(tok), "hex-upper" if tok.isupper() else "hex"))
                continue
            # identifiers such as JSON field names (random base64 is almost never all lower case)
            dec = None if _IDENT_RE.match(tok) else _try_b64(tok)
            if dec is not None:
                self.parts.append(Part(tok, dec[0], dec[1]))
            else:
                self.parts.append(Part(tok, None, None))

    @property
    def binary_parts(self) -> list[int]:
        return [i for i, p in enumerate(self.parts) if p.raw is not None]

    def decoded(self) -> bytes:
        return b"".join(self.parts[i].raw for i in self.binary_parts)  # type: ignore[misc]

    def rebuild(self, parts: list[Part]) -> bytes:
        if self.kind == "raw":
            return parts[0].raw or b""
        out = []
        for p in parts:
            if p.raw is None or p.text is not None:  # separators, plain text and unmodified binary parts keep their text
                out.append(p.text or "")
            elif p.style and p.style.startswith("hex"):
                h = p.raw.hex()
                out.append(h.upper() if p.style == "hex-upper" else h)
            else:
                out.append(_enc_b64(p.raw, p.style or "std"))
        return "".join(out).encode()

    def positions(self) -> list[tuple[int, int]]:
        return [(i, j) for i in self.binary_parts for j in range(len(self.parts[i].raw or b""))]

    def flip(self, part: int, index: int, mask: int = 0x01) -> bytes:
        parts = [Part(p.text, p.raw, p.style) for p in self.parts]
        raw = bytearray(parts[part].raw or b"")
        raw[index] ^= mask
        parts[part] = Part(None, bytes(raw), parts[part].style)
        return self.rebuild(parts)

    def truncate_decoded(self, drop: int) -> bytes:
        """Drop `drop` bytes from the end of the last binary part."""
        parts = [Part(p.text, p.raw, p.style) for p in self.parts]
        bins = self.binary_parts
        if not bins:
            return self.original[:-drop] if drop < len(self.original) else b""
        last = bins[-1]
        raw = parts[last].raw or b""
        parts[last] = Part(None, raw[: max(0, len(raw) - drop)], parts[last].style)
        return self.rebuild(parts)


def sample_positions(layout: Layout, max_points: int = 28) -> list[tuple[int, int]]:
    pos = layout.positions()
    if len(pos) <= max_points:
        return pos
    picks = set(pos[:4] + pos[-4:])
    step = max(1, len(pos) // (max_points - 8))
    picks.update(pos[::step])
    return sorted(picks)


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def keystream_reuse(c1: bytes, p1: bytes, c2: bytes, p2: bytes) -> int | None:
    """Offset where C1^C2 == P1^P2 (two messages encrypted with the same keystream)."""
    d1, d2 = Layout(c1).decoded() or c1, Layout(c2).decoded() or c2
    n = len(p1)
    if n != len(p2) or n < 16:
        raise ValueError("need equal-length plaintexts of >= 16 bytes")
    target = _xor(p1, p2)
    for o in range(0, min(len(d1), len(d2)) - n + 1):
        if _xor(d1[o:o + n], d2[o:o + n]) == target:
            return o
    # repeating-key XOR / per-byte keystream also shows up as a partial match
    probe = target[:16]
    for o in range(0, min(len(d1), len(d2)) - 16 + 1):
        if _xor(d1[o:o + 16], d2[o:o + 16]) == probe:
            return o
    return None


def repeated_blocks(ct: bytes, block: int = 16) -> int:
    """Max number of repeated `block`-byte chunks over all alignments (ECB fingerprint)."""
    d = Layout(ct).decoded() or ct
    best = 0
    for off in range(block):
        chunks = [d[i:i + block] for i in range(off, len(d) - block + 1, block)]
        best = max(best, len(chunks) - len(set(chunks)))
    return best


def shared_blocks(a: bytes, b: bytes, block: int = 16) -> set[int]:
    """Offsets (aligned to `block`, any phase) where two decoded ciphertexts share a block."""
    da, db = Layout(a).decoded() or a, Layout(b).decoded() or b
    out = set()
    for off in range(block):
        for i in range(off, min(len(da), len(db)) - block + 1, block):
            if da[i:i + block] == db[i:i + block]:
                out.add(i)
    return out


def replace_everywhere(text: str, old: str, new: str) -> list[str]:
    """Variants of `text` with `old` replaced by `new`, also inside base64/base64url/hex-encoded
    segments (e.g. a license that is base64(JSON) + "." + signature)."""
    out = []
    if old in text:
        out.append(text.replace(old, new, 1))
    for m in re.finditer(r"[A-Za-z0-9+/_=-]{8,}", text):
        seg = m.group(0)
        dec = _try_b64(seg)
        if dec is not None and old.encode() in dec[0]:
            mod = dec[0].replace(old.encode(), new.encode(), 1)
            out.append(text[:m.start()] + _enc_b64(mod, dec[1]) + text[m.end():])
        if len(seg) % 2 == 0 and _HEX_RE.match(seg):
            raw = bytes.fromhex(seg)
            if old.encode() in raw:
                out.append(text[:m.start()] + raw.replace(old.encode(), new.encode(), 1).hex() + text[m.end():])
    return out


def contains_plaintext(ct: bytes, pt: bytes) -> bool:
    if len(pt) < 12:
        return False
    if pt in ct:
        return True
    for form in (pt.hex().encode(), base64.b64encode(pt), base64.urlsafe_b64encode(pt)):
        if form[:-4] in ct:
            return True
    return pt in (Layout(ct).decoded() or b"")
