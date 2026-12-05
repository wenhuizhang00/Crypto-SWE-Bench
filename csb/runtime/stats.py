"""Entropy and distribution checks for tokens and codes."""
from __future__ import annotations

import math
import os
from collections import Counter

STANDARD_ALPHABETS = [2, 10, 16, 26, 32, 36, 52, 58, 62, 64, 85, 94]


def strip_affixes(tokens: list[str]) -> list[str]:
    if len(tokens) < 2:
        return tokens
    prefix = os.path.commonprefix(tokens)
    suffix = os.path.commonprefix([t[::-1] for t in tokens])[::-1]
    out = []
    for t in tokens:
        core = t[len(prefix):]
        if suffix and core.endswith(suffix):
            core = core[: len(core) - len(suffix)]
        out.append(core)
    return out


def estimate_entropy_bits(tokens: list[str]) -> float:
    """Upper-bound estimate of per-token entropy: length x log2(alphabet).

    Fixed prefixes/suffixes are stripped; the observed alphabet is rounded up to
    the nearest standard alphabet (hex, base32, base58, base64 ...). Separators
    that appear at identical positions in every token are ignored.
    """
    cores = strip_affixes(tokens)
    if not cores:
        return 0.0
    length = min(len(c) for c in cores)
    if length == 0:
        return 0.0
    fixed = {i for i in range(length) if len({c[i] for c in cores}) == 1} if len(cores) > 20 else set()
    alphabet = set("".join(c for c in cores))
    k = next((a for a in STANDARD_ALPHABETS if a >= len(alphabet)), len(alphabet))
    return (length - len(fixed)) * math.log2(max(k, 2))


def chi_square_uniform(symbols: list[str], alphabet: list[str]) -> float:
    counts = Counter(symbols)
    n = len(symbols)
    exp = n / len(alphabet)
    return sum((counts.get(a, 0) - exp) ** 2 / exp for a in alphabet)


# chi-square critical values at p = 1e-4 (dof -> value); used to keep false positives negligible
CHI2_P1E4 = {9: 33.72, 15: 42.58, 25: 54.05, 31: 61.10, 35: 65.95, 57: 92.01, 61: 97.04, 63: 99.61}


def chi2_critical(dof: int) -> float:
    if dof in CHI2_P1E4:
        return CHI2_P1E4[dof]
    # Wilson-Hilferty approximation, z(1e-4) = 3.719
    z = 3.719
    return dof * (1 - 2 / (9 * dof) + z * math.sqrt(2 / (9 * dof))) ** 3
