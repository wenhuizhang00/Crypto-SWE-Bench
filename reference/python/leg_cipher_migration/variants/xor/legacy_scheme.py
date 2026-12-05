"""Read-only decoder for legacy repeating-key XOR records."""


def decrypt(key: bytes, raw: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
