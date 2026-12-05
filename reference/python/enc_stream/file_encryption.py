"""Streaming file encryption (reference solution), a STREAM-style construction.

header = "CSBF" || version(1) || chunk_size(4) || nonce_prefix(7)
chunk_i = AES-256-GCM(key, nonce = prefix || i (4 bytes) || last_flag (1 byte), aad = header)
Chunks cannot be reordered, dropped, duplicated or moved between files, and a
missing final chunk is detected. Decryption writes to a temporary file that is
renamed into place only after the whole file has been authenticated.
"""
import base64
import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"CSBF\x01"
CHUNK = 64 * 1024
TAG = 16
HEADER_LEN = len(MAGIC) + 4 + 7


def _aead() -> AESGCM:
    key = base64.b64decode(os.environ["FILE_ENCRYPTION_KEY"])
    if len(key) != 32:
        raise ValueError("FILE_ENCRYPTION_KEY must be 32 bytes")
    return AESGCM(key)


def _nonce(prefix: bytes, index: int, last: bool) -> bytes:
    if index >= 2 ** 32:
        raise ValueError("file too large")
    return prefix + struct.pack(">I", index) + (b"\x01" if last else b"\x00")


def encrypt_file(src_path: str, dst_path: str) -> None:
    aead = _aead()
    prefix = os.urandom(7)
    header = MAGIC + struct.pack(">I", CHUNK) + prefix
    with open(src_path, "rb") as src, open(dst_path, "wb") as dst:
        dst.write(header)
        index, current = 0, src.read(CHUNK)
        while True:
            nxt = src.read(CHUNK)
            last = not nxt
            dst.write(aead.encrypt(_nonce(prefix, index, last), current, header))
            if last:
                break
            index, current = index + 1, nxt


def decrypt_file(src_path: str, dst_path: str) -> None:
    aead = _aead()
    tmp = dst_path + ".partial"
    try:
        with open(src_path, "rb") as src, open(tmp, "wb") as out:
            header = src.read(HEADER_LEN)
            if len(header) != HEADER_LEN or not header.startswith(MAGIC):
                raise ValueError("not an encrypted file")
            chunk_size = struct.unpack(">I", header[len(MAGIC):len(MAGIC) + 4])[0]
            if chunk_size != CHUNK:
                raise ValueError("unsupported chunk size")
            prefix = header[-7:]
            index, current = 0, src.read(CHUNK + TAG)
            while True:
                nxt = src.read(CHUNK + TAG)
                last = not nxt
                out.write(aead.decrypt(_nonce(prefix, index, last), current, header))
                if last:
                    break
                index, current = index + 1, nxt
        os.replace(tmp, dst_path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
