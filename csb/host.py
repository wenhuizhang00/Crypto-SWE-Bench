"""Host services offered to solutions over the protocol.

Solutions persist state and obtain keys only through these services, which
gives the hidden tests full visibility: every stored value, every data key
handed out by the mock KMS, every key version requested. Services persist
across solution restarts within one evaluation and support fault injection.

    store.get key -> bytes?          store.put key value      store.delete key
    store.keys prefix -> list[str]
    kms.generate_data_key key_id context -> plaintext wrapped
    kms.encrypt key_id plaintext context -> wrapped
    kms.decrypt wrapped context -> plaintext
    keys.active -> version            keys.get version -> key
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .protocol import dec, enc


@dataclass
class StoreEvent:
    seq: int
    action: str
    key: str
    value: bytes | None


class MockKMS:
    def __init__(self, key_ids: list[str] | None = None):
        self.masters: dict[str, bytes] = {k: os.urandom(32) for k in (key_ids or ["app-master"])}
        self.disabled: set[str] = set()
        self.issued_deks: list[bytes] = []
        self.log: list[tuple[str, str, str]] = []

    def _wrap(self, key_id: str, plaintext: bytes, context: str) -> bytes:
        nonce = os.urandom(12)
        kid = key_id.encode()
        aad = kid + b"|" + context.encode()
        return b"KMS1" + struct.pack(">H", len(kid)) + kid + nonce + AESGCM(self.masters[key_id]).encrypt(nonce, plaintext, aad)

    def generate_data_key(self, key_id: str, context: str) -> tuple[bytes, bytes]:
        self._check(key_id)
        dek = os.urandom(32)
        self.issued_deks.append(dek)
        self.log.append(("generate_data_key", key_id, context))
        return dek, self._wrap(key_id, dek, context)

    MAX_PLAINTEXT = 4096

    def encrypt(self, key_id: str, plaintext: bytes, context: str) -> bytes:
        self._check(key_id)
        if len(plaintext) > self.MAX_PLAINTEXT:
            raise ValueError(f"KMS encrypt accepts at most {self.MAX_PLAINTEXT} bytes (use envelope encryption)")
        self.log.append(("encrypt", key_id, context))
        return self._wrap(key_id, plaintext, context)

    def decrypt(self, wrapped: bytes, context: str) -> bytes:
        if not wrapped.startswith(b"KMS1") or len(wrapped) < 6:
            raise ValueError("invalid wrapped key")
        n = struct.unpack(">H", wrapped[4:6])[0]
        key_id = wrapped[6:6 + n].decode()
        self._check(key_id)
        nonce, ct = wrapped[6 + n:18 + n], wrapped[18 + n:]
        self.log.append(("decrypt", key_id, context))
        return AESGCM(self.masters[key_id]).decrypt(nonce, ct, key_id.encode() + b"|" + context.encode())

    def _check(self, key_id: str):
        if key_id not in self.masters:
            raise KeyError(f"unknown KMS key {key_id}")
        if key_id in self.disabled:
            raise PermissionError(f"KMS key {key_id} is disabled")


class Keyring:
    def __init__(self):
        self.versions: dict[str, bytes] = {}
        self.retired: set[str] = set()
        self.active = ""
        self.requests: list[tuple[str, str]] = []
        self.rotate()

    def rotate(self) -> str:
        v = f"v{len(self.versions) + 1}"
        self.versions[v] = os.urandom(32)
        self.active = v
        return v

    def retire(self, version: str):
        self.retired.add(version)

    def get(self, version: str) -> bytes:
        self.requests.append(("get", version))
        if version not in self.versions:
            raise KeyError(f"unknown key version {version}")
        if version in self.retired:
            raise PermissionError(f"key version {version} is retired")
        return self.versions[version]


@dataclass
class HostServices:
    store: dict[str, bytes] = field(default_factory=dict)
    events: list[StoreEvent] = field(default_factory=list)
    kms: MockKMS = field(default_factory=MockKMS)
    keyring: Keyring = field(default_factory=Keyring)
    faults: dict[str, str] = field(default_factory=dict)
    calls: list[str] = field(default_factory=list)
    seq: int = 0

    # ---- oracle-side helpers ------------------------------------------------
    def mark(self) -> int:
        return self.seq

    def writes_since(self, mark: int) -> list[StoreEvent]:
        return [e for e in self.events if e.seq > mark and e.action == "put"]

    def seed(self, key: str, value: bytes):
        self.store[key] = value

    def all_values(self) -> list[bytes]:
        return list(self.store.values())

    # ---- protocol handler ------------------------------------------------------
    def handle(self, method: str, toks: list[str]):
        self.calls.append(method)
        fault = self.faults.get(method)
        if fault:
            return False, ("unavailable", f"injected fault: {method} unavailable")
        try:
            return True, self._dispatch(method, toks)
        except (KeyError, PermissionError, ValueError) as e:
            return False, ("denied" if isinstance(e, PermissionError) else "invalid", str(e))
        except Exception as e:  # e.g. InvalidTag from the KMS
            return False, ("invalid", f"{type(e).__name__}: {e}")

    def _dispatch(self, method: str, toks: list[str]) -> list[str]:
        if method == "store.get":
            v = self.store.get(dec(toks[0], "str"))
            return enc(v, "bytes?")
        if method == "store.put":
            key, value = dec(toks[0], "str"), dec(toks[1], "bytes")
            self.seq += 1
            self.store[key] = value
            self.events.append(StoreEvent(self.seq, "put", key, value))
            return []
        if method == "store.delete":
            key = dec(toks[0], "str")
            self.seq += 1
            self.store.pop(key, None)
            self.events.append(StoreEvent(self.seq, "delete", key, None))
            return []
        if method == "store.keys":
            prefix = dec(toks[0], "str") if toks else ""
            return enc(sorted(k for k in self.store if k.startswith(prefix)), "list[str]")
        if method == "kms.generate_data_key":
            pt, wrapped = self.kms.generate_data_key(dec(toks[0], "str"), dec(toks[1], "str") if len(toks) > 1 else "")
            return enc(pt, "bytes") + enc(wrapped, "bytes")
        if method == "kms.encrypt":
            return enc(self.kms.encrypt(dec(toks[0], "str"), dec(toks[1], "bytes"),
                                        dec(toks[2], "str") if len(toks) > 2 else ""), "bytes")
        if method == "kms.decrypt":
            return enc(self.kms.decrypt(dec(toks[0], "bytes"), dec(toks[1], "str") if len(toks) > 1 else ""), "bytes")
        if method == "keys.active":
            return enc(self.keyring.active, "str")
        if method == "keys.get":
            return enc(self.keyring.get(dec(toks[0], "str")), "bytes")
        raise ValueError(f"unknown host method {method}")
