"""Per-language scaffolding: protocol driver, host-service shim and editable stub."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from ..families.base import Contract, Op


@dataclass
class Scaffold:
    files: dict[str, str]
    editable: list[str]
    protected: list[str]
    source_globs: list[str]
    build: list[list[str]] = field(default_factory=list)
    run: list[str] = field(default_factory=list)
    notes: str = ""


def snake(name: str) -> str:
    return name


def camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w[:1].upper() + w[1:] for w in rest)


def pascal(name: str) -> str:
    return "".join(w[:1].upper() + w[1:] for w in name.split("_"))


def kebab(name: str) -> str:
    return name.replace("_", "-")


def doc_lines(op: Op) -> list[str]:
    lines = [l.strip() for l in op.doc.strip().splitlines() if l.strip()]
    if op.args:
        lines.append("Args: " + ", ".join(f"{n} ({t})" for n, t in op.args))
    if op.returns:
        lines.append("Returns: " + ", ".join(f"{n} ({t})" for n, t in op.returns))
    if op.serve:
        lines.append("This call never returns: start serving and block forever.")
    return lines


HOST_DOC = {
    "store": "store_get(key) -> bytes|None, store_put(key, value), store_delete(key), store_keys(prefix) -> list of keys "
             "(persistent key-value storage; survives restarts)",
    "kms": "kms_generate_data_key(key_id, context) -> (plaintext_key, wrapped_key), kms_encrypt(key_id, plaintext, context), "
           "kms_decrypt(wrapped, context) (managed KMS; key material never leaves it)",
    "keys": "keys_active() -> version, keys_get(version) -> 32-byte key (versioned application keyring; retired versions raise)",
}


Generator = Callable[[Contract, dict], Scaffold]
_REGISTRY: dict[str, Generator] = {}


def register(lang: str):
    def deco(fn: Generator) -> Generator:
        _REGISTRY[lang] = fn
        return fn
    return deco


def generator(lang: str) -> Generator:
    if not _REGISTRY:
        from . import langs  # noqa: F401  (registers all generators)
    return _REGISTRY[lang]


def languages() -> list[str]:
    if not _REGISTRY:
        from . import langs  # noqa: F401
    return sorted(_REGISTRY)


def module_names(contract: Contract) -> dict[str, str]:
    m = contract.module
    return {"snake": m, "camel": camel(m), "pascal": pascal(m), "kebab": kebab(m)}


_IDENT = re.compile(r"^[a-z][a-z0-9_]*$")


def check_contract(contract: Contract):
    assert _IDENT.match(contract.module), contract.module
    for op in contract.ops:
        assert _IDENT.match(op.name), op.name
