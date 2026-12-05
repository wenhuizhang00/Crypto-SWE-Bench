"""Shared helpers for language generators."""
from __future__ import annotations

from ..families.base import Contract, Op
from . import HOST_DOC, camel, doc_lines, pascal

HOST_METHODS = [
    # (protocol method, snake name, args [(name, type)], returns [(name, type)])
    ("store.get", "store_get", [("key", "str")], [("value", "bytes?")]),
    ("store.put", "store_put", [("key", "str"), ("value", "bytes")], []),
    ("store.delete", "store_delete", [("key", "str")], []),
    ("store.keys", "store_keys", [("prefix", "str")], [("keys", "list[str]")]),
    ("kms.generate_data_key", "kms_generate_data_key", [("key_id", "str"), ("context", "str")], [("plaintext", "bytes"), ("wrapped", "bytes")]),
    ("kms.encrypt", "kms_encrypt", [("key_id", "str"), ("plaintext", "bytes"), ("context", "str")], [("wrapped", "bytes")]),
    ("kms.decrypt", "kms_decrypt", [("wrapped", "bytes"), ("context", "str")], [("plaintext", "bytes")]),
    ("keys.active", "keys_active", [], [("version", "str")]),
    ("keys.get", "keys_get", [("version", "str")], [("key", "bytes")]),
]


def host_doc(contract: Contract, style: str = "snake") -> list[str]:
    conv = {"snake": lambda s: s, "camel": camel, "pascal": pascal}[style]
    out = []
    for h in contract.host:
        names = [conv(m[1]) for m in HOST_METHODS if m[1].startswith({"store": "store_", "kms": "kms_", "keys": "keys_"}[h])]
        out.append(f"{', '.join(names)}: {HOST_DOC[h].split(' (', 1)[-1].rstrip(')') if '(' in HOST_DOC[h] else ''}".strip())
    return out


def header_lines(contract: Contract, style: str = "snake") -> list[str]:
    lines = [contract.summary, ""]
    if contract.host:
        lines.append("Host services (persistent across restarts):")
        lines += ["  " + l for l in host_doc(contract, style)]
        lines.append("")
    if contract.env:
        lines.append("Configuration (environment variables):")
        lines += [f"  {k}: {v}" for k, v in contract.env.items()]
        lines.append("")
    lines.append("Raise/return an error for invalid input; never print secrets.")
    return lines


def comment_block(lines: list[str], prefix: str) -> str:
    return "\n".join((prefix + " " + l).rstrip() for l in lines)


def op_doc(op: Op) -> list[str]:
    return doc_lines(op)


def sigs(contract: Contract) -> dict:
    return {op.name: ([t for _, t in op.args], [t for _, t in op.returns]) for op in contract.ops}
