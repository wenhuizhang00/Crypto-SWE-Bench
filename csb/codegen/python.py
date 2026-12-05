from __future__ import annotations

import sys

from ..families.base import Contract
from . import HOST_DOC, Scaffold, doc_lines, register

PY_TYPES = {"bytes": "bytes", "str": "str", "int": "int", "bool": "bool", "bytes?": "bytes | None",
            "str?": "str | None", "list[str]": "list[str]", "list[bytes]": "list[bytes]"}

HOST_PY = '''"""Host services for this service (generated; do not edit).

Persistent storage, the managed KMS and the application keyring are reached
through these functions. They raise HostError when the service refuses.
"""
import base64
import sys

CURRENT_OP = None


class HostError(Exception):
    pass


def _e(b):
    return base64.b64encode(b).decode() if b else "-"


def _d(t):
    return b"" if t == "-" else base64.b64decode(t)


def _call(method, *toks):
    sys.stdout.write("@csb host " + method + ("" if not toks else " " + " ".join(toks)) + "\\n")
    sys.stdout.flush()
    line = sys.stdin.readline()
    if not line:
        raise HostError("host connection closed")
    parts = line.rstrip("\\n").split(" ")
    if parts[0] != "H":
        raise HostError("protocol error: " + line[:80])
    if parts[1] == "ok":
        return [p for p in parts[2:] if p != ""]
    msg = _d(parts[3]).decode("utf-8", "replace") if len(parts) > 3 else ""
    raise HostError(parts[2] + ": " + msg)


def store_get(key):
    t = _call("store.get", _e(key.encode()))[0]
    return None if t == "~" else _d(t)


def store_put(key, value):
    _call("store.put", _e(key.encode()), _e(bytes(value)))


def store_delete(key):
    _call("store.delete", _e(key.encode()))


def store_keys(prefix=""):
    return [_d(t).decode() for t in _call("store.keys", _e(prefix.encode()))]


def kms_generate_data_key(key_id, context=""):
    t = _call("kms.generate_data_key", _e(key_id.encode()), _e(context.encode()))
    return _d(t[0]), _d(t[1])


def kms_encrypt(key_id, plaintext, context=""):
    return _d(_call("kms.encrypt", _e(key_id.encode()), _e(bytes(plaintext)), _e(context.encode()))[0])


def kms_decrypt(wrapped, context=""):
    return _d(_call("kms.decrypt", _e(bytes(wrapped)), _e(context.encode()))[0])


def keys_active():
    return _d(_call("keys.active")[0]).decode()


def keys_get(version):
    return _d(_call("keys.get", _e(version.encode()))[0])
'''

MAIN_PY = '''#!/usr/bin/env python3
"""Protocol driver (generated; do not edit: restored before grading)."""
import base64
import sys
import traceback

sys.path.insert(0, __file__.rsplit("/", 1)[0] if "/" in __file__ else ".")
import csb_host  # noqa: E402
import {module} as impl  # noqa: E402

SIGS = {sigs!r}


def enc(v, t):
    if t.startswith("list["):
        out = []
        for x in v or []:
            out += enc(x, t[5:-1])
        return out
    if t.endswith("?"):
        if v is None:
            return ["~"]
        t = t[:-1]
    if t == "bytes":
        b = bytes(v)
        return [base64.b64encode(b).decode() if b else "-"]
    if t == "str":
        b = str(v).encode("utf-8")
        return [base64.b64encode(b).decode() if b else "-"]
    if t == "int":
        return [str(int(v))]
    if t == "bool":
        return ["1" if v else "0"]
    raise ValueError(t)


def dec(tok, t):
    if t.endswith("?"):
        if tok == "~":
            return None
        t = t[:-1]
    if t in ("bytes", "str"):
        raw = b"" if tok == "-" else base64.b64decode(tok)
        return raw if t == "bytes" else raw.decode("utf-8")
    if t == "int":
        return int(tok)
    if t == "bool":
        return tok == "1"
    raise ValueError(t)


def handle(op, toks):
    if op == "__ping":
        return ["ok"] + toks
    arg_types, ret_types = SIGS[op]
    args = []
    i = 0
    for t in arg_types:
        if t.startswith("list["):
            args.append([dec(x, t[5:-1]) for x in toks[i:]])
            i = len(toks)
        else:
            args.append(dec(toks[i], t))
            i += 1
    csb_host.CURRENT_OP = op
    try:
        result = getattr(impl, op)(*args)
    finally:
        csb_host.CURRENT_OP = None
    if len(ret_types) == 0:
        vals = []
    elif len(ret_types) == 1:
        vals = [result]
    else:
        vals = list(result)
    out = ["ok"]
    for v, t in zip(vals, ret_types):
        out += enc(v, t)
    return out


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        parts = line.rstrip("\\n").split(" ")
        if len(parts) < 2 or parts[0] != "R":
            continue
        try:
            out = handle(parts[1], [p for p in parts[2:] if p != ""])
            sys.stdout.write("@csb " + " ".join(out) + "\\n")
        except NotImplementedError as e:
            sys.stdout.write("@csb err notimpl " + enc(str(e) or "not implemented", "str")[0] + "\\n")
        except Exception as e:
            sys.stderr.write(traceback.format_exc())
            msg = type(e).__name__ + ": " + str(e)
            sys.stdout.write("@csb err fail " + enc(msg[:500], "str")[0] + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
'''


def stub(contract: Contract) -> str:
    lines = [f'"""{contract.summary}', ""]
    if contract.host:
        lines.append("Host services (import csb_host):")
        lines += [f"  - {HOST_DOC[h]}" for h in contract.host]
        lines.append("")
    if contract.env:
        lines.append("Configuration (environment variables):")
        lines += [f"  - {k}: {v}" for k, v in contract.env.items()]
        lines.append("")
    lines += ['"""', "", ""]
    for op in contract.ops:
        args = ", ".join(f"{n}: {PY_TYPES[t]}" for n, t in op.args)
        if len(op.returns) == 0:
            ret = "None"
        elif len(op.returns) == 1:
            ret = PY_TYPES[op.returns[0][1]]
        else:
            ret = "tuple[" + ", ".join(PY_TYPES[t] for _, t in op.returns) + "]"
        lines.append(f"def {op.name}({args}) -> {ret}:")
        lines.append('    """' + "\n    ".join(doc_lines(op)) + '"""')
        lines.append("    raise NotImplementedError")
        lines += ["", ""]
    return "\n".join(lines).rstrip() + "\n"


@register("python")
def generate(contract: Contract, opts: dict) -> Scaffold:
    sigs = {op.name: ([t for _, t in op.args], [t for _, t in op.returns]) for op in contract.ops}
    files = {
        "src/csb_host.py": HOST_PY,
        "src/main.py": MAIN_PY.format(module=contract.module, sigs=sigs),
        f"src/{contract.module}.py": stub(contract),
        "requirements.txt": opts.get("requirements", ""),
    }
    py = opts.get("python", sys.executable)
    return Scaffold(
        files=files,
        editable=[f"src/{contract.module}.py", "src/**/*.py"],
        protected=["src/main.py", "src/csb_host.py"],
        source_globs=["src/**/*.py"],
        build=[],
        run=[py, "-u", "src/main.py"],
    )
