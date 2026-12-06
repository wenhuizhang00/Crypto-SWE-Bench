"""Static analysis of a submission's source files -> purpose-bound usages."""
from __future__ import annotations

import ast
import fnmatch
import operator
import re
from pathlib import Path

from ..curves import KEY_AGREEMENT, SIGNATURE, ec_params, purpose_for
from ..rules import Usage
from .detectors import (BUILTIN_CONSTANTS, BYTE_ARRAY_ASSIGN, CALL_COMPARES, COMPARE_OPS, CT_FUNCS, DETECTORS, EC_MARKERS,
                        HARDCODED_ASSIGN, HARDCODED_NAME, MAC_NAME, SODIUM_LIMITS)

HASH_COMMENT = {"python", "ruby", "perl", "r", "julia", "elixir"}
SLASH_COMMENT = {"c", "cpp", "java", "kotlin", "scala", "csharp", "go", "rust", "javascript", "typescript", "swift", "dart"}
PASSWORD_KDFS = {"bcrypt", "argon2id", "argon2i", "argon2d", "scrypt", "pbkdf2"}
FAST_HASHES = {"md5", "sha1", "md4"}


def strip_comments(src: str, lang: str) -> str:
    """Remove comments (keeping strings and line numbers). Python triple-quoted strings are blanked."""
    out = []
    i, n = 0, len(src)
    hash_c = lang in HASH_COMMENT or lang == "php"
    slash_c = lang in SLASH_COMMENT or lang == "php"
    lua = lang == "lua"
    while i < n:
        c = src[i]
        two = src[i:i + 2]
        if lang == "python" and src[i:i + 3] in ('"""', "'''"):
            end = src.find(src[i:i + 3], i + 3)
            end = n if end < 0 else end + 3
            out.append(re.sub(r"[^\n]", " ", src[i:end]))
            i = end
            continue
        if c in "\"'`" and not (lang == "rust" and c == "'"):
            j = i + 1
            while j < n and src[j] != c:
                if src[j] == "\\":
                    j += 1
                if src[j] == "\n" and c != "`":
                    break
                j += 1
            out.append(src[i:j + 1])
            i = j + 1
            continue
        if slash_c and two == "//":
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if slash_c and two == "/*":
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
            continue
        if lang == "julia" and two == "#=":
            j = src.find("=#", i + 2)
            j = n if j < 0 else j + 2
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
            continue
        if hash_c and c == "#" and not (lang == "elixir" and src[i - 1:i] == "\\"):
            if lang == "ruby" and two == "#{":
                out.append(c)
                i += 1
                continue
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if lua and two == "--":
            if src[i + 2:i + 4] == "[[":
                j = src.find("]]", i + 4)
                j = n if j < 0 else j + 2
                out.append(re.sub(r"[^\n]", " ", src[i:j]))
                i = j
                continue
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        out.append(c)
        i += 1
    return "".join(out)


_OPS = {ast.Mult: operator.mul, ast.Add: operator.add, ast.Sub: operator.sub, ast.LShift: operator.lshift,
        ast.Pow: operator.pow, ast.FloorDiv: operator.floordiv}


def _safe_eval(expr: str) -> int | None:
    expr = expr.replace("_", "").replace("'", "").strip().rstrip("uUlL")
    if not re.fullmatch(r"[0-9\s*+\-<()/]+", expr) or len(expr) > 40:
        return None
    try:
        node = ast.parse(expr, mode="eval").body
    except SyntaxError:
        return None

    def ev(n):
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](ev(n.left), ev(n.right))
        raise ValueError
    try:
        v = ev(node)
        return v if 0 <= v < 2 ** 40 else None
    except (ValueError, ZeroDivisionError, OverflowError):
        return None


CONST_RX = [
    re.compile(r"(?m)^\s*(?:export\s+)?(?:pub\s+)?(?:(?:const|let|var|val|final|static|private|public|protected|internal|readonly|"
               r"int|long|uint|size_t|uint32_t|uint64_t|u32|u64|usize|i32|i64|Int|Long|UInt32|define|my|our|local)\s+)*"
               r"\$?(?P<name>[A-Za-z_][\w]*)\s*(?::\s*[\w<>\[\]]+\s*)?(?:=|:=|<-)\s*(?P<val>[0-9][0-9_ *+<()']*?)\s*(?:;|,|$|\)|#|//)"),
    re.compile(r"(?m)^\s*#define\s+(?P<name>\w+)\s+\(?(?P<val>[0-9][0-9_ *+<()]*)\)?"),
    re.compile(r"(?m)^\s*@(?P<name>\w+)\s+(?P<val>[0-9][0-9_ *+<()]*)\s*$"),
    re.compile(r"(?m)^\s*(?:use\s+constant\s+)(?P<name>\w+)\s*=>\s*(?P<val>[0-9][0-9_ *+<()]*)"),
]


def collect_constants(texts: list[str], lang: str) -> dict[str, int]:
    consts: dict[str, int] = dict(BUILTIN_CONSTANTS.get(lang if lang != "cpp" else "c", {}))
    for t in texts:
        for rx in CONST_RX:
            for m in rx.finditer(t):
                v = _safe_eval(m.group("val"))
                if v is not None:
                    consts.setdefault(m.group("name"), v)
    return consts


def resolve(value: str | None, consts: dict[str, int]) -> int | None:
    if value is None:
        return None
    value = value.strip()
    v = _safe_eval(value)
    if v is not None:
        return v
    if value in consts:
        return consts[value]
    tail = re.split(r"[.:]+", value)[-1]
    if tail in consts:
        return consts[tail]
    if re.search(r"[*+<-]", value):   # arithmetic over known constants, e.g. 64 * KIB
        subst = re.sub(r"[A-Za-z_][\w.]*", lambda m: str(consts.get(re.split(r"[.:]+", m.group(0))[-1], "x")), value)
        return _safe_eval(subst)
    return None


KV_ARG = re.compile(r"(\w+)\s*[=:]\s*([\w.]+(?:\s*(?:\*\*|\*|<<|\+|-)\s*[\w.]+)*)")


def _kv_args(text: str, consts: dict[str, int]) -> dict[str, int]:
    out = {}
    for k, v in KV_ARG.findall(text or ""):
        r = resolve(v, consts)
        if r is not None:
            out[k.lower()] = r
    return out


def _lineno(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def source_files(repo: Path, scaffold, language: str) -> list[Path]:
    protected = set(scaffold.protected)
    files = []
    for p in sorted(repo.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(repo).as_posix()
        if rel in protected or any(part in ("node_modules", "target", "build", ".git", "vendor", "deps", "_build", "bin", "obj", ".venv")
                                   for part in p.relative_to(repo).parts):
            continue
        if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, g.replace("**/", "")) for g in scaffold.source_globs):
            files.append(p)
    return files


def _params_for(det, m, consts) -> dict:
    params: dict = dict(det.fixed.get("params", {}))
    gd = {k: v for k, v in m.groupdict().items() if v is not None}
    for key in ("iterations", "cost", "memory_kib", "time_cost", "parallelism", "n", "r", "p", "bits", "bits2"):
        if key in gd:
            v = resolve(gd[key], consts)
            if v is not None:
                params["bits" if key == "bits2" else key] = v
    if "prf" in gd:
        params["prf"] = gd["prf"].lower().replace("-", "")
    if "args" in gd:
        kv = _kv_args(gd["args"], consts)
        mapping = {"time_cost": "time_cost", "memory_cost": "memory_kib", "parallelism": "parallelism", "salt_len": None,
                   "n": "n", "r": "r", "p": "p", "cost": "n", "blocksize": "r", "parallelization": "p",
                   "memorycost": "memory_kib", "timecost": "time_cost"}
        for k, v in kv.items():
            if mapping.get(k):
                params[mapping[k]] = v
        if det.primitive == "argon2id":
            params.setdefault("memory_kib", 65536)   # argon2-cffi defaults (RFC 9106 low-memory profile)
            params.setdefault("time_cost", 3)
        if det.primitive == "scrypt" and det.id.startswith("js-"):
            params.setdefault("n", 16384)            # Node.js defaults
            params.setdefault("r", 8)
            params.setdefault("p", 1)
    if "ops" in gd and "mem" in gd:
        params["time_cost"] = SODIUM_LIMITS["ops"].get(gd["ops"].upper(), 2)
        params["memory_kib"] = SODIUM_LIMITS["mem"].get(gd["mem"].upper(), 65536)
    for key, value in gd.items():
        if key.startswith("curve"):
            params.update(ec_params(value))
        elif key.startswith("pset"):
            params["param_set"] = int(value)
    return params


def _resolve_ec(hits: list[tuple], file_of) -> list[tuple]:
    """Turn `ec_key` hits (a curve whose use is not visible at the call site) into ecdsa and/or ecdh usages,
    using the signature / key-agreement markers found in the same file; markers themselves are dropped."""
    kinds_by_file: dict[str, set[str]] = {}
    for h in hits:
        if h[0] in EC_MARKERS:
            kinds_by_file.setdefault(file_of(h), set()).add(EC_MARKERS[h[0]])
    out = []
    for h in hits:
        if h[0] in EC_MARKERS:
            continue
        if h[0] == "ec_key":
            for kind in sorted(kinds_by_file.get(file_of(h)) or {"ecdsa"}):
                out.append((kind, h[1], dict(h[2])) + tuple(h[3:]))
        else:
            out.append(h)
    return out


LITERAL = re.compile(r"[bru]?['\"`].*['\"`]|-?\d+|true|false|True|False|nil|null|None|\[\]|\(\)")
CONSTANT_NAME = re.compile(r"(?:[\w.]*\.)?_?[A-Z][A-Z0-9_]*")
HASHED = re.compile(r"\b(?:sha\d+|sha3_\d+|blake2[bs]?|md5)\s*\(|\.(?:hex)?digest\(\)")
POSITION = re.compile(r"(?i)\b\w*(?:offset|position|index|seq|counter|total|size|version|flags?)\w*\b|\.tell\(\)|\.seek\(")
SELECTOR = re.compile(r"(?i)(?:^|_)(?:mode|type|kind|scheme|alg|algorithm|format|method|variant|style)$")


ENCODE_CALL = re.compile(r"(?:b64encode|b64_encode|b64e|_b64|base64url\w*|hexlify|to_?hex|encode\w*)\(\s*([A-Za-z_]\w*)\s*\)")
DECODE_CALL = r"(?:decode|b64d|_ub64|unb64|unhexlify|fromhex|from_?hex|b64decode)"


def _round_trip(lines: list[str], i: int, left: str, other: str) -> bool:
    """`encode(v) != x` right after `v = decode(x)`: a canonical-encoding check of attacker-supplied input."""
    calls = ENCODE_CALL.findall(left)
    if not calls or not other:
        return False
    var = calls[-1]
    assign = re.compile(rf"\b{re.escape(var)}\s*=\s*[^;\n]*{DECODE_CALL}[^;\n]*{re.escape(other)}")
    return any(assign.search(l) for l in lines[max(0, i - 15):i + 1])


MODULE_CONSTANT = re.compile(r"(?:[A-Za-z_]\w*\.)+[a-z0-9_]*?_?(?P<caps>[A-Z][A-Z0-9_]*)")
STORE_READ = re.compile(r"\bstore_(?:get|keys)\(")


def _public_constant(x: str) -> bool:
    """A library constant such as `sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL` or `ssl.CERT_REQUIRED`;
    `config.API_KEY` still counts as a possible secret."""
    m = MODULE_CONSTANT.fullmatch(x)
    return bool(m) and not HARDCODED_NAME.search(m.group("caps"))


SELF_FORM = re.compile(r"\.(?:lower|upper|casefold|strip|lstrip|rstrip|title|swapcase|normalize|toLowerCase|toUpperCase|"
                       r"trim|ToLower|ToUpper|ToLowerInvariant|ToUpperInvariant|Trim|downcase|upcase)(?:\(\s*\))?")


def _self_form(a: str, b: str) -> bool:
    """`sig != sig.lower()`: an input compared with a normalized form of itself is a format check, not a secret."""
    return any(y.startswith(x) and SELF_FORM.fullmatch(y[len(x):]) for x, y in ((a, b), (b, a)) if x)


def _checked_in_constant_time(lines: list[str], i: int, names: list[str]) -> bool:
    """The MAC-like value was already compared with a constant-time function a few lines earlier."""
    window = [l for l in lines[max(0, i - 12):i] if CT_FUNCS.search(l)]
    return any(re.search(rf"\b{re.escape(n)}\b", l) for n in names for l in window)


def _nonct_hits(text: str, lang: str):
    """Comparisons with == / != where a side looks like a MAC, tag, digest or other secret-derived value. Literals,
    constants that do not look like secrets, positions, comparisons of two hashed values, canonical re-encoding checks
    of input, comparisons of a value with a normalized form of itself, comparisons with a value read from host storage
    and comparisons after a constant-time check of the same value are not timing-sensitive."""
    ops = COMPARE_OPS.get(lang, COMPARE_OPS["default"])
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if CT_FUNCS.search(line) or re.search(r"\b(len|length|size|count|nil|null|None|undefined|is_none|isEmpty)\b", line):
            continue
        hit = None
        for m in ops.finditer(line):
            a, b = (x.strip().strip("():;,[]{}") or x.strip() for x in (m.group(1), m.group(3)))
            if any(LITERAL.fullmatch(x) for x in (a, b)):
                continue
            if any(CONSTANT_NAME.fullmatch(x) and not HARDCODED_NAME.search(x) or _public_constant(x) for x in (a, b)):
                continue
            if POSITION.search(a) or POSITION.search(b):
                continue
            if any(SELECTOR.search(re.split(r"[.(\[]", x)[-1] or x) for x in (a, b)):
                continue
            left, right = line[:m.start(2)], line[m.end(2):]
            if HASHED.search(left) and HASHED.search(right):
                continue
            if STORE_READ.search(m.group(1)) or STORE_READ.search(m.group(3)):
                continue  # server state re-read from host storage; stored secrets are judged by the storage probes
            names = [x for x in (a, b) if MAC_NAME.search(x)]
            if not names:
                continue
            if _round_trip(lines, idx, left, b) or _round_trip(lines, idx, right, a) or _self_form(a, b):
                continue
            if _checked_in_constant_time(lines, idx, [re.split(r"[.(\[]", n)[0] for n in names]):
                continue
            hit = line.strip()
            break
        if hit is None:
            m = CALL_COMPARES.search(line)
            if m and MAC_NAME.search(m.group(1)):
                hit = line.strip()
        if hit:
            yield idx + 1, hit


def _hardcoded_hits(text: str):
    for m in HARDCODED_ASSIGN.finditer(text):
        name, val = m.group("name"), m.group("val")
        if not HARDCODED_NAME.search(name) or re.fullmatch(r"[A-Z][A-Z0-9_]+", val) or re.search(
                r"(?i)prefix|env|name|header|label|info|context|path|url|format|version|alg|alias|kms|(?:^|_)k?id(?:_|$)|keyid|"
                r"(?:storage|store|db|cache|record|row|map|kv|index|lookup|redis|dict|table)_?key", name):
            continue
        if len(set(val)) < 6:
            continue
        yield _lineno(text, m.start()), f"{name} = <{len(val)}-char literal>", "hardcoded_secret"
    for m in BYTE_ARRAY_ASSIGN.finditer(text):
        name = m.group("name")
        if re.search(r"(?i)(?:^|_)(?:iv|nonce)", name):
            yield _lineno(text, m.start()), f"{name} = <byte array literal>", "static_iv"
        elif HARDCODED_NAME.search(name):
            yield _lineno(text, m.start()), f"{name} = <byte array literal>", "hardcoded_secret"


def scan_text(src: str, language: str) -> list[tuple[str, str, dict]]:
    """(primitive, confidence, params) hits in one source text; used by detector fixtures."""
    text = strip_comments(src, language)
    consts = collect_constants([text], language)
    out = []
    for det in DETECTORS:
        if language in det.langs:
            for m in det.rx.finditer(text):
                if det.primitive != "pbkdf2_prf":
                    out.append((det.primitive, det.confidence, _params_for(det, m, consts)))
    out = _resolve_ec(out, lambda h: "")
    out += [("nonct_compare", "medium", {}) for _ in _nonct_hits(text, language)]
    out += [(prim, "medium", {}) for _, _, prim in _hardcoded_hits(text)]
    return out


def analyze(repo: Path, language: str, scaffold, family, task: dict) -> list[Usage]:
    files = source_files(repo, scaffold, language)
    texts = {p: strip_comments(p.read_text(errors="replace"), language) for p in files}
    consts = collect_constants(list(texts.values()), language)
    purpose = task.get("purpose", family.purpose)
    password_family = purpose in ("password_storage", "password_kdf") or getattr(family, "password_inputs", False)

    raw: list[tuple[str, str, dict, str, str, str]] = []  # primitive, confidence, params, location, evidence, purpose-override
    pbkdf2_prf: str | None = None
    for p, text in texts.items():
        rel = p.relative_to(repo).as_posix()
        for det in DETECTORS:
            if language not in det.langs:
                continue
            for m in det.rx.finditer(text):
                params = _params_for(det, m, consts)
                line = _lineno(text, m.start())
                snippet = text[m.start():m.end()].strip().replace("\n", " ")[:120]
                if det.primitive == "pbkdf2_prf":
                    pbkdf2_prf = params.get("prf")
                    continue
                raw.append((det.primitive, det.confidence, params, f"{rel}:{line}", f"static:{det.id}: {snippet}",
                            det.fixed.get("purpose", "")))
        for line, snippet in _nonct_hits(text, language):
            raw.append(("nonct_compare", "medium", {}, f"{rel}:{line}", f"static:nonct-compare: {snippet[:120]}", ""))
        for line, snippet, prim in _hardcoded_hits(text):
            raw.append((prim, "medium", {}, f"{rel}:{line}", f"static:literal: {snippet}", ""))

    raw = _resolve_ec(raw, lambda h: h[3].rsplit(":", 1)[0])
    has_password_kdf = any(r[0] in PASSWORD_KDFS for r in raw)
    has_pq_kem = any(r[0] == "mlkem" for r in raw)
    has_pq_sig = any(r[0] in ("mldsa", "slhdsa") for r in raw)
    usages: list[Usage] = []
    for prim, conf, params, loc, evidence, p_override in raw:
        if prim == "pbkdf2" and "prf" not in params and pbkdf2_prf:
            params["prf"] = pbkdf2_prf
        p = p_override or purpose
        if prim in KEY_AGREEMENT or prim in SIGNATURE:
            p = purpose_for(prim, has_pq_kem if prim in KEY_AGREEMENT else has_pq_sig)
        elif prim in PASSWORD_KDFS:
            p = "password_storage" if purpose == "password_storage" else ("password_kdf" if password_family else "key_derivation")
        elif prim in FAST_HASHES and password_family:
            p = "non_security" if has_password_kdf else ("password_storage" if purpose == "password_storage" else "password_kdf")
            conf = "medium" if not has_password_kdf else conf
        elif prim.startswith("tls_"):
            p = "transport_security"
        usages.append(Usage(prim, p, "static", evidence, params, conf, loc))
    return usages
