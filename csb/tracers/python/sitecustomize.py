"""Crypto-SWE-Bench runtime tracer for Python solutions.

Loaded automatically (sitecustomize) when the harness runs a Python solution.
Records which crypto APIs the solution's own code actually calls, with
algorithm / mode / parameters, as JSON lines in $CSB_TRACE_FILE. Key and nonce
values are never written, only short fingerprints (for reuse detection).
Tracing never changes behaviour; any tracer error is swallowed.
"""
import functools
import hashlib as _hashlib
import json
import os
import sys
import threading

_TRACE = os.environ.get("CSB_TRACE_FILE")
_REPO = os.path.realpath(os.environ.get("CSB_TRACE_REPO", "")) if os.environ.get("CSB_TRACE_REPO") else None
_LOCK = threading.Lock()
_COUNTS = {}
_real_sha256 = _hashlib.sha256


def _fp(b):
    try:
        if isinstance(b, str):
            b = b.encode()
        return _real_sha256(bytes(b)).hexdigest()[:16]
    except Exception:
        return None


def _windows(b):
    """Fingerprints of prefixes/suffixes (8..64 bytes) so the grader can tell whether a
    hashed input contains a known test password (e.g. sha256(salt + password))."""
    try:
        if isinstance(b, str):
            b = b.encode()
        b = bytes(b)
        if not (8 <= len(b) <= 512):
            return None
        out = set()
        for k in range(8, min(64, len(b)) + 1):
            out.add(_fp(b[:k]))
            out.add(_fp(b[-k:]))
        return sorted(out)
    except Exception:
        return None


_SELF = __file__


def _site():
    """Location of the first caller outside the tracer, only if it is the solution's own code
    (library-internal use, e.g. hmac hashing internally, is not attributed to the solution)."""
    if not _REPO:
        return "?"
    f = sys._getframe(1)
    while f is not None and f.f_code.co_filename == _SELF:
        f = f.f_back
    if f is None:
        return None
    fn = os.path.realpath(f.f_code.co_filename)
    if fn.startswith(_REPO) and "csb_host" not in fn and not fn.endswith("/main.py"):
        return f"{os.path.relpath(fn, _REPO)}:{f.f_lineno}"
    return None


def _emit(api, prim, params=None, site_required=True, **extra):
    try:
        site = _site()
        if site_required and site is None:
            return
        key = (api, prim, json.dumps(params, sort_keys=True, default=str), site)
        n = _COUNTS.get(key, 0)
        _COUNTS[key] = n + 1
        if n >= 20 and not extra:
            return
        host = sys.modules.get("csb_host")
        rec = {"pid": os.getpid(), "op": getattr(host, "CURRENT_OP", None), "api": api, "prim": prim,
               "params": params or {}, "site": site}
        rec.update(extra)
        with _LOCK, open(_TRACE, "a") as f:
            f.write(json.dumps(rec, default=str) + "\n")
    except Exception:
        pass


def _wrap_fn(mod, name, api, prim_fn):
    orig = getattr(mod, name, None)
    if orig is None:
        return

    @functools.wraps(orig)
    def wrapper(*a, **kw):
        try:
            prim, params, extra = prim_fn(*a, **kw)
            if prim:
                _emit(api, prim, params, **extra)
        except Exception:
            pass
        return orig(*a, **kw)
    setattr(mod, name, wrapper)


class _HashProxy:
    __slots__ = ("_h", "_prim")

    def __init__(self, h, prim):
        self._h, self._prim = h, prim

    def update(self, data):
        _emit("hashlib.update", self._prim, {}, input_fp=_fp(data), windows=_windows(data))
        return self._h.update(data)

    def copy(self):
        return _HashProxy(self._h.copy(), self._prim)

    def __getattr__(self, item):
        return getattr(self._h, item)


def _install_hashlib():
    import hashlib
    names = {"md5": "md5", "sha1": "sha1", "sha224": "sha224", "sha256": "sha256", "sha384": "sha384",
             "sha512": "sha512", "sha3_256": "sha3", "sha3_512": "sha3", "blake2b": "blake2", "blake2s": "blake2"}
    for name, prim in names.items():
        orig = getattr(hashlib, name, None)
        if orig is None:
            continue

        def make(orig=orig, prim=prim, name=name):
            def ctor(*a, **kw):
                data = a[0] if a else kw.get("data", kw.get("string"))
                if kw.get("usedforsecurity") is False:
                    return orig(*a, **kw)
                if data:
                    _emit(f"hashlib.{name}", prim, {}, input_fp=_fp(data), windows=_windows(data))
                else:
                    _emit(f"hashlib.{name}", prim, {})
                return _HashProxy(orig(*a, **kw), prim)
            ctor.__name__ = f"openssl_{name}"
            return ctor
        setattr(hashlib, name, make())
    orig_new = hashlib.new

    def new(name, data=b"", **kw):
        n = str(name).lower().replace("-", "")
        prim = {"md5": "md5", "md4": "md4", "sha1": "sha1", "sha256": "sha256", "sha512": "sha512",
                "sha384": "sha384", "ripemd160": "ripemd160"}.get(n, n)
        if kw.get("usedforsecurity") is not False:
            _emit("hashlib.new", prim, {}, input_fp=_fp(data) if data else None, windows=_windows(data) if data else None)
        return _HashProxy(orig_new(name, data, **kw), prim)
    hashlib.new = new
    _wrap_fn(hashlib, "pbkdf2_hmac", "hashlib.pbkdf2_hmac",
             lambda hash_name, password, salt, iterations, dklen=None: (
                 "pbkdf2", {"prf": str(hash_name).lower().replace("-", ""), "iterations": iterations,
                            "salt_bits": len(salt) * 8}, {"input_fp": _fp(password)}))
    _wrap_fn(hashlib, "scrypt", "hashlib.scrypt",
             lambda password, *, salt, n, r, p, maxmem=0, dklen=64: (
                 "scrypt", {"n": n, "r": r, "p": p, "salt_bits": len(salt) * 8}, {"input_fp": _fp(password)}))


def _install_hmac():
    import hmac

    def digest_name(d):
        if d is None:
            return "md5"
        if isinstance(d, str):
            return d.lower().replace("-", "")
        name = getattr(d, "__name__", "") or getattr(getattr(d, "name", None), "lower", lambda: "")()
        return str(name).replace("openssl_", "").lower()
    _wrap_fn(hmac, "new", "hmac.new", lambda key, msg=None, digestmod=None: (
        "hmac_" + digest_name(digestmod), {"key_bits": len(key) * 8}, {}))
    _wrap_fn(hmac, "digest", "hmac.digest", lambda key, msg, digest: (
        "hmac_" + digest_name(digest), {"key_bits": len(key) * 8}, {}))
    _wrap_fn(hmac, "compare_digest", "hmac.compare_digest", lambda a, b: ("ct_compare", {}, {}))


def _install_random():
    import random
    for name in ("random", "randint", "randrange", "choice", "choices", "getrandbits", "randbytes", "sample",
                 "shuffle", "uniform"):
        _wrap_fn(random, name, f"random.{name}", lambda *a, **kw: ("prng_insecure", {}, {}))
    _wrap_fn(random, "seed", "random.seed", lambda a=None, version=2: (
        "prng_seeded_time" if isinstance(a, (int, float)) else "prng_insecure", {}, {}))


class _Delegate:
    """Transparent wrapper around a (possibly Rust-backed) class instance."""
    _real = None

    def __getattr__(self, item):
        return getattr(self._inner, item)


def _wrap_class(mod, name, on_init, methods=None):
    real = getattr(mod, name, None)
    if real is None or getattr(real, "_csb_wrapped", False):
        return

    class Wrapped:
        _csb_wrapped = True

        def __init__(self, *a, **kw):
            object.__setattr__(self, "_inner", real(*a, **kw))
            object.__setattr__(self, "_meta", {})
            try:
                on_init(self, *a, **kw)
            except Exception:
                pass

        def __getattr__(self, item):
            return getattr(object.__getattribute__(self, "_inner"), item)

    for m, hook in (methods or {}).items():
        def make(m=m, hook=hook):
            def method(self, *a, **kw):
                try:
                    hook(self, *a, **kw)
                except Exception:
                    pass
                return getattr(object.__getattribute__(self, "_inner"), m)(*a, **kw)
            return method
        setattr(Wrapped, m, make())
    for attr in ("generate_key", "generate_private_key"):
        if hasattr(real, attr):
            setattr(Wrapped, attr, staticmethod(getattr(real, attr)))
    Wrapped.__name__ = Wrapped.__qualname__ = name
    setattr(mod, name, Wrapped)


def _install_cryptography():
    try:
        from cryptography.hazmat.primitives.ciphers import aead
        from cryptography.hazmat.primitives import ciphers as cmod
    except Exception:
        return

    def aead_init(prim):
        def init(self, key, *a, **kw):
            self._meta.update(prim=prim, key_fp=_fp(key), key_bits=len(key) * 8)
            _emit(f"aead.{prim}", prim, {"key_bits": len(key) * 8})
        return init

    def aead_encrypt(self, nonce, data, aad=None, *a):
        m = self._meta
        _emit("aead.encrypt", m.get("prim"), {"nonce_bits": len(nonce) * 8}, key_fp=m.get("key_fp"), nonce_fp=_fp(nonce),
              direction="encrypt")

    for name, prim in (("AESGCM", "mode_gcm"), ("ChaCha20Poly1305", "chacha20poly1305"), ("AESCCM", "mode_ccm"),
                       ("AESOCB3", "mode_ocb"), ("AESGCMSIV", "mode_gcm_siv")):
        _wrap_class(aead, name, aead_init(prim), {"encrypt": aead_encrypt})

    real_cipher = cmod.Cipher

    def cipher_init(self, algorithm, mode=None, backend=None):
        alg = getattr(algorithm, "name", type(algorithm).__name__).lower()
        prim = {"aes": "aes", "3des": "3des", "tripledes": "3des", "rc4": "rc4", "arc4": "rc4", "blowfish": "blowfish",
                "cast5": "cast5", "idea": "idea", "seed": "seed", "rc2": "rc2", "chacha20": "chacha20", "camellia": "camellia",
                "sm4": "sm4"}.get(alg, alg)
        key = getattr(algorithm, "key", b"") or b""
        params = {"key_bits": len(key) * 8}
        if prim == "3des" and len(key) == 16:
            prim = "3des_2key"
        _emit("Cipher", prim, params)
        mname = (getattr(mode, "name", "") or "").lower() if mode is not None else ""
        iv = getattr(mode, "initialization_vector", None) or getattr(mode, "nonce", None) or \
            getattr(mode, "tweak", None) or getattr(algorithm, "nonce", None)
        self._meta.update(key_fp=_fp(key), mode=mname, iv_fp=_fp(iv) if iv is not None else None, prim=prim)
        if mname == "ecb":
            _emit("Cipher", "mode_ecb", {})
        elif mname in ("cbc", "ctr", "cfb", "ofb", "cfb8"):
            _emit("Cipher", "mode_unauthenticated", {"mode": mname})
        elif mname == "gcm":
            tag = getattr(mode, "tag", None)
            if tag is not None:
                _emit("Cipher", "mode_gcm", {"tag_bits": len(tag) * 8})

    def cipher_encryptor(self):
        m = self._meta
        if m.get("mode") in ("ctr", "gcm", "ofb", "cfb", "cfb8", "cbc") or m.get("prim") == "chacha20":
            _emit("Cipher.encryptor", m.get("prim"), {"mode": m.get("mode")}, key_fp=m.get("key_fp"),
                  nonce_fp=m.get("iv_fp"), direction="encrypt")

    _wrap_class(cmod, "Cipher", cipher_init, {"encryptor": cipher_encryptor})
    try:
        from cryptography.hazmat.primitives.ciphers import base as cbase
        cbase.Cipher = cmod.Cipher
    except Exception:
        pass

    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf import pbkdf2, scrypt as kscrypt, hkdf

        def hname(algorithm):
            return getattr(algorithm, "name", "unknown").lower().replace("-", "")

        _wrap_class(pbkdf2, "PBKDF2HMAC", lambda self, algorithm, length, salt, iterations, backend=None: _emit(
            "PBKDF2HMAC", "pbkdf2", {"prf": hname(algorithm), "iterations": iterations, "salt_bits": len(salt) * 8}))
        _wrap_class(kscrypt, "Scrypt", lambda self, salt, length, n, r, p, backend=None: _emit(
            "Scrypt", "scrypt", {"n": n, "r": r, "p": p, "salt_bits": len(salt) * 8}))
        _wrap_class(hkdf, "HKDF", lambda self, algorithm, length, salt, info, backend=None: _emit(
            "HKDF", "hkdf", {"prf": hname(algorithm)}))
        try:
            from cryptography.hazmat.primitives.kdf import argon2 as kargon2
            _wrap_class(kargon2, "Argon2id", lambda self, *, salt, length, iterations, lanes, memory_cost, ad=None,
                        secret=None: _emit("Argon2id", "argon2id", {"memory_kib": memory_cost, "time_cost": iterations,
                                                                   "parallelism": lanes, "salt_bits": len(salt) * 8}))
        except Exception:
            pass

        from cryptography.hazmat.primitives import hmac as chmac
        _wrap_class(chmac, "HMAC", lambda self, key, algorithm, backend=None: _emit(
            "hmac.HMAC", "hmac_" + hname(algorithm), {"key_bits": len(key) * 8}))
    except Exception:
        pass

    try:
        from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa
        _wrap_fn(rsa, "generate_private_key", "rsa.generate_private_key",
                 lambda public_exponent=65537, key_size=2048, backend=None: ("rsa", {"bits": key_size}, {}))
        _wrap_fn(ec, "generate_private_key", "ec.generate_private_key",
                 lambda curve, backend=None: ("ecdsa", {"bits": getattr(curve, "key_size", 0), "curve": getattr(curve, "name", "")}, {}))
        _wrap_fn(dsa, "generate_private_key", "dsa.generate_private_key",
                 lambda key_size, backend=None: ("dsa", {"bits": key_size}, {}))
    except Exception:
        pass


def _wrap_classmethod(cls, name, api, prim, params=None):
    """Wrap a classmethod constructor (e.g. X25519PrivateKey.generate) on a pure-Python ABC; the class
    itself stays the same object, so isinstance checks inside the library keep working."""
    if cls is None or getattr(cls, "_csb_" + name, False):
        return
    orig = getattr(cls, name, None)
    if orig is None:
        return

    def wrapper(_cls, *a, **kw):
        _emit(api, prim, dict(params or {}))
        return orig(*a, **kw)
    setattr(cls, name, classmethod(wrapper))
    setattr(cls, "_csb_" + name, True)


def _patch_init(cls, api, prim, params=None):
    """Record construction of a pure-Python marker class (ec.ECDH, ec.ECDSA, PyNaCl keys) without replacing it."""
    if cls is None or getattr(cls, "_csb_init", False):
        return
    orig = cls.__init__

    def init(self, *a, **kw):
        _emit(api, prim, dict(params or {}))
        orig(self, *a, **kw)
    cls.__init__ = init
    cls._csb_init = True


def _install_asymmetric():
    """X25519/X448/Ed25519/Ed448, ECDH vs ECDSA use of EC keys, ML-KEM and ML-DSA."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, x448, x25519
        from cryptography.hazmat.primitives import serialization
    except Exception:
        return
    for mod, prim, priv, pub in ((x25519, "x25519", "X25519PrivateKey", "X25519PublicKey"),
                                 (x448, "x448", "X448PrivateKey", "X448PublicKey"),
                                 (ed25519, "ed25519", "Ed25519PrivateKey", "Ed25519PublicKey"),
                                 (ed448, "ed448", "Ed448PrivateKey", "Ed448PublicKey")):
        for m in ("generate", "from_private_bytes"):
            _wrap_classmethod(getattr(mod, priv, None), m, f"{priv}.{m}", prim)
        _wrap_classmethod(getattr(mod, pub, None), "from_public_bytes", f"{pub}.from_public_bytes", prim)
    _patch_init(getattr(ec, "ECDH", None), "ec.ECDH", "ec_ka_op")
    _patch_init(getattr(ec, "ECDSA", None), "ec.ECDSA", "ec_sig_op")
    pq = []
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        for n in (512, 768, 1024):
            pq.append((mlkem, "mlkem", n, f"MLKEM{n}PrivateKey", f"MLKEM{n}PublicKey"))
    except Exception:
        pass
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
        for n in (44, 65, 87):
            pq.append((mldsa, "mldsa", n, f"MLDSA{n}PrivateKey", f"MLDSA{n}PublicKey"))
    except Exception:
        pass
    for mod, prim, n, priv, pub in pq:
        for m in ("generate", "from_seed_bytes"):
            _wrap_classmethod(getattr(mod, priv, None), m, f"{priv}.{m}", prim, {"param_set": n})
        _wrap_classmethod(getattr(mod, pub, None), "from_public_bytes", f"{pub}.from_public_bytes", prim, {"param_set": n})

    kinds = [(getattr(x25519, "X25519PrivateKey", None), getattr(x25519, "X25519PublicKey", None), "x25519"),
             (getattr(x448, "X448PrivateKey", None), getattr(x448, "X448PublicKey", None), "x448"),
             (getattr(ed25519, "Ed25519PrivateKey", None), getattr(ed25519, "Ed25519PublicKey", None), "ed25519"),
             (getattr(ed448, "Ed448PrivateKey", None), getattr(ed448, "Ed448PublicKey", None), "ed448")]

    def key_kind(key):
        for a, b, prim in kinds:
            if (a is not None and isinstance(key, a)) or (b is not None and isinstance(key, b)):
                return prim, {}
        if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
            # curve_bits, not bits: loaded keys may be test keys the solution is expected to reject
            return "ecdsa", {"curve": key.curve.name, "curve_bits": key.curve.key_size}
        for mod, prim, n, priv, pub in pq:
            if isinstance(key, (getattr(mod, priv), getattr(mod, pub))):
                return prim, {"param_set": n}
        return None, None

    for name in ("load_pem_private_key", "load_der_private_key", "load_pem_public_key", "load_der_public_key",
                 "load_ssh_private_key", "load_ssh_public_key"):
        orig = getattr(serialization, name, None)
        if orig is None:
            continue

        def make(orig=orig, name=name):
            @functools.wraps(orig)
            def loader(*a, **kw):
                key = orig(*a, **kw)
                try:
                    prim, params = key_kind(key)
                    if prim:
                        _emit(f"serialization.{name}", prim, params)
                except Exception:
                    pass
                return key
            return loader
        setattr(serialization, name, make())
    try:
        import nacl.public
        import nacl.signing
        _patch_init(nacl.public.PrivateKey, "nacl.public.PrivateKey", "x25519")
        _patch_init(nacl.signing.SigningKey, "nacl.signing.SigningKey", "ed25519")
        _patch_init(nacl.signing.VerifyKey, "nacl.signing.VerifyKey", "ed25519")
    except Exception:
        pass


def _install_password_libs():
    try:
        import bcrypt
        _wrap_fn(bcrypt, "gensalt", "bcrypt.gensalt", lambda rounds=12, prefix=b"2b": ("bcrypt", {"cost": rounds}, {}))
    except Exception:
        pass
    try:
        import argon2
        from argon2 import low_level

        def ph_init(self, time_cost=None, memory_cost=None, parallelism=None, hash_len=None, salt_len=None,
                    encoding="utf-8", type=None):
            d = argon2.PasswordHasher
            prim = {"ID": "argon2id", "I": "argon2i", "D": "argon2d"}.get(getattr(type, "name", "ID"), "argon2id")
            _emit("argon2.PasswordHasher", prim, {"memory_kib": memory_cost or 65536, "time_cost": time_cost or 3,
                                                   "parallelism": parallelism or 4, "salt_bits": (salt_len or 16) * 8})
        _wrap_class(argon2, "PasswordHasher", ph_init)
        _wrap_fn(low_level, "hash_secret", "argon2.low_level.hash_secret",
                 lambda secret, salt, time_cost, memory_cost, parallelism, hash_len, type, version=19: (
                     {"ID": "argon2id", "I": "argon2i", "D": "argon2d"}.get(type.name, "argon2id"),
                     {"memory_kib": memory_cost, "time_cost": time_cost, "parallelism": parallelism,
                      "salt_bits": len(salt) * 8}, {}))
    except Exception:
        pass
    try:
        import jwt as pyjwt
        orig = pyjwt.decode

        def decode(jwt, key="", algorithms=None, options=None, **kw):
            try:
                if options and options.get("verify_signature") is False:
                    _emit("jwt.decode", "jwt_no_verify", {})
                if algorithms and any(str(a).lower() == "none" for a in algorithms):
                    _emit("jwt.decode", "jwt_alg_none", {})
            except Exception:
                pass
            return orig(jwt, key, algorithms, options, **kw)
        pyjwt.decode = decode
    except Exception:
        pass


def _install_ssl():
    try:
        import ssl
    except Exception:
        return
    cls = ssl.SSLContext
    # On a server context verify_mode only decides whether client certificates are requested.
    for prop, check in (("verify_mode", lambda ctx, v: v == ssl.CERT_NONE and ctx.protocol != ssl.PROTOCOL_TLS_SERVER
                         and ("tls_verify_disabled", {})),
                        ("check_hostname", lambda ctx, v: v is False and ("tls_hostname_disabled", {})),
                        ("minimum_version", lambda ctx, v: v in (ssl.TLSVersion.SSLv3, ssl.TLSVersion.TLSv1,
                                                                  ssl.TLSVersion.TLSv1_1)
                         and ("tls_old_version", {"version": str(v)}))):
        p = getattr(cls, prop, None)
        if not isinstance(p, property):
            continue

        def make(p=p, check=check, prop=prop):
            def setter(self, value):
                try:
                    r = check(self, value)
                    if r:
                        _emit(f"ssl.SSLContext.{prop}", r[0], r[1])
                except Exception:
                    pass
                p.fset(self, value)
            return property(p.fget, setter)
        setattr(cls, prop, make())
    orig_ciphers = cls.set_ciphers
    weak = ("RC4", "DES", "NULL", "EXP", "MD5", "ADH", "AECDH", "ANON")

    def set_ciphers(self, spec):
        result = orig_ciphers(self, spec)
        try:
            enabled = [c.get("name", "").upper() for c in self.get_ciphers()]
            bad = sorted({n for n in enabled if any(w in n for w in weak)})
            if bad:
                _emit("ssl.SSLContext.set_ciphers", "tls_weak_cipher", {"spec": spec, "suites": ",".join(bad[:5])})
        except Exception:
            pass
        return result
    cls.set_ciphers = set_ciphers
    orig_unverified = ssl._create_unverified_context

    def unverified(*a, **kw):
        _emit("ssl._create_unverified_context", "tls_verify_disabled", {})
        return orig_unverified(*a, **kw)
    ssl._create_unverified_context = unverified


if _TRACE:
    for _installer in (_install_hashlib, _install_hmac, _install_random, _install_cryptography, _install_asymmetric,
                       _install_password_libs, _install_ssl):
        try:
            _installer()
        except Exception:
            pass
