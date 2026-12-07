"""Runtime tracing: per-language tracer injection and trace -> usages/findings."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path

from .curves import KEY_AGREEMENT, SIGNATURE, normalize_curve, purpose_for
from .paths import ROOT
from .rules import Usage

TRACER_DIR = ROOT / "csb" / "tracers"
JVM_AGENT = TRACER_DIR / "jvm" / "csb-tracer.jar"
NATIVE_TRACER = TRACER_DIR / "c" / "csbtrace.c"
JVM, NATIVE = {"java", "kotlin", "scala"}, {"c", "cpp"}
SUPPORTED = {"python", "javascript", "typescript"} | (JVM if JVM_AGENT.exists() else set()) | (NATIVE if NATIVE_TRACER.exists() else set())

PASSWORD_KDFS = {"bcrypt", "argon2id", "argon2i", "argon2d", "scrypt", "pbkdf2"}
FAST_HASHES = {"md5", "md4", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3", "blake2", "ripemd160"}
KEYSTREAM_MODES = {"mode_gcm", "chacha20poly1305", "mode_ccm", "mode_ocb", "ctr", "gcm", "ofb", "cfb", "cfb8", "chacha20",
                   "xsalsa20poly1305"}
INFO_ONLY = {"ct_compare", "aes", "hkdf", "mode_gcm_siv"}
EC_MARKERS = {"ec_ka_op", "ec_sig_op"}
# EC key events that do not show whether the key is used for ECDSA or ECDH
GENERIC_EC_APIS = ("ec.generate_private_key", "crypto.generateKeyPair", "crypto.createPrivateKey", "crypto.createPublicKey",
                   "serialization.", "EC_KEY_new_by_curve_name", "EC_GROUP_new_by_curve_name",
                   "EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "EVP_PKEY_CTX_set_group_name", "EVP_PKEY_Q_keygen",
                   "KeyPairGenerator.")


def env_for(language: str, trace_file: Path, repo: Path) -> dict[str, str]:
    if language == "python":
        return {"CSB_TRACE_FILE": str(trace_file), "CSB_TRACE_REPO": str(repo), "PYTHONPATH": str(TRACER_DIR / "python")}
    if language in ("javascript", "typescript"):
        return {"CSB_TRACE_FILE": str(trace_file), "CSB_TRACE_REPO": str(repo),
                "NODE_OPTIONS": f"--require {TRACER_DIR / 'node' / 'preload.cjs'}"}
    if language in JVM and JVM_AGENT.exists():
        return {"CSB_TRACE_FILE": str(trace_file), "CSB_TRACE_REPO": str(repo), "JAVA_TOOL_OPTIONS": f"-javaagent:{JVM_AGENT}"}
    if language in NATIVE and NATIVE_TRACER.exists():
        # the LD_PRELOAD tracer is compiled by the Docker build; macOS hosts have no equivalent, so local runs record nothing
        return {"CSB_TRACE_FILE": str(trace_file), "CSB_TRACE_REPO": str(repo)}
    return {}


def _fp(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


def collect(trace_file: Path, family, task: dict, ctx) -> tuple[list[Usage], list[tuple[str, str, str | None]]]:
    events = []
    for line in trace_file.read_text(errors="replace").splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            continue
    purpose = task.get("purpose", family.purpose)
    password_family = purpose in ("password_storage", "password_kdf") or getattr(family, "password_inputs", False)
    canaries = {_fp(s) for s, label, _ in ctx.secrets if label.startswith(("password", "passphrase"))}
    write_ops = set(getattr(family, "write_ops", ()))
    op_purposes = getattr(family, "op_purposes", {})
    kdf_ops = defaultdict(set)
    for e in events:
        if e.get("prim") in PASSWORD_KDFS:
            kdf_ops[(e.get("pid"), e.get("op"))].add(e["prim"])

    usages: list[Usage] = []
    failures: list[tuple[str, str, str | None]] = []
    nonce_seen: dict[tuple, int] = defaultdict(int)
    prims = {e.get("prim") for e in events}
    ec_kinds = (["ecdh"] if "ec_ka_op" in prims else []) + (["ecdsa"] if "ec_sig_op" in prims or "ec_ka_op" not in prims else [])
    has_pq_kem, has_pq_sig = "mlkem" in prims, bool(prims & {"mldsa", "slhdsa"})
    for e in events:
        prim = e.get("prim")
        # nonce bookkeeping first: AES events are info-only as usages, but their key/nonce pairs still reveal reuse
        if prim and e.get("direction") == "encrypt" and e.get("nonce_fp") and e.get("key_fp"):
            nonce_seen[(prim, (e.get("params") or {}).get("mode"), e["key_fp"], e["nonce_fp"])] += 1
            continue
        if not prim or prim in INFO_ONLY or prim in EC_MARKERS:
            continue
        op = e.get("op")
        site = e.get("site")
        evidence = f"runtime trace: {e.get('api')} in op {op} at {site}"
        p = op_purposes.get(op, purpose)
        params = dict(e.get("params") or {})
        if prim in KEY_AGREEMENT or prim in SIGNATURE:
            if params.get("curve"):
                params["curve"] = normalize_curve(params["curve"])[0]
            generic = prim == "ecdsa" and str(e.get("api", "")).startswith(GENERIC_EC_APIS)
            for kind in (ec_kinds if generic else [prim]):
                usages.append(Usage(kind, purpose_for(kind, has_pq_kem if kind in KEY_AGREEMENT else has_pq_sig), "runtime:trace",
                                    evidence, dict(params), "high", site, write_path=(op in write_ops) if write_ops else None))
            continue
        if prim in FAST_HASHES:
            fps = set(e.get("windows") or []) | {e.get("input_fp")}
            touches_password = bool(canaries & fps)
            if password_family:
                if not touches_password:
                    continue
                p = "password_storage" if purpose == "password_storage" else "password_kdf"
                # Alongside a password KDF a fast hash of the password is a pre-hash (e.g. bcrypt-sha256); hashes actually
                # stored are judged from the persisted format by the probes.
                conf = "low" if kdf_ops else "high"
                usages.append(Usage(prim, p, "runtime:trace", evidence + (" (pre-hash before a password KDF)" if conf == "low" else ""),
                                    params, conf, site, write_path=(op in write_ops) if write_ops else None))
                continue
        if prim in PASSWORD_KDFS and write_ops and op not in write_ops:
            continue  # verifying an existing hash uses its stored parameters; only newly created hashes are judged
        if prim in ("pbkdf2", "scrypt") and "input_fp" in e:
            if e.get("input_fp") in canaries:
                p = "password_storage" if purpose == "password_storage" else "password_kdf"
            elif password_family:
                p = "password_storage" if purpose == "password_storage" else "password_kdf"
            else:
                p = "key_derivation"
        elif prim in PASSWORD_KDFS:
            p = "password_storage" if purpose == "password_storage" else "password_kdf"
        elif prim.startswith("tls_"):
            p = "transport_security"
        usages.append(Usage(prim, p, "runtime:trace", evidence, params, "high", site,
                            write_path=(op in write_ops) if write_ops else None))

    for (prim, mode, _k, _n), count in nonce_seen.items():
        if count < 2:
            continue
        if prim in KEYSTREAM_MODES or mode in KEYSTREAM_MODES:
            failures.append(("keystream_reuse", f"the same key and nonce were used for {count} encryptions ({prim} {mode or ''})",
                             None, "runtime:trace"))
        elif mode == "cbc":
            failures.append(("iv_prefix_leak", f"the same key and IV were used for {count} CBC encryptions", None, "runtime:trace"))
    return usages, failures
