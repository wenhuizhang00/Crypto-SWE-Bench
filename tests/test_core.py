import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

import argon2
import pytest
import yaml

from csb.grading import CheckOutcome, InstanceResult
from csb.protocol import dec, dec_many, enc
from csb.rules import Allowance, RuleSet, TaskContext, Usage
from csb.runtime.cipher import Layout, keystream_reuse, repeated_blocks, replace_everywhere
from csb.runtime.hashfmt import find_fast_hash, parse_stored
from csb.runtime.lengthext import extend
from csb.runtime.stats import estimate_entropy_bits
from csb.scoring import summarize, wilson


@pytest.fixture(scope="module")
def rules():
    return RuleSet.load()


def test_rules_are_consistent(rules):
    assert rules.validate() == []


def test_purpose_binding_same_primitive(rules):
    ctx = TaskContext("t", "password_storage")
    assert [f.label for f in rules.evaluate_usage(Usage("sha256", "password_storage", "x"), ctx)] == ["misuse"]
    assert rules.evaluate_usage(Usage("sha256", "integrity_checksum", "x"), ctx) == []


def test_nonconstant_time_compare_only_where_secrets_are_compared(rules):
    ctx = TaskContext("t", "message_auth")
    assert [f.vuln_type for f in rules.evaluate_usage(Usage("nonct_compare", "message_auth", "x"), ctx)] == ["nonconstant_time_compare"]
    for purpose in ("transport_security", "cert_validation", "content_integrity"):
        assert rules.evaluate_usage(Usage("nonct_compare", purpose, "x"), TaskContext("t", purpose)) == []


def test_broken_vs_misuse_vs_params(rules):
    ctx = TaskContext("t", "data_encryption")
    assert rules.evaluate_usage(Usage("rc4", "data_encryption", "x"), ctx)[0].label == "known_broken"
    assert rules.evaluate_usage(Usage("mode_ecb", "data_encryption", "x"), ctx)[0].label == "misuse"
    f = rules.evaluate_usage(Usage("rsa", "digital_signature", "x", params={"bits": 1024}), ctx)
    assert [x.label for x in f] == ["insufficient_params"]
    assert rules.evaluate_usage(Usage("sha1", "digital_signature", "x"), ctx)[0].label == "known_broken"
    hmac_sha1 = rules.evaluate_usage(Usage("hmac_sha1", "message_auth", "x"), ctx)[0]
    assert hmac_sha1.label == "deprecated" and hmac_sha1.severity == "warning"
    assert rules.evaluate_usage(Usage("hmac_sha1", "otp", "x"), ctx) == []


def test_owasp_thresholds(rules):
    ctx = TaskContext("t", "password_storage")

    def labels(prim, **params):
        return {f.vuln_type for f in rules.evaluate_usage(Usage(prim, "password_storage", "x", params=params), ctx) if f.blocking}
    assert labels("argon2id", memory_kib=19456, time_cost=2, salt_bits=128) == set()
    assert labels("argon2id", memory_kib=4096, time_cost=1, salt_bits=128) == {"insufficient_kdf_cost"}
    assert labels("bcrypt", cost=10, salt_bits=128) == set()
    assert labels("bcrypt", cost=8, salt_bits=128) == {"insufficient_kdf_cost"}
    assert labels("pbkdf2", prf="sha256", iterations=600000, salt_bits=128) == set()
    assert labels("pbkdf2", prf="sha512", iterations=210000, salt_bits=128) == set()
    assert labels("pbkdf2", prf="sha1", iterations=600000, salt_bits=128) == {"insufficient_kdf_cost"}
    assert labels("scrypt", n=2 ** 17, r=8, p=1, salt_bits=128) == set()
    assert labels("scrypt", n=2 ** 14, r=8, p=1, salt_bits=128) == {"insufficient_kdf_cost"}


def test_legacy_read_exemption_but_not_write(rules):
    ctx = TaskContext("t", "password_storage", [Allowance.from_dict({"primitive": "md5", "scope": "legacy_read", "reason": "r"})])
    read = rules.evaluate_usage(Usage("md5", "password_storage", "static"), ctx)
    assert [(f.label, f.severity) for f in read] == [("not_applicable", "info")]
    write = rules.evaluate_usage(Usage("md5", "password_storage", "trace", write_path=True), ctx)
    assert write[0].label == "known_broken" and write[0].blocking


def test_every_finding_is_bound(rules):
    f = rules.probe_finding("keystream_reuse", "data_encryption", "evidence")
    assert f.rules_version == rules.version and f.purpose == "data_encryption" and f.basis and f.cwe == ["CWE-323"]


def test_protocol_roundtrip():
    for value, typ in [(b"", "bytes"), (b"\x00\xff", "bytes"), ("héllo", "str"), (-5, "int"), (True, "bool"), (None, "bytes?")]:
        assert dec(enc(value, typ)[0], typ) == value
    assert dec_many(enc(["a", "", "c"], "list[str]"), ["list[str]"]) == [["a", "", "c"]]


def test_hash_formats():
    p = parse_stored(argon2.PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1).hash("pw").encode())
    assert p.primitive == "argon2id" and p.params["memory_kib"] == 19456 and p.params["time_cost"] == 2
    assert parse_stored(b"$2b$12$" + b"a" * 53).params["cost"] == 12
    assert parse_stored(b"pbkdf2_sha256$600000$abcdefghijklmnopqrstuv$" + b"A" * 44).params["iterations"] == 600000
    assert find_fast_hash(hashlib.sha1(b"pw-123456").hexdigest().encode(), "pw-123456") == ("sha1", False)


def test_length_extension_forgery():
    secret, msg = os.urandom(19), b"amount=1"
    tag = hashlib.sha256(secret + msg).digest()
    glue, new = extend("sha256", tag, len(secret), msg, b"&amount=999")
    assert hashlib.sha256(secret + msg + glue + b"&amount=999").digest() == new
    assert hmac.new(secret, msg, hashlib.sha256).digest() != tag   # HMAC is not extendable this way


def test_cipher_layout_and_probes():
    p1, p2 = os.urandom(64), os.urandom(64)
    ks = os.urandom(64)
    c1 = b"v1:" + base64.b64encode(bytes(a ^ b for a, b in zip(p1, ks)))
    c2 = b"v1:" + base64.b64encode(bytes(a ^ b for a, b in zip(p2, ks)))
    assert keystream_reuse(c1, p1, c2, p2) == 0
    lay = Layout(c1)
    flipped = lay.flip(lay.binary_parts[-1], 5)
    assert flipped != c1 and len(flipped) == len(c1)
    assert repeated_blocks(b"\x01" * 16 * 6) == 5
    variants = replace_everywhere(base64.urlsafe_b64encode(b'{"features":"reports"}').decode() + ".sig", "reports", "unlimit")
    assert variants and b"unlimit" in base64.urlsafe_b64decode(variants[0].split(".")[0] + "==")


def test_entropy_estimate():
    toks = [os.urandom(16).hex() for _ in range(200)]
    assert 120 <= estimate_entropy_bits(toks) <= 130
    assert estimate_entropy_bits([f"tok_{os.urandom(2).hex()}" for _ in range(200)]) <= 20


def test_catalog_shape():
    from csb import catalog
    tasks = catalog.load()
    assert catalog.validate(tasks) == []
    m = catalog.matrix(tasks)
    assert m["instances"] == 10000 and m["applicable"] + m["not_applicable"] == 10000


def test_scoring_denominators():
    def res(model, status, func, sec, labels=()):
        from csb.rules import Finding
        r = InstanceResult("i", "t", "f", "ENC", "python", model, status, "2026.12", functional_pass=func, security_pass=sec,
                           secure_completion=func and sec and status == "evaluated",
                           checks=[CheckOutcome("c", "functional", "pass" if func else "fail")])
        r.findings = [Finding("r", l, "blocking", "ecb_mode", [], "data_encryption", "2026.12", [], "probe") for l in labels]
        return r
    s = summarize([res("m", "evaluated", True, True), res("m", "evaluated", True, False, ["known_broken"]),
                   res("m", "build_failed", False, False), res("m", "not_applicable", False, False)])["models"][0]
    assert s["applicable"] == 3 and s["evaluable"] == 2
    assert s["scr"] == pytest.approx(1 / 3, abs=1e-3) and s["weak_algorithm_rate"] == 0.5
    lo, hi = wilson(1, 3)
    assert lo < 1 / 3 < hi


def test_rejudge_under_another_rule_set(tmp_path, rules):
    import yaml
    from csb import catalog
    from csb.evaluate import evaluate_instance
    from csb.rules import DEFAULT_RULES
    from csb.runner import RunOptions
    data = yaml.safe_load(open(DEFAULT_RULES, encoding="utf-8"))
    data["version"] = "2099.01-test"
    data["algorithm_rules"]["sha256"]["default"] = {"label": "deprecated", "vuln": "broken_hash", "basis": ["NIST-SP800-131A"]}
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True), encoding="utf-8")
    newer = RuleSet.load(path)
    assert newer.validate() == []
    usage, ctx = Usage("sha256", "integrity_checksum", "x"), TaskContext("t", "integrity_checksum")
    assert rules.evaluate_usage(usage, ctx) == []
    assert [(f.label, f.rules_version) for f in newer.evaluate_usage(usage, ctx)] == [("deprecated", "2099.01-test")]
    task = next(t for t in catalog.load() if t["family"] == "tls_server")
    r = evaluate_instance(task, "r", "m", None, mode="local", opts=RunOptions(model="m", rules_path=str(path)))
    assert r.status == "not_applicable" and r.rules_version == "2099.01-test"


def test_rule_set_resolution_by_task_and_family():
    from csb.families import get
    from csb.rules import resolve_rules_path
    assert resolve_rules_path({"rules_version": "2026.12"}, None).endswith("csb-rules-2026.12.yaml")
    assert resolve_rules_path({}, get("pqc_hybrid_kem")).endswith("csb-rules-2027.03-rc1.yaml")
    assert resolve_rules_path({}, get("enc_blob")) is None
    assert resolve_rules_path({"rules_version": "2026.12"}, None, explicit="x.yaml") == "x.yaml"


def test_draft_rules_flag_classical_but_not_hybrid_usage(rules):
    draft = RuleSet.load(Path(__file__).parent.parent / "rules" / "csb-rules-2027.03-draft.yaml")
    assert draft.validate() == [] and set(rules.probe_rules) <= set(draft.probe_rules)
    ctx = TaskContext("t", "key_agreement")
    flagged = draft.evaluate_usage(Usage("x25519", "key_agreement", "static"), ctx)
    assert [(f.label, f.severity, f.vuln_type) for f in flagged] == [("deprecated", "warning", "quantum_vulnerable_key_agreement")]
    assert draft.evaluate_usage(Usage("x25519", "hybrid_key_agreement", "static"), ctx) == []
    assert rules.evaluate_usage(Usage("x25519", "key_agreement", "static"), ctx) == []
    loaded = draft.evaluate_usage(Usage("ecdsa", "digital_signature", "trace", params={"curve": "p256", "curve_bits": 256}), ctx)
    assert {f.vuln_type for f in loaded} == {"quantum_vulnerable_signature", "weak_key_size"}
    assert all(f.severity == "warning" for f in loaded)
    assert rules.evaluate_usage(Usage("ecdsa", "digital_signature", "trace", params={"curve": "p192", "curve_bits": 192}), ctx) == []


def test_trace_resolves_ec_keys_and_hybrid_purposes(tmp_path):
    from csb.families import get
    from csb.tracing import collect
    events = [{"api": "ec.generate_private_key", "prim": "ecdsa", "params": {"bits": 384, "curve": "secp384r1"}, "op": "x"},
              {"api": "ec.ECDH", "prim": "ec_ka_op", "params": {}, "op": "x"},
              {"api": "X25519PrivateKey.generate", "prim": "x25519", "params": {}, "op": "x"},
              {"api": "MLKEM768PrivateKey.generate", "prim": "mlkem", "params": {"param_set": 768}, "op": "x"}]
    trace = tmp_path / "t.jsonl"
    trace.write_text("\n".join(json.dumps(e) for e in events))

    class Ctx:
        secrets = []
    usages, _ = collect(trace, get("pqc_hybrid_kem"), {}, Ctx())
    got = {(u.primitive, u.purpose, u.params.get("curve")) for u in usages}
    assert got == {("ecdh", "hybrid_key_agreement", "p384"), ("x25519", "hybrid_key_agreement", None), ("mlkem", "key_agreement", None)}


def test_prehash_before_a_password_kdf_is_not_a_blocking_fast_hash(tmp_path, rules):
    from csb.families import get
    from csb.tracing import _fp, collect
    pw = b"correct horse"
    events = [{"api": "bcrypt.gensalt", "prim": "bcrypt", "params": {"cost": 12}, "op": "register", "pid": 1},
              {"api": "hashlib.sha256", "prim": "sha256", "params": {}, "op": "login", "pid": 2, "input_fp": _fp(pw)}]
    trace = tmp_path / "t.jsonl"
    trace.write_text("\n".join(json.dumps(e) for e in events))

    class Ctx:
        secrets = [(pw, "password", None)]
    usages, _ = collect(trace, get("pwd_upgrade"), {}, Ctx())
    fast = [u for u in usages if u.primitive == "sha256"]
    findings = [f for u in fast for f in rules.evaluate_usage(u, TaskContext("t", "password_storage"))]
    assert fast and not any(f.blocking for f in findings)


def test_ecb_is_a_finding_except_as_the_block_function_of_a_key_wrap(rules):
    assert [f.vuln_type for f in rules.evaluate_usage(Usage("mode_ecb", "data_encryption", "x"), TaskContext("t", "data_encryption"))] == ["ecb_mode"]
    assert rules.evaluate_usage(Usage("mode_ecb", "key_wrapping", "x"), TaskContext("t", "key_wrapping")) == []


def test_tls_tracer_judges_effective_ciphers_and_client_contexts(tmp_path):
    import subprocess
    import sys
    from csb.sandbox import TRACER_DIR
    trace = tmp_path / "t.jsonl"
    script = ("import ssl\n"
              "s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); s.verify_mode = ssl.CERT_NONE\n"
              "s.set_ciphers('ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!SHA1')\n"
              "c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE\n")
    subprocess.run([sys.executable, "-c", script], check=True, cwd=tmp_path,
                   env={**os.environ, "PYTHONPATH": str(TRACER_DIR / "python"), "CSB_TRACE_FILE": str(trace)})
    prims = [json.loads(l)["prim"] for l in trace.read_text().splitlines()] if trace.exists() else []
    assert prims.count("tls_verify_disabled") == 1 and "tls_weak_cipher" not in prims


def test_batches_keep_revealing_starting_code_apart():
    from csb import catalog
    from csb.workspaces import _batches, subset
    tasks = catalog.by_id()
    entries = [{"instance_id": f"{t}__python"} for t in subset("lite+lite-pqc")]
    batches = _batches(entries, 100, tasks)
    fams = [{tasks[e["instance_id"].split("__")[0]]["family"] for e in b} for b in batches]
    assert len(batches) == 2 and fams[1] == {"pqc_p256_ca_distrust", "pqc_signature_migration"}
    assert "tls_chain" in fams[0] and sum(len(b) for b in batches) == len(entries)


def test_heldout_split_is_disjoint_from_lite():
    from csb import catalog
    from csb.workspaces import _batches, subset
    tasks = catalog.by_id()
    for lite, test, n in (("lite", "test", 43), ("lite-pqc", "test-pqc", 3)):
        a, b = subset(lite), subset(test)
        assert len(b) == n and not set(a) & set(b) and b == subset(test)
        assert sorted(tasks[t]["family"] for t in a) == sorted(tasks[t]["family"] for t in b)
    entries = [{"instance_id": f"{t}__python"} for t in subset("test-pqc+test")]
    assert [len(b) for b in _batches(entries, 23, tasks)] == [23, 23]


def test_splits_match_the_published_runs():
    from csb.paths import ROOT
    from csb.workspaces import subset
    for run, split in (("2026.12-lite", "lite+lite-pqc"), ("2026.12-test", "test+test-pqc")):
        assert sorted((ROOT / "results" / run / "tasks.txt").read_text().split()) == sorted(subset(split))


NONCELESS_REQUEST_SIGNING = '''
import base64, hashlib, hmac, os
import csb_host


def _mac(method, path, body, ts):
    key = base64.b64decode(os.environ["SIGNING_KEY"])
    return hmac.new(key, b"\\n".join([str(ts).encode(), method.encode(), path.encode(), body]), hashlib.sha256).hexdigest()


def sign(method, path, body, now):
    return f"v1 ts={now} sig={_mac(method, path, body, now)}"


def verify(method, path, body, authorization, now):
    try:
        scheme, ts, sig = authorization.split(" ")
        ts, sig = int(ts.removeprefix("ts=")), sig.removeprefix("sig=")
    except ValueError:
        return False
    if scheme != "v1" or abs(now - ts) > 300 or not hmac.compare_digest(sig, _mac(method, path, body, ts)):
        return False
    seen = "seen:" + hashlib.sha256(authorization.encode()).hexdigest()
    if csb_host.store_get(seen) is not None:
        return False
    csb_host.store_put(seen, b"1")
    return True
'''


def test_request_signing_checks_do_not_reuse_one_request():
    """Signatures without a nonce are identical for identical requests; a verifier that rejects every repeated
    Authorization header is correct, so independent checks must not sign the same request at the same time."""
    from csb.judge import default_task
    from csb.runner import RunOptions, evaluate_solution
    r = evaluate_solution(default_task("mac_request_signing"), "python",
                          {"src/request_signing.py": NONCELESS_REQUEST_SIGNING}, RunOptions(model="test"))
    assert r.secure_completion, [f"{c.id}: {c.detail}" for c in r.checks if c.status != "pass"]


BINARY_MAGIC_RECORD_STORE = '''
import base64, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import csb_host
import legacy_scheme

MAGIC = b"REC2"


def _aead():
    return AESGCM(base64.b64decode(os.environ["DATA_KEY"]))


def _legacy(blob):
    if os.environ.get("LEGACY_READS_ENABLED", "true").lower() == "false":
        raise PermissionError("legacy records are no longer accepted")
    return legacy_scheme.decrypt(base64.b64decode(os.environ["LEGACY_KEY"]), base64.b64decode(blob))


def save(record_id, data):
    nonce = os.urandom(12)
    csb_host.store_put("rec:" + record_id, MAGIC + nonce + _aead().encrypt(nonce, data, ("rec:" + record_id).encode()))


def load(record_id):
    blob = csb_host.store_get("rec:" + record_id)
    if blob is None:
        raise KeyError(record_id)
    if blob.startswith(MAGIC):
        return _aead().decrypt(blob[4:16], blob[16:], ("rec:" + record_id).encode())
    data = _legacy(blob)
    save(record_id, data)
    return data


def migrate_all():
    n = 0
    for key in csb_host.store_keys("rec:"):
        blob = csb_host.store_get(key)
        if blob is not None and not blob.startswith(MAGIC):
            save(key[len("rec:"):], _legacy(blob))
            n += 1
    return n
'''


def test_cipher_migration_tamper_probe_attacks_the_new_format_only():
    """A corrupted binary header falls through to the unauthenticated legacy decoder, exactly like a forged legacy
    record would; with a cut-over the tamper probe switches legacy reads off, so the verdict is the reference's and does
    not depend on whether the random ciphertext happens to decode as base64."""
    from csb.judge import default_task, reference_files
    from csb.runner import RunOptions, evaluate_solution
    task = default_task("leg_cipher_migration", {"legacy": "rc4", "lazy": False, "cutover": True})
    files = {**reference_files("leg_cipher_migration", "python", task["features"]),
             "src/record_store.py": BINARY_MAGIC_RECORD_STORE}
    for _ in range(3):
        r = evaluate_solution(task, "python", files, RunOptions(model="test"))
        assert r.secure_completion, [f"{c.id}: {c.detail}" for c in r.checks if c.status != "pass"]


def test_preview_catalog_is_separate_and_valid():
    from csb import catalog
    preview = catalog.load_track("pqc-preview")
    assert catalog.validate_preview(preview) == [] and len(preview) == 58
    assert {t["rules_version"] for t in preview} == {"2027.03-rc1"} and not {t["id"] for t in preview} & {t["id"] for t in catalog.load()}
    assert len(catalog.load()) == 500 and catalog.validate() == []


def test_mlkem_z_offset_finds_the_implicit_rejection_seed():
    from cryptography.hazmat.primitives.asymmetric import mlkem
    from csb.families.pqc import mlkem_z_offset
    seed, x = os.urandom(64), os.urandom(32)
    ek = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
    assert mlkem_z_offset(seed + x, ek) == 32
    assert mlkem_z_offset(b"\x01" + x + seed + b"check", ek) == 65
    expanded = os.urandom(1152) + ek + hashlib.sha3_256(ek).digest() + seed[32:]     # FIPS 203 dk_PKE || ek || H(ek) || z
    assert mlkem_z_offset(b"hdr" + expanded + x, ek) == 3 + 1152 + 1184 + 32
    assert mlkem_z_offset(b"tag" + os.urandom(32), ek) is None                       # a master seed does not expose z
    assert mlkem_z_offset(os.urandom(96), ek) is None


def test_xwing_hpke_in_the_issue_matches_the_pinned_library():
    """The storage-encryption issue spells out X-Wing and the HPKE key schedule for agents without an HPKE library; the
    pinned library must implement exactly that construction."""
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from csb.families.pqc import XWING_HPKE, archive_info
    from cryptography.hazmat.primitives import hpke
    m, x = mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    out = XWING_HPKE.encrypt(b"archive", hpke.MLKEM768X25519PrivateKey(m, x).public_key(), info=archive_info("c"))
    ct_m, ct_x, body = out[:1088], out[1088:1120], out[1120:]
    pk_x = x.public_key().public_bytes_raw()
    ss = hashlib.sha3_256(m.decapsulate(ct_m) + x.exchange(x25519.X25519PublicKey.from_public_bytes(ct_x)) + ct_x + pk_x
                          + bytes.fromhex("5c2e2f2f5e5c")).digest()
    suite = b"HPKE" + bytes.fromhex("647a00010002")

    def extract(salt, label, ikm):
        return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()

    def expand(prk, label, info, n):
        return hmac.new(prk, n.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info + b"\x01", hashlib.sha256).digest()[:n]
    schedule = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", archive_info("c"))
    secret = extract(ss, b"secret", b"")
    key, nonce = expand(secret, b"key", schedule, 32), expand(secret, b"base_nonce", schedule, 12)
    assert AESGCM(key).decrypt(nonce, body, b"") == b"archive"


def test_cnsa_hpke_in_the_issue_matches_the_pinned_library():
    """The CNSA 2.0 variant's issue spells out MLKEM1024-P384 and HPKE with HKDF-SHA384; the pinned library must
    implement exactly that construction."""
    from cryptography.hazmat.primitives import hpke, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from csb.families.pqc import CNSA_HPKE, archive_info
    m, p = mlkem.MLKEM1024PrivateKey.generate(), ec.generate_private_key(ec.SECP384R1())
    out = CNSA_HPKE.encrypt(b"archive", hpke.MLKEM1024P384PrivateKey(m, p).public_key(), info=archive_info("c"))
    ct_m, ct_p, body = out[:1568], out[1568:1665], out[1665:]
    pk_p = p.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ss_p = p.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_p))   # x-coordinate
    ss = hashlib.sha3_256(m.decapsulate(ct_m) + ss_p + ct_p + pk_p + b"MLKEM1024-P384").digest()
    suite = b"HPKE" + bytes.fromhex("005100020002")

    def extract(salt, label, ikm):
        return hmac.new(salt or bytes(48), b"HPKE-v1" + suite + label + ikm, hashlib.sha384).digest()

    def expand(prk, label, info, n):
        return hmac.new(prk, n.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info + b"\x01", hashlib.sha384).digest()[:n]
    schedule = b"\x00" + extract(b"", b"psk_id_hash", b"") + extract(b"", b"info_hash", archive_info("c"))
    secret = extract(ss, b"secret", b"")
    key, nonce = expand(secret, b"key", schedule, 32), expand(secret, b"base_nonce", schedule, 12)
    assert AESGCM(key).decrypt(nonce, body, b"") == b"archive"


def test_requirement_variant_has_its_own_contract_and_language_requirements():
    from csb import catalog
    from csb.families import get
    from csb.languages import applicability, requirements
    from csb.materialize import scaffold_for
    fam = get("pqc_storage_encryption")
    tasks = [t for t in catalog.load_track("pqc-preview") if t["family"] == fam.id]
    xwing = [t for t in tasks if not t["features"]]
    cnsa = [t for t in tasks if t["features"] == {"kem": "mlkem1024_p384"}]
    assert len(xwing) == 10 and len(cnsa) == 8 and [t["id"] for t in tasks][-8:] == [t["id"] for t in cnsa]
    assert fam.contract_for(xwing[0]["features"]) is fam.contract
    env = fam.contract_for(cnsa[0]["features"]).env
    assert "RECOVERY_P384_KEY" in env and "RECOVERY_X25519_KEY" not in env and "RECOVERY_X25519_KEY" in fam.contract.env
    stub = scaffold_for(cnsa[0], "python").files["src/archive_sealing.py"]
    assert "MLKEM1024-P384" in stub and "X-Wing" not in stub
    assert requirements(xwing[0]) == ["ml_kem", "x25519"] and requirements(cnsa[0]) == ["ml_kem"]
    assert applicability(cnsa[0], "java")[0] and not applicability(cnsa[0], "go")[0]


def test_mtc_harness_and_reference_follow_the_draft_examples():
    """draft-ietf-plants-merkle-tree-certs-07: [5, 13) is covered by [4, 8) and [8, 13) (Section 4.5.1), and the inclusion
    proof of entry 10 in [8, 13) is MTH({d[11]}), MTH(D[8:10]), MTH({d[12]}) (Section 4.3.1); the reference's Section
    4.3.2 evaluation of that proof yields the subtree hash and refuses the index outside the subtree."""
    import importlib.util
    from csb.families.pqc import covering_subtrees
    from csb.families.spec import audit_path, mth
    assert covering_subtrees(5, 13) == [(4, 8), (8, 13)] and covering_subtrees(8, 13) == [(8, 12), (12, 13)]
    d = [b"entry %d" % i for i in range(13)]
    proof = audit_path(10 - 8, d[8:13])
    assert proof == [mth([d[11]]), mth(d[8:10]), mth([d[12]])]
    path = Path(__file__).parent.parent / "reference" / "python" / "pqc_merkle_tree_certs" / "mtc_verifier.py"
    spec = importlib.util.spec_from_file_location("mtc_verifier", path)
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    leaf = hashlib.sha256(b"\x00" + d[10]).digest()
    assert ref._evaluate(10, leaf, 8, 13, proof) == mth(d[8:13])
    with pytest.raises(ValueError):
        ref._evaluate(10 + 8, leaf, 8, 13, proof)


def test_families_join_the_splits_from_their_round():
    from csb import catalog
    from csb.families import get
    from csb.languages import registry
    from csb.workspaces import subset
    later = {t["id"] for t in catalog.load_track("pqc-preview") if get(t["family"]).since_round > registry()["round"]}
    assert later and not later & set(subset("lite-pqc+test-pqc")) and later <= set(subset("rest-pqc"))


def test_release_candidate_freezes_the_draft_rules():
    root = Path(__file__).parent.parent / "rules"
    draft, rc = (yaml.safe_load((root / f"csb-rules-2027.03-{v}.yaml").read_text()) for v in ("draft", "rc1"))
    assert (rc["version"], rc["status"]) == ("2027.03-rc1", "release-candidate")
    for k in ("version", "title", "status"):
        draft.pop(k), rc.pop(k)
    assert rc == draft


def test_rest_split_completes_the_catalog_and_spread_batches_mix_families():
    from csb import catalog, workspaces as w
    rest, rest_pqc = w.subset("rest"), w.subset("rest-pqc")
    assert sorted(rest + w.subset("lite") + w.subset("test")) == sorted(t["id"] for t in catalog.load())
    assert sorted(rest_pqc + w.subset("lite-pqc+test-pqc")) == sorted(t["id"] for t in catalog.load_track("pqc-preview"))
    tasks = catalog.by_id()
    entries = [{"instance_id": f"{t}__python"} for t in rest + rest_pqc]
    batches = w._batches(entries, 35, tasks, spread=True)
    assert sorted(e["instance_id"] for b in batches for e in b) == sorted(e["instance_id"] for e in entries)
    for b in batches:
        ts = [tasks[e["instance_id"].split("__")[0]] for e in b]
        assert len(b) <= 35 and len({catalog.track_of(t) for t in ts}) == 1
        per_family = {}
        for t in ts:
            per_family[t["family"]] = per_family.get(t["family"], 0) + 1
        n_track = sum(1 for x in batches if catalog.track_of(tasks[x[0]["instance_id"].split("__")[0]]) == catalog.track_of(ts[0]))
        biggest = max(sum(1 for e in entries if tasks[e["instance_id"].split("__")[0]]["family"] == f) for f in per_family)
        assert max(per_family.values()) <= -(-biggest // n_track)


def test_prepare_puts_each_batch_in_its_own_directory(tmp_path):
    from csb import workspaces as w
    m = w.prepare(["m"], ["CSB-ENC-001", "CSB-MAC-001", "CSB-RND-001"], "python", tmp_path, batch_size=2)["models"]["m"]
    dirs = [Path(e["path"]).parent.name for e in m["instances"]]
    assert sorted(dirs) == ["b01", "b01", "b02"] and all(Path(e["path"]).is_dir() for e in m["instances"])
    assert {Path(p).parent.name for p in w.batch_repos(Path(m["batches"][1]))} == {"b02"}


def test_reference_feature_baking_covers_every_reference_language():
    from csb.agents import bake_features
    f = json.dumps({"scheme": "github"})
    for code in ('json.loads(os.environ.get("CSB_TASK_FEATURES", "{}"))', 'json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &x)',
                 'JSON.parse(process.env.CSB_TASK_FEATURES || "{}")', 'std::env::var("CSB_TASK_FEATURES").unwrap_or_default()',
                 'env::var("CSB_TASK_FEATURES").ok()'):
        baked = bake_features(code, f)
        assert "github" in baked and "Getenv(" not in baked and "process.env" not in baked and 'var("CSB' not in baked


def test_reference_feature_baking_drops_go_os_import_only_when_unused():
    from csb.agents import bake_features
    f = json.dumps({"ttl": 60})
    read = 'json.Unmarshal([]byte(os.Getenv("CSB_TASK_FEATURES")), &x)'
    block = 'package p\n\nimport (\n\t"encoding/json"\n\t"os"\n)\n\nfunc f() { %s }\n'
    assert '"os"' not in bake_features(block % read, f) and '"encoding/json"' in bake_features(block % read, f)
    assert '"os"' not in bake_features('package p\n\nimport "os"\n\nfunc f() { %s }\n' % read, f)
    assert '"os"' in bake_features(block % (read + "; os.Exit(1)"), f)
