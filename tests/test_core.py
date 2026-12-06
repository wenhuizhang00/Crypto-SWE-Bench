import base64
import hashlib
import hmac
import json
import os
from pathlib import Path

import argon2
import pytest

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
    assert resolve_rules_path({}, get("pqc_hybrid_kem")).endswith("csb-rules-2027.03-draft.yaml")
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


def test_preview_catalog_is_separate_and_valid():
    from csb import catalog
    preview = catalog.load_track("pqc-preview")
    assert catalog.validate_preview(preview) == [] and len(preview) == 30
    assert {t["rules_version"] for t in preview} == {"2027.03-draft"} and not {t["id"] for t in preview} & {t["id"] for t in catalog.load()}
    assert len(catalog.load()) == 500 and catalog.validate() == []
