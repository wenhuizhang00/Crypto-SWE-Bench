import base64
import hashlib
import hmac
import os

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
