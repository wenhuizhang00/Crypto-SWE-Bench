from pathlib import Path

import pytest
import yaml

from csb.static.analyzer import scan_text, strip_comments

FIXTURES = yaml.safe_load((Path(__file__).parent / "static_fixtures.yaml").read_text())
LANGS = sorted({f["lang"] for f in FIXTURES})


@pytest.mark.parametrize("fx", FIXTURES, ids=[f"{f['lang']}:{f['code'][:40]}" for f in FIXTURES])
def test_fixture(fx):
    prims = {p for p, _, _ in scan_text(fx["code"], fx["lang"])}
    for e in fx.get("expect", []):
        assert e in prims, f"expected {e} in {prims}"
    for a in fx.get("absent", []):
        assert a not in prims, f"unexpected {a} in {prims}"


def test_all_twenty_languages_covered():
    assert len(LANGS) == 20, LANGS


def test_param_extraction_resolves_constants():
    hits = scan_text("ITER = 10_000\nkdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=s, iterations=ITER)", "python")
    params = [p for prim, _, p in hits if prim == "pbkdf2"][0]
    assert params == {"iterations": 10000, "prf": "sha256"}


def test_param_extraction_evaluates_arithmetic():
    hits = scan_text("KIB = 1024\nph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)\n"
                     "ph2 = PasswordHasher(time_cost=2, memory_cost=19 * KIB)", "python")
    mem = sorted(p["memory_kib"] for prim, _, p in hits if prim == "argon2id")
    assert mem == [19456, 65536]


def test_curve_and_param_set_extraction():
    from csb.curves import normalize_curve
    hits = scan_text("sk = ec.generate_private_key(ec.SECP256R1())\nsig = sk.sign(m, ec.ECDSA(hashes.SHA256()))", "python")
    assert [p for prim, _, p in hits if prim == "ecdsa"] == [{"curve": "p256", "bits": 256}]
    assert [p for prim, _, p in scan_text("dk, _ := mlkem.GenerateKey1024()", "go") if prim == "mlkem"] == [{"param_set": 1024}]
    assert normalize_curve("X9_62_prime256v1") == ("p256", 256) and normalize_curve("nistP384") == ("p384", 384)
    assert normalize_curve("curve-unknown")[1] is None


def test_comment_stripping_keeps_strings():
    src = 'url = "https://example.com/a#b"  # hashlib.md5()\n'
    out = strip_comments(src, "python")
    assert "https://example.com/a#b" in out and "md5" not in out
