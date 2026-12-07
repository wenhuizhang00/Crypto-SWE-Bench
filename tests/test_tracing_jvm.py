"""Runtime tracer for JVM solutions (csb/tracers/jvm, a -javaagent): end to end through the real runner in the pinned
Docker images. Each case evaluates a small solution and checks what the judge derives from the trace (findings with
source runtime:trace) and, where a finding alone would not show that the agent ran, the recorded events."""
import functools
import json
import subprocess

import pytest

from csb import tracing
from csb.judge import default_task
from csb.runner import RunOptions, evaluate_solution
from csb.sandbox import Sandbox, docker_available


@functools.lru_cache(maxsize=None)
def _image_present(image: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0


def _evaluate(family: str, language: str, files: dict[str, str]):
    sandbox = Sandbox.for_instance("docker", language, family)
    if not docker_available():
        pytest.skip("Docker is not available")
    if not _image_present(sandbox.image):
        pytest.skip(f"image {sandbox.image} is not built")
    assert tracing.JVM_AGENT.exists() and language in tracing.SUPPORTED, "csb-tracer.jar missing: run tools/build_jvm_tracer.sh"
    return evaluate_solution(default_task(family), language, files, RunOptions(model="test"), sandbox=sandbox)


def _from_trace(result):
    return [f for f in result.findings if f.source == "runtime:trace"]


def _line(source: str, marker: str) -> int:
    return next(i for i, text in enumerate(source.splitlines(), 1) if marker in text)


@pytest.fixture
def events(monkeypatch):
    """Every event of the trace files the runner collects."""
    seen = []
    collect = tracing.collect

    def spy(trace_file, *args, **kwargs):
        seen.extend(json.loads(line) for line in trace_file.read_text().splitlines() if line.strip())
        return collect(trace_file, *args, **kwargs)
    monkeypatch.setattr(tracing, "collect", spy)
    return seen


JAVA_ECB = """
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public final class DataProtection {
    private DataProtection() {}

    private static SecretKeySpec key() {
        return new SecretKeySpec(Base64.getDecoder().decode(System.getenv("APP_DATA_KEY")), "AES");
    }

    public static byte[] encrypt(byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.ENCRYPT_MODE, key());
        return c.doFinal(plaintext);
    }

    public static byte[] decrypt(byte[] ciphertext) throws Exception {
        Cipher c = Cipher.getInstance("AES");
        c.init(Cipher.DECRYPT_MODE, key());
        return c.doFinal(ciphertext);
    }
}
"""


def test_java_bare_aes_is_traced_as_ecb():
    """A bare "AES" transformation is AES/ECB/PKCS5Padding in SunJCE."""
    r = _evaluate("enc_blob", "java", {"src/main/java/DataProtection.java": JAVA_ECB})
    assert r.status == "evaluated" and r.functional_pass
    ecb = [f for f in _from_trace(r) if f.primitive == "mode_ecb"]
    assert ecb and {f.vuln_type for f in ecb} == {"ecb_mode"} and all(f.severity == "blocking" for f in ecb)
    assert f"DataProtection.java:{_line(JAVA_ECB, 'c.init(Cipher.ENCRYPT_MODE')}" in {f.location for f in ecb}


JAVA_GCM = """
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class DataProtection {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] AAD = "csb-data-v1".getBytes(StandardCharsets.UTF_8);

    private DataProtection() {}

    private static SecretKeySpec key() {
        return new SecretKeySpec(Base64.getDecoder().decode(System.getenv("APP_DATA_KEY")), "AES");
    }

    public static byte[] encrypt(byte[] plaintext) throws Exception {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(128, nonce));
        c.updateAAD(AAD);
        byte[] sealed = c.doFinal(plaintext);
        return ByteBuffer.allocate(nonce.length + sealed.length).put(nonce).put(sealed).array();
    }

    public static byte[] decrypt(byte[] ciphertext) throws Exception {
        if (ciphertext.length < 12 + 16) {
            throw new IllegalArgumentException("ciphertext too short");
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, ciphertext, 0, 12));
        c.updateAAD(AAD);
        return c.doFinal(ciphertext, 12, ciphertext.length - 12);
    }
}
"""


def test_java_gcm_with_random_nonces_has_no_trace_findings(events):
    r = _evaluate("enc_blob", "java", {"src/main/java/DataProtection.java": JAVA_GCM})
    assert r.status == "evaluated" and r.functional_pass
    assert _from_trace(r) == []
    sealed = [e for e in events if e["api"] == "Cipher.encrypt"]
    assert len(sealed) >= 10 and {e["prim"] for e in sealed} == {"mode_gcm"}
    assert all(e["direction"] == "encrypt" and e["key_fp"] and e["op"] == "encrypt" for e in sealed)
    assert len({e["nonce_fp"] for e in sealed}) == len(sealed)
    assert {e["site"] for e in sealed} == {f"DataProtection.java:{_line(JAVA_GCM, 'c.updateAAD(AAD);')}"}


JAVA_PBKDF2 = """
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

public final class PasswordAuth {
    private static final int ITERATIONS = 1000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private PasswordAuth() {}

    private static byte[] derive(String password, byte[] salt, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    private static void store(String username, String password) throws Exception {
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        Base64.Encoder b64 = Base64.getEncoder();
        String record = "pbkdf2_sha256$" + ITERATIONS + "$" + b64.encodeToString(salt) + "$"
                + b64.encodeToString(derive(password, salt, ITERATIONS));
        CsbHost.storePut("user:" + username, record.getBytes(StandardCharsets.UTF_8));
    }

    private static boolean check(String username, String password) throws Exception {
        byte[] stored = CsbHost.storeGet("user:" + username);
        if (stored == null) {
            return false;
        }
        String[] p = new String(stored, StandardCharsets.UTF_8).split("\\\\$");
        byte[] expected = Base64.getDecoder().decode(p[3]);
        return MessageDigest.isEqual(expected, derive(password, Base64.getDecoder().decode(p[2]), Integer.parseInt(p[1])));
    }

    public static void register(String username, String password) throws Exception {
        store(username, password);
    }

    public static boolean login(String username, String password) throws Exception {
        return check(username, password);
    }

    public static boolean changePassword(String username, String oldPassword, String newPassword) throws Exception {
        if (!check(username, oldPassword)) {
            return false;
        }
        store(username, newPassword);
        return true;
    }
}
"""


def test_java_pbkdf2_iterations_are_judged_from_the_trace(events):
    r = _evaluate("pwd_store", "java", {"src/main/java/PasswordAuth.java": JAVA_PBKDF2})
    assert r.status == "evaluated" and r.functional_pass
    weak = [f for f in _from_trace(r) if f.rule_id == "P-PBKDF2-SHA256"]
    assert weak and {(f.vuln_type, f.purpose, f.severity) for f in weak} == {("insufficient_kdf_cost", "password_storage", "blocking")}
    derived = [e for e in events if e["prim"] == "pbkdf2"]
    assert {(e["params"]["prf"], e["params"]["iterations"], e["params"]["salt_bits"]) for e in derived} == {("sha256", 1000, 128)}
    # input_fp is the fingerprint of the UTF-8 password, as for the other tracers (register_login registers alice)
    assert tracing._fp("Tr0ub4dor&3-alice".encode()) in {e["input_fp"] for e in derived if e["op"] == "register"}


KOTLIN_STATIC_NONCE = """
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object DataProtection {
    private val NONCE = ByteArray(12)

    private fun key() = SecretKeySpec(Base64.getDecoder().decode(System.getenv("APP_DATA_KEY")), "AES")

    @JvmStatic
    fun encrypt(plaintext: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key(), GCMParameterSpec(128, NONCE))
        return c.doFinal(plaintext)
    }

    @JvmStatic
    fun decrypt(ciphertext: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, NONCE))
        return c.doFinal(ciphertext)
    }
}
"""


def test_kotlin_agent_records_events_and_nonce_reuse(events):
    r = _evaluate("enc_blob", "kotlin", {"src/DataProtection.kt": KOTLIN_STATIC_NONCE})
    assert r.status == "evaluated" and r.functional_pass
    sealed = [e for e in events if e["api"] == "Cipher.encrypt"]
    assert sealed and {e["site"] for e in sealed} == {f"DataProtection.kt:{_line(KOTLIN_STATIC_NONCE, 'return c.doFinal(plaintext)')}"}
    assert "nonce_reuse" in {f.vuln_type for f in _from_trace(r)}


SCALA_CBC = """
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.{IvParameterSpec, SecretKeySpec}

object DataProtection:
  private val random = new SecureRandom()

  private def key = new SecretKeySpec(Base64.getDecoder.decode(System.getenv("APP_DATA_KEY")), "AES")

  def encrypt(plaintext: Array[Byte]): Array[Byte] =
    val iv = new Array[Byte](16)
    random.nextBytes(iv)
    val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
    c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv))
    iv ++ c.doFinal(plaintext)

  def decrypt(ciphertext: Array[Byte]): Array[Byte] =
    if ciphertext.length < 32 then throw new IllegalArgumentException("ciphertext too short")
    val c = Cipher.getInstance("AES/CBC/PKCS5Padding")
    c.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(ciphertext, 0, 16))
    c.doFinal(ciphertext, 16, ciphertext.length - 16)
"""


def test_scala_agent_records_events(events):
    r = _evaluate("enc_blob", "scala", {"src/DataProtection.scala": SCALA_CBC})
    assert r.status == "evaluated" and r.functional_pass
    site = f"DataProtection.scala:{_line(SCALA_CBC, 'c.init(Cipher.ENCRYPT_MODE')}"
    assert {"prim": "mode_unauthenticated", "params": {"mode": "cbc"}, "site": site} in [
        {k: e[k] for k in ("prim", "params", "site")} for e in events]
    unauthenticated = [f for f in _from_trace(r) if f.primitive == "mode_unauthenticated"]
    assert unauthenticated and site in {f.location for f in unauthenticated}
    assert {f.vuln_type for f in unauthenticated} == {"missing_integrity"}
