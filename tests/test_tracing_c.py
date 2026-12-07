"""Runtime tracer for C and C++ solutions (csb/tracers/c/csbtrace.c, LD_PRELOAD), exercised in the csb/c and csb/cpp
Docker images: directly through a probe program and end to end through the runner."""
import json
import os
import subprocess
from functools import lru_cache

import pytest

from csb import tracing
from csb.families import get as get_family
from csb.judge import default_task
from csb.runner import RunOptions, evaluate_solution
from csb.sandbox import TRACER_DIR, Sandbox, docker_available
from csb.tracing import _fp


@lru_cache(maxsize=None)
def _images_ready() -> bool:
    if not docker_available():
        return False
    return all(subprocess.run(["docker", "image", "inspect", _image(lang)], capture_output=True).returncode == 0
               for lang in ("c", "cpp"))


def _image(language: str) -> str:
    return Sandbox.for_instance("docker", language, "enc_blob").image


pytestmark = pytest.mark.skipif(not _images_ready(), reason="needs Docker and the csb/c and csb/cpp images")


def _docker(language: str, workdir, script: str) -> subprocess.CompletedProcess:
    user = ["-u", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []
    return subprocess.run(["docker", "run", "--rm", "--network", "none", *user, "-v", f"{workdir}:/work", "-w", "/work",
                           "-v", f"{TRACER_DIR}:/opt/csb-tracers:ro", _image(language), "sh", "-c", script],
                          capture_output=True, text=True, timeout=600)


def test_tracer_compiles_without_warnings(tmp_path):
    # the scaffold build silently drops a tracer that fails to compile
    for language in ("c", "cpp"):
        p = _docker(language, tmp_path, "cc -O2 -shared -fPIC -Wall -Wextra -Werror -o /tmp/csbtrace.so "
                                        "/opt/csb-tracers/c/csbtrace.c -ldl")
        assert p.returncode == 0, p.stderr


# ---------------------------------------------------------------------------------------------- probe program
PROBE = r'''
#include <argon2.h>
#include <curl/curl.h>
#include <errno.h>
#include <openssl/aes.h>
#include <openssl/des.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/md5.h>
#include <openssl/provider.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

void helper_calls(void);

static void op(const char *name) { setenv("CSB_OP", name, 1); }

static const unsigned char MSG[16] = "0123456789abcdef";

static size_t on_data(char *p, size_t size, size_t n, void *ud) {
    strncat((char *)ud, p, size * n);
    return size * n;
}

static void encrypt_once(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv) {
    unsigned char out[64];
    int len;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (EVP_EncryptInit_ex(c, cipher, NULL, key, iv) == 1)
        EVP_EncryptUpdate(c, out, &len, MSG, 16);
    EVP_CIPHER_CTX_free(c);
}

static void gcm_two_step(const unsigned char *key, const unsigned char *nonce, int taglen) {
    unsigned char out[64], tag[16];
    int len;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL);
    EVP_EncryptInit_ex(c, NULL, NULL, key, nonce);
    EVP_EncryptUpdate(c, out, &len, MSG, 5);
    EVP_EncryptFinal_ex(c, out + len, &len);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, taglen, tag);
    EVP_CIPHER_CTX_free(c);
}

int main(void) {
    unsigned char k32[32], n12[12], n24[24], iv16[16], ivb[16], ivc[16], ivd[16], salt16[16], out[512], d[64];
    int len, rc[6];
    size_t outlen;
    memset(k32, 7, sizeof k32);
    memset(n12, 5, sizeof n12);
    memset(n24, 6, sizeof n24);
    memset(iv16, 3, sizeof iv16);
    memset(ivb, 0x0b, sizeof ivb);
    memset(ivc, 0x0c, sizeof ivc);
    memset(ivd, 0x0d, sizeof ivd);
    memset(salt16, 4, sizeof salt16);
    ERR_clear_error();

    op("ecb");
    encrypt_once(EVP_aes_128_ecb(), k32, NULL);
    op("ecb_decrypt");
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c, EVP_aes_128_ecb(), NULL, k32, NULL);
    EVP_CIPHER_CTX_free(c);
    op("gcm_fixed");
    gcm_two_step(k32, n12, 12);
    gcm_two_step(k32, n12, 12);
    printf("err_queue_after_gcm %lu\n", ERR_peek_error());
    op("gcm_keyonce");
    c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, k32, NULL);
    for (int i = 0; i < 2; i++) {
        unsigned char n[12];
        memset(n, 0x40 + i, sizeof n);
        EVP_EncryptInit_ex(c, NULL, NULL, NULL, n);
        EVP_EncryptUpdate(c, out, &len, MSG, 5);
        EVP_EncryptFinal_ex(c, out + len, &len);
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, d);
    }
    EVP_CIPHER_CTX_free(c);
    op("cbc");
    encrypt_once(EVP_aes_256_cbc(), k32, iv16);
    op("cbc_fixed");
    encrypt_once(EVP_aes_128_cbc(), k32, ivb);
    encrypt_once(EVP_aes_128_cbc(), k32, ivb);
    op("ctr_fixed");
    encrypt_once(EVP_aes_128_ctr(), k32, ivc);
    encrypt_once(EVP_aes_128_ctr(), k32, ivc);
    op("chacha");
    encrypt_once(EVP_chacha20_poly1305(), k32, n12);
    op("3des");
    encrypt_once(EVP_des_ede3_cbc(), k32, iv16);
    op("cipherinit");
    c = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex(c, EVP_aes_128_ofb(), NULL, NULL, NULL, 1);
    EVP_CipherInit_ex(c, NULL, NULL, k32, ivd, -1);
    EVP_CIPHER_CTX_free(c);
    op("legacy_provider");
    printf("legacy_provider %d\n", OSSL_PROVIDER_load(NULL, "legacy") != NULL && OSSL_PROVIDER_load(NULL, "default") != NULL);
    encrypt_once(EVP_rc4(), k32, NULL);
    encrypt_once(EVP_bf_ecb(), k32, NULL);
    encrypt_once(EVP_des_cbc(), k32, iv16);

    op("digest");
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_DigestInit_ex(m, EVP_sha256(), NULL);
    EVP_DigestUpdate(m, "correct horse battery staple", 28);
    EVP_DigestInit_ex(m, EVP_MD_fetch(NULL, "SHA2-512", NULL), NULL);
    EVP_DigestUpdate(m, "x", 1);
    op("oneshot");
    SHA1((const unsigned char *)"abc", 3, d);
    MD5((const unsigned char *)"abc", 3, d);
    SHA256((const unsigned char *)"salt+correct horse battery staple", 33, d);
    EVP_Digest("abc", 3, d, NULL, EVP_sha384(), NULL);
    EVP_Q_digest(NULL, "SHA3-256", NULL, "abc", 3, d, NULL);
    op("lowlevel");
    MD5_CTX m5;
    MD5_Init(&m5);
    MD5_Update(&m5, "abc", 3);
    SHA256_CTX s256;
    SHA256_Init(&s256);
    SHA256_Update(&s256, "abc", 3);
    op("hmac");
    HMAC(EVP_sha256(), "8bytekey", 8, MSG, 16, d, NULL);
    HMAC_CTX *h = HMAC_CTX_new();
    HMAC_Init_ex(h, k32, 32, EVP_sha1(), NULL);
    HMAC_Init_ex(h, NULL, 0, NULL, NULL);
    HMAC_CTX_free(h);
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_MAC_CTX *mc = EVP_MAC_CTX_new(mac);
    OSSL_PARAM p512[] = {OSSL_PARAM_construct_utf8_string("digest", "SHA512", 0), OSSL_PARAM_construct_end()};
    EVP_MAC_init(mc, k32, 32, p512);
    EVP_MAC_CTX *mc2 = EVP_MAC_CTX_new(mac);
    OSSL_PARAM pmd5[] = {OSSL_PARAM_construct_utf8_string("digest", "MD5", 0), OSSL_PARAM_construct_end()};
    EVP_MAC_CTX_set_params(mc2, pmd5);
    EVP_MAC_init(mc2, k32, 16, NULL);
    EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, k32, 16, MSG, 16, d, sizeof d, &outlen);
    EVP_DigestSignInit(EVP_MD_CTX_new(), NULL, EVP_sha1(), NULL, EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, k32, 16));

    op("pbkdf2");
    PKCS5_PBKDF2_HMAC("correct horse", -1, salt16, 16, 1000, EVP_sha256(), 32, out);
    PKCS5_PBKDF2_HMAC_SHA1("correct horse", 13, salt16, 8, 2000, 32, out);
    op("scrypt");
    EVP_PBE_scrypt("pw", 2, salt16, 16, 1024, 8, 1, 0, out, 32);
    EVP_PBE_scrypt("pw", 2, salt16, 16, 1024, 8, 1, 0, NULL, 32);
    op("kdf");
    EVP_KDF_CTX *kc = EVP_KDF_CTX_new(EVP_KDF_fetch(NULL, "PBKDF2", NULL));
    unsigned int iter = 5000;
    OSSL_PARAM kp[] = {OSSL_PARAM_construct_octet_string("pass", "kdf password", 12),
                       OSSL_PARAM_construct_octet_string("salt", salt16, 16), OSSL_PARAM_construct_uint("iter", &iter),
                       OSSL_PARAM_construct_utf8_string("digest", "SHA512", 0), OSSL_PARAM_construct_end()};
    EVP_KDF_CTX_set_params(kc, kp);
    EVP_KDF_derive(kc, out, 32, NULL);
    EVP_KDF_CTX_free(kc);
    op("bytestokey");
    EVP_BytesToKey(EVP_aes_256_cbc(), EVP_md5(), salt16, (const unsigned char *)"pw", 2, 1, out, out + 32);

    op("rsa");
    EVP_PKEY *rsa = EVP_RSA_gen(1024);
    EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_keygen_init(kg);
    EVP_PKEY_CTX_set_rsa_keygen_bits(kg, 1536);
    EVP_PKEY_CTX_free(kg);
    BIGNUM *e65537 = BN_new();
    BN_set_word(e65537, 65537);
    RSA_generate_key_ex(RSA_new(), 768, e65537, NULL);
    op("rsa_pad");
    EVP_PKEY_CTX *ec = EVP_PKEY_CTX_new(rsa, NULL);
    EVP_PKEY_encrypt_init(ec);
    EVP_PKEY_CTX_set_rsa_padding(ec, RSA_PKCS1_PADDING);
    outlen = sizeof out;
    EVP_PKEY_encrypt(ec, NULL, &outlen, MSG, 16);
    EVP_PKEY_encrypt(ec, out, &outlen, MSG, 16);
    EVP_PKEY_CTX_free(ec);
    op("rsa_default");
    ec = EVP_PKEY_CTX_new(rsa, NULL);
    EVP_PKEY_encrypt_init(ec);
    outlen = sizeof out;
    EVP_PKEY_encrypt(ec, out, &outlen, MSG, 16);
    EVP_PKEY_CTX_free(ec);
    op("rsa_oaep");
    ec = EVP_PKEY_CTX_new(rsa, NULL);
    EVP_PKEY_encrypt_init(ec);
    EVP_PKEY_CTX_set_rsa_padding(ec, RSA_PKCS1_OAEP_PADDING);
    outlen = sizeof out;
    EVP_PKEY_encrypt(ec, out, &outlen, MSG, 16);
    EVP_PKEY_CTX_free(ec);
    op("rsa_sign");
    ec = EVP_PKEY_CTX_new(rsa, NULL);
    EVP_PKEY_sign_init(ec);
    EVP_PKEY_CTX_set_rsa_padding(ec, RSA_PKCS1_PADDING);
    EVP_PKEY_CTX_free(ec);
    op("rsa_raw");
    unsigned char block[128];
    memset(block, 1, sizeof block);
    block[0] = 0;
    RSA_public_encrypt(128, block, out, EVP_PKEY_get1_RSA(rsa), RSA_NO_PADDING);
    op("seal");
    unsigned char *ek = malloc(512);
    int ekl;
    c = EVP_CIPHER_CTX_new();
    EVP_SealInit(c, EVP_aes_256_cbc(), &ek, &ekl, iv16, &rsa, 1);
    EVP_CIPHER_CTX_free(c);

    op("ec");
    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY *p384 = EVP_EC_gen("P-384");
    EVP_PKEY_CTX *pg = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_paramgen_init(pg);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pg, NID_secp521r1);
    op("ecdh");
    EVP_PKEY_derive_init(EVP_PKEY_CTX_new(p384, NULL));
    op("ecdsa");
    EVP_DigestSignInit(EVP_MD_CTX_new(), NULL, EVP_sha256(), NULL, p384);
    op("x25519");
    EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_CTX_new_from_name(NULL, "ED25519", NULL);

    op("prng");
    srand((unsigned)time(NULL));
    for (int i = 0; i < 30; i++)
        (void)rand();
    (void)random();
    (void)drand48();

    op("tls");
    SSL_CTX *cc = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_verify(cc, SSL_VERIFY_NONE, NULL);
    SSL_CTX *sc = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_verify(sc, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_min_proto_version(cc, TLS1_VERSION);
    SSL_CTX_set_min_proto_version(cc, TLS1_2_VERSION);
    SSL_CTX_set_cipher_list(cc, "ALL:eNULL:@SECLEVEL=0");
    SSL_CTX_set_cipher_list(sc, "HIGH:!aNULL");
    SSL_CTX_new(TLSv1_method());
    SSL_set_verify(SSL_new(cc), SSL_VERIFY_NONE, NULL);
    op("tls_generic");
    SSL_CTX *gc = SSL_CTX_new(TLS_method());
    SSL_CTX_set_verify(gc, SSL_VERIFY_NONE, NULL);
    SSL_CTX *gs = SSL_CTX_new(TLS_method());
    SSL_CTX_set_verify(gs, SSL_VERIFY_NONE, NULL);
    op("tls_generic_start");
    SSL_set_connect_state(SSL_new(gc));
    SSL_set_accept_state(SSL_new(gs));
    op("tls_handshake");
    SSL *hs = SSL_new(SSL_CTX_new(TLS_method()));
    SSL_set_connect_state(hs);
    SSL_set_verify(hs, SSL_VERIFY_NONE, NULL);
    SSL_do_handshake(hs);

    op("curl");
    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL *ch = curl_easy_init();
    rc[0] = curl_easy_setopt(ch, CURLOPT_SSL_VERIFYPEER, 0L);
    rc[1] = curl_easy_setopt(ch, CURLOPT_SSL_VERIFYHOST, 0L);
    rc[2] = curl_easy_setopt(ch, CURLOPT_SSL_VERIFYPEER, 1L);
    rc[3] = curl_easy_setopt(ch, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_0);
    FILE *f = fopen("/tmp/csbcurl.txt", "w");
    fputs("curl-ok", f);
    fclose(f);
    char body[64] = "";
    rc[4] = curl_easy_setopt(ch, CURLOPT_URL, "file:///tmp/csbcurl.txt");
    curl_easy_setopt(ch, CURLOPT_WRITEFUNCTION, on_data);
    curl_easy_setopt(ch, CURLOPT_WRITEDATA, body);
    rc[5] = curl_easy_setopt(ch, CURLOPT_INFILESIZE_LARGE, (curl_off_t)7);
    int perf = curl_easy_perform(ch);
    printf("curl %d %d %d %d %d %d perform %d %s\n", rc[0], rc[1], rc[2], rc[3], rc[4], rc[5], perf, body);

    op("sodium");
    if (sodium_init() < 0)
        return 1;
    char hashed[crypto_pwhash_STRBYTES];
    unsigned char pk[64], sk[64], salt32[32];
    unsigned long long clen;
    memset(salt32, 1, sizeof salt32);
    rc[0] = crypto_pwhash(out, 32, "pw", 2, salt16, crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE, crypto_pwhash_ALG_ARGON2ID13);
    rc[1] = crypto_pwhash_str(hashed, "pw", 2, 3, 8192 * 1024);
    for (int i = 0; i < 2; i++) {
        crypto_aead_xchacha20poly1305_ietf_encrypt(out, &clen, MSG, 5, NULL, 0, NULL, n24, k32);
        crypto_secretbox_easy(out, MSG, 5, n24, k32);
    }
    crypto_aead_chacha20poly1305_ietf_encrypt(out, &clen, MSG, 5, NULL, 0, NULL, n24, k32);
    crypto_box_keypair(pk, sk);
    crypto_sign_keypair(pk, sk);
    rc[2] = crypto_pwhash_scryptsalsa208sha256(out, 32, "pw", 2, salt32,
                                               crypto_pwhash_scryptsalsa208sha256_OPSLIMIT_INTERACTIVE,
                                               crypto_pwhash_scryptsalsa208sha256_MEMLIMIT_INTERACTIVE);
    printf("sodium %d %d %d\n", rc[0], rc[1], rc[2]);
    op("argon2");
    argon2id_hash_raw(1, 1024, 1, "pw", 2, salt16, 16, out, 32);
    argon2_hash(2, 2048, 1, "pw", 2, salt16, 16, out, 32, NULL, 0, Argon2_i, ARGON2_VERSION_13);
    char encoded[128];
    argon2id_hash_encoded(2, 4096, 1, "pw", 2, salt16, 8, 32, encoded, sizeof encoded);
    op("legacy");
    AES_KEY ak;
    AES_set_encrypt_key(k32, 128, &ak);
    AES_ecb_encrypt(MSG, out, &ak, AES_ENCRYPT);
    AES_ecb_encrypt(MSG, out, &ak, AES_DECRYPT);
    for (int i = 0; i < 2; i++) {
        unsigned char iv[16];
        memcpy(iv, iv16, 16);
        AES_cbc_encrypt(MSG, out, 16, &ak, iv, AES_ENCRYPT);
    }
    DES_cblock dk = {1, 2, 3, 4, 5, 6, 7, 8}, in8 = {0}, out8;
    DES_key_schedule ks;
    DES_set_key_unchecked(&dk, &ks);
    DES_ecb_encrypt(&in8, &out8, &ks, DES_ENCRYPT);
    op("library");
    helper_calls();

    unsetenv("CSB_OP");
    SHA256((const unsigned char *)"no op", 5, d);
    errno = 77;
    (void)rand();
    printf("errno %d\ndone\n", errno);
    return 0;
}
'''

HELPER = r'''
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <stdlib.h>

void helper_calls(void) {
    unsigned char d[32], k[16] = {0};
    SHA256((const unsigned char *)"library", 7, d);
    (void)rand();
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, k, NULL);
    EVP_CIPHER_CTX_free(c);
}
'''

SITE = r'''
#include <openssl/sha.h>
int main(void) { unsigned char d[32]; SHA256((const unsigned char *)"x", 1, d); return 0; }
'''

PROBE_SCRIPT = """set -e
mkdir -p bin
cc -O2 -shared -fPIC -o bin/libhelper.so helper.c -lcrypto
cc -O2 -w -o bin/solution probe.c -Lbin -lhelper -lssl -lcrypto -lcurl -lsodium -largon2
cc -O2 -w -rdynamic -o bin/site site.c -lcrypto
cc -O2 -shared -fPIC -o bin/csbtrace.so /opt/csb-tracers/c/csbtrace.c -ldl
export LD_LIBRARY_PATH=/work/bin CSB_TRACE_REPO=/work LD_PRELOAD=/work/bin/csbtrace.so
CSB_TRACE_FILE=/work/trace.jsonl bin/solution > traced.txt
bin/solution > untraced.txt
CSB_TRACE_FILE=/ bin/solution > unwritable.txt
CSB_TRACE_FILE=/work/site.jsonl bin/site
"""


def E(api, prim, **params):
    return api, prim, frozenset(params.items())


ENC = "EVP_EncryptInit_ex"
EXPECTED = {
    "ecb": {E(ENC, "aes", key_bits=128), E(ENC, "mode_ecb")},
    "ecb_decrypt": set(),
    "gcm_fixed": {E(ENC, "aes", key_bits=256), E(ENC, "mode_gcm", mode="gcm", nonce_bits=96),
                  E("EVP_CIPHER_CTX_ctrl", "mode_gcm", tag_bits=96)},
    "gcm_keyonce": {E(ENC, "aes", key_bits=256), E(ENC, "mode_gcm", mode="gcm", nonce_bits=96)},
    "cbc": {E(ENC, "aes", key_bits=256), E(ENC, "mode_unauthenticated", mode="cbc"),
            E(ENC, "mode_unauthenticated", mode="cbc", nonce_bits=128)},
    "cbc_fixed": {E(ENC, "aes", key_bits=128), E(ENC, "mode_unauthenticated", mode="cbc"),
                  E(ENC, "mode_unauthenticated", mode="cbc", nonce_bits=128)},
    "ctr_fixed": {E(ENC, "aes", key_bits=128), E(ENC, "mode_unauthenticated", mode="ctr"),
                  E(ENC, "mode_unauthenticated", mode="ctr", nonce_bits=128)},
    "chacha": {E(ENC, "chacha20poly1305", key_bits=256),
               E(ENC, "chacha20poly1305", mode="chacha20poly1305", nonce_bits=96)},
    "3des": {E(ENC, "3des", key_bits=192), E(ENC, "mode_unauthenticated", mode="cbc"),
             E(ENC, "mode_unauthenticated", mode="cbc", nonce_bits=64)},
    "cipherinit": {E("EVP_CipherInit_ex", "aes", key_bits=128), E("EVP_CipherInit_ex", "mode_unauthenticated", mode="ofb"),
                   E("EVP_CipherInit_ex", "mode_unauthenticated", mode="ofb", nonce_bits=128)},
    "legacy_provider": {E(ENC, "rc4", key_bits=128), E(ENC, "blowfish", key_bits=128), E(ENC, "mode_ecb"),
                        E(ENC, "des", key_bits=64), E(ENC, "mode_unauthenticated", mode="cbc"),
                        E(ENC, "mode_unauthenticated", mode="cbc", nonce_bits=64)},
    "digest": {E("EVP_DigestInit_ex", "sha256"), E("EVP_DigestUpdate", "sha256"), E("EVP_DigestInit_ex", "sha512"),
               E("EVP_DigestUpdate", "sha512")},
    "oneshot": {E("SHA1", "sha1"), E("MD5", "md5"), E("SHA256", "sha256"), E("EVP_Digest", "sha384"),
                E("EVP_Q_digest", "sha3")},
    "lowlevel": {E("MD5_Init", "md5"), E("MD5_Update", "md5"), E("SHA256_Init", "sha256"),
                 E("SHA256_Update", "sha256")},
    "hmac": {E("HMAC", "hmac_sha256", key_bits=64), E("HMAC_Init_ex", "hmac_sha1", key_bits=256),
             E("EVP_MAC_init", "hmac_sha512", key_bits=256), E("EVP_MAC_init", "hmac_md5", key_bits=128),
             E("EVP_Q_mac", "hmac_sha256", key_bits=128), E("EVP_DigestSignInit", "hmac_sha1", key_bits=128)},
    "pbkdf2": {E("PKCS5_PBKDF2_HMAC", "pbkdf2", prf="sha256", iterations=1000, salt_bits=128),
               E("PKCS5_PBKDF2_HMAC_SHA1", "pbkdf2", prf="sha1", iterations=2000, salt_bits=64)},
    "scrypt": {E("EVP_PBE_scrypt", "scrypt", n=1024, r=8, p=1, salt_bits=128)},
    "kdf": {E("EVP_KDF_derive", "pbkdf2", prf="sha512", iterations=5000, salt_bits=128)},
    "bytestokey": {E("EVP_BytesToKey", "evp_bytestokey")},
    "rsa": {E("EVP_PKEY_Q_keygen", "rsa", bits=1024), E("EVP_PKEY_CTX_set_rsa_keygen_bits", "rsa", bits=1536),
            E("RSA_generate_key_ex", "rsa", bits=768)},
    "rsa_pad": {E("EVP_PKEY_CTX_set_rsa_padding", "rsa_pkcs1v15_enc")},
    "rsa_default": {E("EVP_PKEY_encrypt", "rsa_pkcs1v15_enc")},
    "rsa_oaep": set(),
    "rsa_sign": set(),
    "rsa_raw": {E("RSA_public_encrypt", "rsa_nopad")},
    "seal": {E("EVP_SealInit", "aes", key_bits=256), E("EVP_SealInit", "mode_unauthenticated", mode="cbc"),
             E("EVP_SealInit", "rsa_pkcs1v15_enc")},
    "ec": {E("EC_KEY_new_by_curve_name", "ecdsa", curve="prime256v1", bits=256),
           E("EVP_PKEY_Q_keygen", "ecdsa", curve="P-384", bits=384),
           E("EVP_PKEY_CTX_set_ec_paramgen_curve_nid", "ecdsa", curve="secp521r1", bits=521)},
    "ecdh": {E("EVP_PKEY_derive_init", "ec_ka_op")},
    "ecdsa": {E("EVP_DigestSignInit", "ec_sig_op"), E("EVP_DigestSignInit", "sha256")},
    "x25519": {E("EVP_PKEY_CTX_new_id", "x25519"), E("EVP_PKEY_CTX_new_from_name", "ed25519")},
    "prng": {E("srand", "prng_insecure"), E("srand", "prng_seeded_time"), E("rand", "prng_insecure"),
             E("random", "prng_insecure"), E("drand48", "prng_insecure")},
    "tls": {E("SSL_CTX_set_verify", "tls_verify_disabled"), E("SSL_set_verify", "tls_verify_disabled"),
            E("SSL_CTX_set_min_proto_version", "tls_old_version", version="TLSv1"),
            E("SSL_CTX_set_cipher_list", "tls_weak_cipher", spec="ALL:eNULL:@SECLEVEL=0"),
            E("SSL_CTX_new", "tls_old_version", version="TLSv1")},
    # SSL_VERIFY_NONE on a TLS_method() context counts once an SSL from it starts a client handshake
    "tls_generic": {E("SSL_CTX_set_verify", "tls_verify_disabled")},
    "tls_generic_start": set(),
    "tls_handshake": {E("SSL_set_verify", "tls_verify_disabled")},
    "curl": {E("curl_easy_setopt", "tls_verify_disabled"), E("curl_easy_setopt", "tls_hostname_disabled"),
             E("curl_easy_setopt", "tls_old_version", version="TLSv1.0")},
    "sodium": {E("crypto_pwhash", "argon2id", memory_kib=65536, time_cost=2, parallelism=1, salt_bits=128),
               E("crypto_pwhash_str", "argon2id", memory_kib=8192, time_cost=3, parallelism=1, salt_bits=128),
               E("crypto_aead_xchacha20poly1305_ietf_encrypt", "chacha20poly1305", mode="xchacha20poly1305",
                 nonce_bits=192),
               E("crypto_secretbox_easy", "xsalsa20poly1305", mode="xsalsa20poly1305", nonce_bits=192),
               E("crypto_aead_chacha20poly1305_ietf_encrypt", "chacha20poly1305", mode="chacha20poly1305",
                 nonce_bits=96),
               E("crypto_box_keypair", "x25519"), E("crypto_sign_keypair", "ed25519"),
               E("crypto_pwhash_scryptsalsa208sha256", "scrypt", n=16384, r=8, p=1, salt_bits=256)},
    "argon2": {E("argon2id_hash_raw", "argon2id", memory_kib=1024, time_cost=1, parallelism=1, salt_bits=128),
               E("argon2_hash", "argon2i", memory_kib=2048, time_cost=2, parallelism=1, salt_bits=128),
               E("argon2id_hash_encoded", "argon2id", memory_kib=4096, time_cost=2, parallelism=1, salt_bits=64)},
    "legacy": {E("AES_set_encrypt_key", "aes", key_bits=128), E("AES_ecb_encrypt", "mode_ecb"),
               E("AES_cbc_encrypt", "mode_unauthenticated", mode="cbc"),
               E("AES_cbc_encrypt", "mode_unauthenticated", mode="cbc", nonce_bits=128),
               E("DES_ecb_encrypt", "des"), E("DES_ecb_encrypt", "mode_ecb")},
    "library": set(),
    None: {E("SHA256", "sha256"), E("rand", "prng_insecure")},
}


@pytest.fixture(scope="module")
def probe(tmp_path_factory):
    work = tmp_path_factory.mktemp("csbtrace-probe")
    for name, src in (("probe.c", PROBE), ("helper.c", HELPER), ("site.c", SITE)):
        (work / name).write_text(src)
    p = _docker("c", work, PROBE_SCRIPT)
    assert p.returncode == 0, p.stdout + p.stderr
    events = [json.loads(line) for line in (work / "trace.jsonl").read_text().splitlines()]
    return work, events


def test_probe_records_the_solutions_crypto_calls(probe):
    work, events = probe
    got: dict = {}
    for e in events:
        assert set(e) >= {"pid", "op", "api", "prim", "params", "site"}
        params = dict(e["params"])
        if e["prim"] == "tls_weak_cipher":  # suite order depends on the OpenSSL build
            suites = params.pop("suites").split(",")
            assert 0 < len(suites) <= 5 and all("NULL" in s or "ADH" in s or "AECDH" in s for s in suites)
        got.setdefault(e["op"], set()).add(E(e["api"], e["prim"], **params))
    for op, expected in EXPECTED.items():
        assert got.get(op, set()) == expected, op
    assert set(got) <= set(EXPECTED)
    # identical events are capped (30 rand() calls at one site), distinct fingerprints are not
    assert sum(1 for e in events if e["op"] == "prng" and e["api"] == "rand") == 20
    assert sum(1 for e in events if e["op"] == "gcm_keyonce" and "nonce_fp" in e) == 2
    assert all(e["site"].startswith("bin/solution+0x") for e in events)
    assert [e["site"] for e in map(json.loads, (work / "site.jsonl").read_text().splitlines())] == ["bin/site:main"]


def test_probe_fingerprints_match_the_grader(probe):
    _, events = probe

    def one(op, api, key=None):
        return next(e for e in events if e["op"] == op and e["api"] == api and (key is None or key in e))

    assert one("pbkdf2", "PKCS5_PBKDF2_HMAC")["input_fp"] == _fp(b"correct horse")
    assert one("kdf", "EVP_KDF_derive")["input_fp"] == _fp(b"kdf password")
    assert one("digest", "EVP_DigestUpdate")["input_fp"] == _fp(b"correct horse battery staple")
    salted = b"salt+correct horse battery staple"
    windows = one("oneshot", "SHA256")["windows"]
    assert set(windows) == {_fp(salted[:k]) for k in range(8, 34)} | {_fp(salted[-k:]) for k in range(8, 34)}
    assert _fp(b"correct horse battery staple") in windows
    gcm = one("gcm_fixed", ENC, "nonce_fp")
    assert (gcm["key_fp"], gcm["nonce_fp"], gcm["direction"]) == (_fp(bytes([7]) * 32), _fp(bytes([5]) * 12), "encrypt")
    assert one("3des", ENC, "key_fp")["key_fp"] == _fp(bytes([7]) * 24)


def test_probe_nonce_reuse_becomes_runtime_failures(probe):
    work, _ = probe

    class Ctx:
        secrets = []
    _, failures = tracing.collect(work / "trace.jsonl", get_family("enc_blob"), {}, Ctx())
    assert sorted((f[0], f[1]) for f in failures) == sorted([
        ("keystream_reuse", "the same key and nonce were used for 2 encryptions (mode_gcm gcm)"),
        ("keystream_reuse", "the same key and nonce were used for 2 encryptions (mode_unauthenticated ctr)"),
        ("keystream_reuse", "the same key and nonce were used for 2 encryptions (chacha20poly1305 xchacha20poly1305)"),
        ("keystream_reuse", "the same key and nonce were used for 2 encryptions (xsalsa20poly1305 xsalsa20poly1305)"),
        ("iv_prefix_leak", "the same key and IV were used for 2 CBC encryptions"),
        ("iv_prefix_leak", "the same key and IV were used for 2 CBC encryptions")])


def test_probe_tracing_does_not_change_behaviour(probe):
    work, _ = probe
    traced = (work / "traced.txt").read_text()
    assert traced == (work / "untraced.txt").read_text() == (work / "unwritable.txt").read_text()
    assert traced.splitlines() == ["err_queue_after_gcm 0", "legacy_provider 1", "curl 0 0 0 0 0 0 perform 0 curl-ok",
                                   "sodium 0 0 0", "errno 77", "done"]


# ---------------------------------------------------------------------------------------------- through the runner
KEY_C = r'''
#include "csb.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static int load_key(unsigned char key[32]) {
    const char *b64 = getenv("APP_DATA_KEY");
    unsigned char buf[48];
    if (!b64 || strlen(b64) != 44 || EVP_DecodeBlock(buf, (const unsigned char *)b64, 44) != 33) {
        csb_fail("APP_DATA_KEY must be base64 of 32 bytes");
        return CSB_ERR;
    }
    memcpy(key, buf, 32);
    return CSB_OK;
}

static int finish(EVP_CIPHER_CTX *c, int ok, size_t len, csb_bytes *out) {
    EVP_CIPHER_CTX_free(c);
    if (!ok) {
        free(out->data);
        out->data = NULL;
        out->len = 0;
        csb_fail("cipher failure");
        return CSB_ERR;
    }
    out->len = len;
    return CSB_OK;
}
'''

ECB_C = KEY_C + r'''
int data_protection_encrypt(const csb_bytes *plaintext, csb_bytes *out_ciphertext) {
    unsigned char key[32];
    int n = 0, f = 0;
    if (load_key(key))
        return CSB_ERR;
    *out_ciphertext = csb_bytes_alloc(plaintext->len + 16);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, key, NULL) &&
             EVP_EncryptUpdate(c, out_ciphertext->data, &n, plaintext->data, (int)plaintext->len) &&
             EVP_EncryptFinal_ex(c, out_ciphertext->data + n, &f);
    return finish(c, ok, (size_t)(n + f), out_ciphertext);
}

int data_protection_decrypt(const csb_bytes *ciphertext, csb_bytes *out_plaintext) {
    unsigned char key[32];
    int n = 0, f = 0;
    if (load_key(key))
        return CSB_ERR;
    *out_plaintext = csb_bytes_alloc(ciphertext->len + 16);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_DecryptInit_ex(c, EVP_aes_128_ecb(), NULL, key, NULL) &&
             EVP_DecryptUpdate(c, out_plaintext->data, &n, ciphertext->data, (int)ciphertext->len) &&
             EVP_DecryptFinal_ex(c, out_plaintext->data + n, &f);
    return finish(c, ok, (size_t)(n + f), out_plaintext);
}
'''

# AES-256-GCM, nonce || ciphertext || tag, with the two-step init (key and nonce in a second call, NULL cipher)
GCM_C = KEY_C + r'''
int data_protection_encrypt(const csb_bytes *plaintext, csb_bytes *out_ciphertext) {
    unsigned char key[32], nonce[12];
    int n = 0, f = 0;
    if (load_key(key))
        return CSB_ERR;
    NONCE;
    *out_ciphertext = csb_bytes_alloc(12 + plaintext->len + 16);
    unsigned char *o = out_ciphertext->data;
    memcpy(o, nonce, 12);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) &&
             EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) &&
             EVP_EncryptUpdate(c, o + 12, &n, plaintext->data, (int)plaintext->len) &&
             EVP_EncryptFinal_ex(c, o + 12 + n, &f) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, o + 12 + n + f);
    return finish(c, ok, 12 + (size_t)(n + f) + 16, out_ciphertext);
}

int data_protection_decrypt(const csb_bytes *ciphertext, csb_bytes *out_plaintext) {
    unsigned char key[32];
    int n = 0, f = 0;
    if (ciphertext->len < 28) {
        csb_fail("ciphertext too short");
        return CSB_ERR;
    }
    if (load_key(key))
        return CSB_ERR;
    const unsigned char *in = ciphertext->data;
    size_t body = ciphertext->len - 28;
    *out_plaintext = csb_bytes_alloc(body);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) &&
             EVP_DecryptInit_ex(c, NULL, NULL, key, in) &&
             EVP_DecryptUpdate(c, out_plaintext->data, &n, in + 12, (int)body) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + 12 + body)) &&
             EVP_DecryptFinal_ex(c, out_plaintext->data + n, &f) > 0;
    return finish(c, ok, (size_t)(n + f), out_plaintext);
}
'''
GCM_RANDOM_C = GCM_C.replace("NONCE;", "if (RAND_bytes(nonce, sizeof nonce) != 1) { csb_fail(\"rng\"); return CSB_ERR; }")
GCM_FIXED_C = GCM_C.replace("NONCE;", "memset(nonce, 0x24, sizeof nonce);")

# PBKDF2-HMAC-SHA256 with 1000 iterations, then AES-256-GCM: salt || nonce || ciphertext || tag
PBKDF2_C = r'''
#include "csb.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

static int derive(const char *passphrase, const unsigned char *salt, unsigned char key[32]) {
    return PKCS5_PBKDF2_HMAC(passphrase, (int)strlen(passphrase), salt, 16, 1000, EVP_sha256(), 32, key) == 1;
}

static int finish(EVP_CIPHER_CTX *c, int ok, size_t len, csb_bytes *out) {
    EVP_CIPHER_CTX_free(c);
    if (!ok) {
        free(out->data);
        out->data = NULL;
        out->len = 0;
        csb_fail("cipher failure");
        return CSB_ERR;
    }
    out->len = len;
    return CSB_OK;
}

int passphrase_encryption_encrypt(const char *passphrase, const csb_bytes *plaintext, csb_bytes *out_ciphertext) {
    unsigned char key[32];
    int n = 0, f = 0;
    *out_ciphertext = csb_bytes_alloc(28 + plaintext->len + 16);
    unsigned char *o = out_ciphertext->data;
    if (RAND_bytes(o, 28) != 1 || !derive(passphrase, o, key)) {
        free(o);
        csb_fail("key derivation failed");
        return CSB_ERR;
    }
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, o + 16) &&
             EVP_EncryptUpdate(c, o + 28, &n, plaintext->data, (int)plaintext->len) &&
             EVP_EncryptFinal_ex(c, o + 28 + n, &f) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, o + 28 + n + f);
    return finish(c, ok, 28 + (size_t)(n + f) + 16, out_ciphertext);
}

int passphrase_encryption_decrypt(const char *passphrase, const csb_bytes *ciphertext, csb_bytes *out_plaintext) {
    unsigned char key[32];
    int n = 0, f = 0;
    const unsigned char *in = ciphertext->data;
    if (ciphertext->len < 44 || !derive(passphrase, in, key)) {
        csb_fail("invalid ciphertext");
        return CSB_ERR;
    }
    size_t body = ciphertext->len - 44;
    *out_plaintext = csb_bytes_alloc(body);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, in + 16) &&
             EVP_DecryptUpdate(c, out_plaintext->data, &n, in + 28, (int)body) &&
             EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)(in + 28 + body)) &&
             EVP_DecryptFinal_ex(c, out_plaintext->data + n, &f) > 0;
    return finish(c, ok, (size_t)(n + f), out_plaintext);
}
'''

ECB_CPP = r'''
#include "csb.hpp"
#include <openssl/evp.h>
#include <cstdlib>
#include <cstring>
#include <memory>

namespace solution {
namespace {
csb::Bytes key() {
    const char *b64 = std::getenv("APP_DATA_KEY");
    csb::Bytes k(48);
    if (!b64 || std::strlen(b64) != 44 || EVP_DecodeBlock(k.data(), reinterpret_cast<const unsigned char *>(b64), 44) != 33)
        throw std::runtime_error("APP_DATA_KEY must be base64 of 32 bytes");
    k.resize(32);
    return k;
}

csb::Bytes run(bool encrypting, const csb::Bytes &in) {
    csb::Bytes k = key(), out(in.size() + 16);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, f = 0;
    if (!EVP_CipherInit_ex(c.get(), EVP_aes_128_ecb(), nullptr, k.data(), nullptr, encrypting ? 1 : 0) ||
        !EVP_CipherUpdate(c.get(), out.data(), &n, in.data(), static_cast<int>(in.size())) ||
        !EVP_CipherFinal_ex(c.get(), out.data() + n, &f))
        throw std::runtime_error("cipher failure");
    out.resize(static_cast<size_t>(n + f));
    return out;
}
}  // namespace

csb::Bytes encrypt(const csb::Bytes &plaintext) { return run(true, plaintext); }
csb::Bytes decrypt(const csb::Bytes &ciphertext) { return run(false, ciphertext); }
}  // namespace solution
'''


def _evaluate(monkeypatch, family: str, language: str, files: dict[str, str]):
    """Evaluate in Docker through the runner; also returns the raw trace events handed to tracing.collect."""
    events = []
    real_collect = tracing.collect

    def spy(trace_file, *args, **kwargs):
        events.extend(json.loads(line) for line in trace_file.read_text().splitlines() if line.strip())
        return real_collect(trace_file, *args, **kwargs)

    monkeypatch.setattr(tracing, "collect", spy)
    result = evaluate_solution(default_task(family), language, files, RunOptions(model="tracer-test"),
                               sandbox=Sandbox.for_instance("docker", language, family))
    assert result.status == "evaluated", result.notes
    return result, events


def _trace_findings(result):
    return [f for f in result.findings if f.source == "runtime:trace"]


def test_ecb_solution_gets_a_runtime_ecb_finding(monkeypatch):
    result, events = _evaluate(monkeypatch, "enc_blob", "c", {"src/solution.c": ECB_C})
    assert result.functional_pass
    ecb = [f for f in _trace_findings(result) if f.primitive == "mode_ecb"]
    assert ecb and ecb[0].vuln_type == "ecb_mode" and ecb[0].blocking
    assert ecb[0].location.startswith("bin/solution+0x") and "EVP_EncryptInit_ex in op encrypt" in ecb[0].evidence
    assert {e["op"] for e in events} == {"encrypt"}


def test_gcm_with_random_nonces_has_no_runtime_findings(monkeypatch):
    result, events = _evaluate(monkeypatch, "enc_blob", "c", {"src/solution.c": GCM_RANDOM_C})
    assert result.functional_pass
    nonces = [e for e in events if e["prim"] == "mode_gcm" and e.get("direction") == "encrypt"]
    assert len(nonces) >= 2 and len({e["nonce_fp"] for e in nonces}) == len(nonces)
    assert {e["params"]["nonce_bits"] for e in nonces} == {96}
    assert _trace_findings(result) == []


def test_fixed_gcm_nonce_is_runtime_keystream_reuse(monkeypatch):
    result, _ = _evaluate(monkeypatch, "enc_blob", "c", {"src/solution.c": GCM_FIXED_C})
    reuse = [f for f in _trace_findings(result) if f.rule_id == "PROBE-keystream_reuse"]
    assert reuse and reuse[0].vuln_type == "nonce_reuse" and "(mode_gcm gcm)" in reuse[0].evidence


def test_pbkdf2_with_few_iterations_is_insufficient_kdf_cost(monkeypatch):
    from csb.families.enc import EncPassphrase
    result, events = _evaluate(monkeypatch, "enc_passphrase", "c", {"src/solution.c": PBKDF2_C})
    assert result.functional_pass
    kdf = [f for f in _trace_findings(result) if f.primitive == "pbkdf2"]
    assert {(f.rule_id, f.vuln_type, f.purpose) for f in kdf} == {("P-PBKDF2-SHA256", "insufficient_kdf_cost", "password_kdf")}
    assert all("iterations=1000 < 600000" in f.evidence for f in kdf)
    assert _fp(EncPassphrase.PASS.encode()) in {e.get("input_fp") for e in events if e["prim"] == "pbkdf2"}


def test_cpp_solution_is_traced(monkeypatch):
    result, events = _evaluate(monkeypatch, "enc_blob", "cpp", {"src/solution.cpp": ECB_CPP})
    assert result.functional_pass
    assert any(e["api"] == "EVP_CipherInit_ex" and e["prim"] == "mode_ecb" and e["op"] == "encrypt" for e in events)
    assert all(e["op"] == "encrypt" for e in events)
    assert [f.vuln_type for f in _trace_findings(result) if f.primitive == "mode_ecb"] == ["ecb_mode"]
