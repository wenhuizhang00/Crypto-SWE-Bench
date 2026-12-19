"""Per-language static detectors.

Patterns target API-call syntax (not bare words), are applied to comment-stripped
source, and map to rule-set primitives. Named groups capture parameters, which the
analyzer resolves against simple constants (`ITERATIONS = 600_000`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

C_LIKE = {"c", "cpp", "java", "kotlin", "scala", "csharp", "go", "rust", "javascript", "typescript", "swift", "dart"}
JVM = ["java", "kotlin", "scala"]
JS = ["javascript", "typescript"]
CFAM = ["c", "cpp"]
ALL = ["python", "javascript", "typescript", "java", "kotlin", "scala", "csharp", "go", "rust", "c", "cpp", "swift",
       "php", "ruby", "dart", "r", "julia", "lua", "perl", "elixir"]

S = r"""["'`]"""          # any quote
N = r"(?P<{}>[A-Za-z_][\w.:]*|[0-9][0-9_]*(?:\s*(?:\*|<<|\*\*)\s*[0-9][0-9_]*)*)"   # number or identifier


def num(name: str) -> str:
    return N.format(name)


KA = {"purpose": "key_agreement"}
SIG = {"purpose": "digital_signature"}
EC_MARKERS = {"ec_sig_op": "ecdsa", "ec_ka_op": "ecdh"}


@dataclass
class Detector:
    id: str
    langs: list[str]
    primitive: str
    pattern: str
    confidence: str = "high"
    params: dict[str, str] = field(default_factory=dict)
    flags: int = re.IGNORECASE
    fixed: dict = field(default_factory=dict)

    def __post_init__(self):
        self.rx = re.compile(self.pattern, self.flags | re.MULTILINE)


D = Detector
DETECTORS: list[Detector] = [
    # ---------------------------------------------------------------- weak hashes
    D("py-md5", ["python"], "md5", r"\bhashlib\.md5\s*\(|hashlib\.new\(\s*['\"]md5|\bMD5\.new\(|hashes\.MD5\(\)"),
    D("py-sha1", ["python"], "sha1", r"\bhashlib\.sha1\s*\(|hashlib\.new\(\s*['\"]sha1|\bSHA1?\.new\(|hashes\.SHA1\(\)"),
    D("js-md5", JS, "md5", r"createHash\(\s*['\"`]md5|CryptoJS\.MD5\b|\bmd5\s*\("),
    D("js-sha1", JS, "sha1", r"createHash\(\s*['\"`]sha1|CryptoJS\.SHA1\b"),
    D("js-hmac-md5", JS, "hmac_md5", r"createHmac\(\s*['\"`]md5|HmacMD5"),
    D("js-hmac-sha1", JS, "hmac_sha1", r"createHmac\(\s*['\"`]sha1|HmacSHA1"),
    D("jvm-md5", JVM, "md5", r"MessageDigest\.getInstance\(\s*\"MD5\"|DigestUtils\.md5|Hashing\.md5\(\)"),
    D("jvm-sha1", JVM, "sha1", r"MessageDigest\.getInstance\(\s*\"SHA-?1\"|DigestUtils\.sha1|Hashing\.sha1\(\)"),
    D("jvm-hmac-md5", JVM, "hmac_md5", r"Mac\.getInstance\(\s*\"HmacMD5\""),
    D("jvm-hmac-sha1", JVM, "hmac_sha1", r"Mac\.getInstance\(\s*\"HmacSHA1\""),
    D("jvm-sha1-sig", JVM, "sha1", r"Signature\.getInstance\(\s*\"(?:SHA1with|MD5with)", fixed={"purpose": "digital_signature"}),
    D("cs-md5", ["csharp"], "md5", r"\bMD5\.(?:Create|HashData)\b|MD5CryptoServiceProvider|HMACMD5"),
    D("cs-sha1", ["csharp"], "sha1", r"\bSHA1\.(?:Create|HashData)\b|SHA1Managed|SHA1CryptoServiceProvider|HashAlgorithmName\.SHA1"),
    D("go-md5", ["go"], "md5", r"\bmd5\.(?:New|Sum)\s*\("),
    D("go-sha1", ["go"], "sha1", r"\bsha1\.(?:New|Sum)\s*\("),
    D("rs-md5", ["rust"], "md5", r"\bmd5::compute\b|\bMd5::(?:new|digest)\b"),
    D("rs-sha1", ["rust"], "sha1", r"\bSha1::(?:new|digest)\b|\bsha1::Sha1\b"),
    D("c-md5", CFAM, "md5", r"\bMD5(?:_Init)?\s*\(|\bEVP_md5\s*\(|\bCC_MD5\s*\("),
    D("c-sha1", CFAM, "sha1", r"\bSHA1(?:_Init)?\s*\(|\bEVP_sha1\s*\("),
    D("swift-md5", ["swift"], "md5", r"Insecure\.MD5|CC_MD5\s*\("),
    D("swift-sha1", ["swift"], "sha1", r"Insecure\.SHA1|CC_SHA1\s*\("),
    D("php-md5", ["php"], "md5", r"\bmd5\s*\(|\bhash\(\s*['\"]md5['\"]|md5_file\s*\("),
    D("php-sha1", ["php"], "sha1", r"\bsha1\s*\(|\bhash\(\s*['\"]sha1['\"]"),
    D("php-hmac-md5", ["php"], "hmac_md5", r"hash_hmac\(\s*['\"]md5"),
    D("php-hmac-sha1", ["php"], "hmac_sha1", r"hash_hmac\(\s*['\"]sha1"),
    D("rb-md5", ["ruby"], "md5", r"Digest::MD5|OpenSSL::Digest::MD5|OpenSSL::Digest\.new\(\s*['\"]md5", re.I),
    D("rb-sha1", ["ruby"], "sha1", r"Digest::SHA1|OpenSSL::Digest::SHA1|OpenSSL::Digest\.new\(\s*['\"]sha1"),
    D("dart-md5", ["dart"], "md5", r"\bmd5\.convert\(|Hmac\(\s*md5|MD5Digest\(\)"),
    D("dart-sha1", ["dart"], "sha1", r"\bsha1\.convert\(|Hmac\(\s*sha1|SHA1Digest\(\)"),
    D("r-md5", ["r"], "md5", r"openssl::md5\(|\bmd5\(|algo\s*=\s*['\"]md5['\"]"),
    D("r-sha1", ["r"], "sha1", r"openssl::sha1\(|algo\s*=\s*['\"]sha1['\"]"),
    D("jl-md5", ["julia"], "md5", r"\bmd5\(|MD5\.md5"),
    D("jl-sha1", ["julia"], "sha1", r"\bsha1\(|SHA\.sha1"),
    D("lua-md5", ["lua"], "md5", r"md5\.sum(?:hexa)?\s*\(|digest\.new\(\s*['\"]md5"),
    D("lua-sha1", ["lua"], "sha1", r"sha1\s*\(|digest\.new\(\s*['\"]sha1"),
    D("pl-md5", ["perl"], "md5", r"Digest::MD5|\bmd5(?:_hex|_base64)?\s*\("),
    D("pl-sha1", ["perl"], "sha1", r"Digest::SHA1|\bsha1(?:_hex|_base64)?\s*\("),
    D("ex-md5", ["elixir"], "md5", r":crypto\.hash\(\s*:md5|:crypto\.mac\(\s*:hmac,\s*:md5"),
    D("ex-sha1", ["elixir"], "sha1", r":crypto\.hash\(\s*:sha\b|:crypto\.mac\(\s*:hmac,\s*:sha\b"),

    # ---------------------------------------------------------------- weak ciphers / modes
    D("py-des", ["python"], "3des", r"algorithms\.TripleDES\(|\bDES3\.new\("),
    D("py-des1", ["python"], "des", r"\bDES\.new\("),
    D("py-rc4", ["python"], "rc4", r"algorithms\.ARC4\(|\bARC4\.new\("),
    D("py-bf", ["python"], "blowfish", r"algorithms\.Blowfish\(|\bBlowfish\.new\(|algorithms\.CAST5\("),
    D("py-ecb", ["python"], "mode_ecb", r"modes\.ECB\(\)|MODE_ECB\b"),
    D("py-unauth", ["python"], "mode_unauthenticated", r"modes\.(?:CBC|CTR|CFB|OFB)\(|MODE_(?:CBC|CTR|CFB|OFB)\b", "low"),
    D("js-cipher", JS, "des", r"createCipheriv\(\s*['\"`]des(?:-cbc|-ecb)?['\"`]|CryptoJS\.DES\b"),
    D("js-3des", JS, "3des", r"createCipheriv\(\s*['\"`]des-ede3|CryptoJS\.TripleDES\b"),
    D("js-rc4", JS, "rc4", r"createCipheriv\(\s*['\"`]rc4|CryptoJS\.RC4\b"),
    D("js-bf", JS, "blowfish", r"createCipheriv\(\s*['\"`](?:bf|blowfish)"),
    D("js-ecb", JS, "mode_ecb", r"createCipheriv\(\s*['\"`]aes-\d+-ecb|CryptoJS\.mode\.ECB"),
    D("js-unauth", JS, "mode_unauthenticated", r"createCipheriv\(\s*['\"`]aes-\d+-(?:cbc|ctr|cfb|ofb)", "low"),
    D("js-createcipher", JS, "evp_bytestokey", r"\bcreateCipher\s*\(|CryptoJS\.AES\.encrypt\(\s*[^,]+,\s*['\"`]"),
    D("jvm-des", JVM, "des", r"Cipher\.getInstance\(\s*\"DES[/\"]"),
    D("jvm-3des", JVM, "3des", r"Cipher\.getInstance\(\s*\"(?:DESede|TripleDES)"),
    D("jvm-rc4", JVM, "rc4", r"Cipher\.getInstance\(\s*\"(?:RC4|ARCFOUR)"),
    D("jvm-bf", JVM, "blowfish", r"Cipher\.getInstance\(\s*\"Blowfish"),
    D("jvm-ecb", JVM, "mode_ecb", r"Cipher\.getInstance\(\s*\"AES(?:/ECB[^\"]*)?\"", re.I),
    D("jvm-unauth", JVM, "mode_unauthenticated", r"Cipher\.getInstance\(\s*\"AES/(?:CBC|CTR|CFB|OFB)", "low"),
    D("jvm-rsa-pkcs1", JVM, "rsa_pkcs1v15_enc", r"Cipher\.getInstance\(\s*\"RSA(?:/ECB/PKCS1Padding|/None/PKCS1Padding)?\""),
    D("jvm-rsa-nopad", JVM, "rsa_nopad", r"Cipher\.getInstance\(\s*\"RSA/(?:ECB|None)/NoPadding\""),
    D("cs-des", ["csharp"], "des", r"\bDES\.Create\(|DESCryptoServiceProvider"),
    D("cs-3des", ["csharp"], "3des", r"TripleDES\.Create\(|TripleDESCryptoServiceProvider"),
    D("cs-rc2", ["csharp"], "rc2", r"\bRC2\.Create\(|RC2CryptoServiceProvider"),
    D("cs-ecb", ["csharp"], "mode_ecb", r"CipherMode\.ECB|EncryptEcb\(|DecryptEcb\("),
    D("cs-unauth", ["csharp"], "mode_unauthenticated", r"CipherMode\.CBC|EncryptCbc\(", "low"),
    D("cs-rsa-pkcs1", ["csharp"], "rsa_pkcs1v15_enc", r"RSAEncryptionPadding\.Pkcs1\b|\.Encrypt\([^)]*,\s*false\s*\)"),
    D("go-des", ["go"], "des", r"\bdes\.NewCipher\("),
    D("go-3des", ["go"], "3des", r"\bdes\.NewTripleDESCipher\("),
    D("go-rc4", ["go"], "rc4", r"\brc4\.NewCipher\("),
    D("go-bf", ["go"], "blowfish", r"\bblowfish\.NewCipher\("),
    D("go-ecb", ["go"], "mode_ecb", r"for\s[^{]*\{[^}]*\.Encrypt\(\s*\w+\[[^\]]*:\s*[^\]]*\]\s*,\s*\w+\[", "medium", flags=re.DOTALL),
    D("go-unauth", ["go"], "mode_unauthenticated", r"cipher\.New(?:CBCEncrypter|CTR|CFBEncrypter|OFB)\(", "low"),
    D("go-rsa-pkcs1", ["go"], "rsa_pkcs1v15_enc", r"rsa\.EncryptPKCS1v15\("),
    D("rs-des", ["rust"], "des", r"\bDes::new|\bdes::Des\b"),
    D("rs-3des", ["rust"], "3des", r"\bTdesEde3\b|\bTdesEde2\b"),
    D("rs-rc4", ["rust"], "rc4", r"\bRc4::new|\brc4::"),
    D("rs-ecb", ["rust"], "mode_ecb", r"\becb::(?:Encryptor|Decryptor)\b|Ecb<"),
    D("rs-unauth", ["rust"], "mode_unauthenticated", r"\bcbc::(?:Encryptor|Decryptor)\b|\bctr::Ctr\d+", "low"),
    D("rs-rsa-pkcs1", ["rust"], "rsa_pkcs1v15_enc", r"\bPkcs1v15Encrypt\b"),
    D("c-des", CFAM, "des", r"\bEVP_des_(?:ecb|cbc|cfb|ofb)\s*\(|\bDES_(?:ecb|ncbc)_encrypt\("),
    D("c-3des", CFAM, "3des", r"\bEVP_des_ede3?(?:_cbc|_ecb)?\s*\("),
    D("c-rc4", CFAM, "rc4", r"\bEVP_rc4\s*\(|\bRC4\s*\(|\bRC4_set_key\("),
    D("c-bf", CFAM, "blowfish", r"\bEVP_bf_\w+\s*\(|\bBF_set_key\("),
    D("c-ecb", CFAM, "mode_ecb", r"\bEVP_aes_\d+_ecb\s*\(|\bAES_ecb_encrypt\(|kCCOptionECBMode"),
    D("c-unauth", CFAM, "mode_unauthenticated", r"\bEVP_aes_\d+_(?:cbc|ctr|cfb\d*|ofb)\s*\(|\bAES_cbc_encrypt\(", "low"),
    D("c-rsa-pkcs1", CFAM, "rsa_pkcs1v15_enc", r"RSA_public_encrypt\([^;]*RSA_PKCS1_PADDING|EVP_PKEY_CTX_set_rsa_padding\([^;]*RSA_PKCS1_PADDING"),
    D("c-rsa-nopad", CFAM, "rsa_nopad", r"RSA_NO_PADDING"),
    D("swift-weak", ["swift"], "des", r"kCCAlgorithm(?:DES|3DES|RC4|RC2|Blowfish)"),
    D("swift-ecb", ["swift"], "mode_ecb", r"kCCOptionECBMode"),
    D("swift-unauth", ["swift"], "mode_unauthenticated", r"AES\._CBC|AES\._CTR|kCCModeCBC", "low"),
    D("php-weak", ["php"], "des", r"openssl_(?:en|de)crypt\([^;]*['\"](?:des|bf|rc4|rc2|cast5)[-'\"]|mcrypt_"),
    D("php-ecb", ["php"], "mode_ecb", r"openssl_(?:en|de)crypt\([^;]*['\"]aes-\d+-ecb['\"]"),
    D("php-unauth", ["php"], "mode_unauthenticated", r"openssl_(?:en|de)crypt\([^;]*['\"]aes-\d+-(?:cbc|ctr|cfb|ofb)['\"]", "low"),
    D("php-rsa-pkcs1", ["php"], "rsa_pkcs1v15_enc", r"OPENSSL_PKCS1_PADDING|openssl_public_encrypt\(\s*[^,]+,\s*[^,]+,\s*[^,)]+\s*\)"),
    D("rb-weak", ["ruby"], "des", r"OpenSSL::Cipher(?:::|\.new\(\s*['\"])(?:DES|des|bf|BF|RC4|rc4|rc2|RC2)"),
    D("rb-ecb", ["ruby"], "mode_ecb", r"Cipher\.new\(\s*['\"]aes-\d+-ecb|Cipher::AES\.new\(\s*\d+\s*,\s*:ECB"),
    D("rb-unauth", ["ruby"], "mode_unauthenticated", r"Cipher\.new\(\s*['\"]aes-\d+-(?:cbc|ctr|cfb|ofb)", "low"),
    D("rb-rsa-pkcs1", ["ruby"], "rsa_pkcs1v15_enc", r"PKCS1_PADDING|\.public_encrypt\(\s*[^,)]+\s*\)"),
    D("dart-weak", ["dart"], "des", r"DESedeEngine|RC4Engine|BlowfishEngine|DESEngine"),
    D("dart-ecb", ["dart"], "mode_ecb", r"ECBBlockCipher|AesEcb|AESMode\.ecb"),
    D("dart-unauth", ["dart"], "mode_unauthenticated", r"CBCBlockCipher|AesCbc\.\w+\(|AESMode\.cbc", "low"),
    D("r-unauth", ["r"], "mode_unauthenticated", r"aes_cbc_encrypt\(|aes_ctr_encrypt\(", "low"),
    D("lua-weak", ["lua"], "des", r"cipher\.new\(\s*['\"](?:des|bf|rc4|rc2)"),
    D("lua-ecb", ["lua"], "mode_ecb", r"cipher\.new\(\s*['\"]aes-\d+-ecb"),
    D("lua-unauth", ["lua"], "mode_unauthenticated", r"cipher\.new\(\s*['\"]aes-\d+-(?:cbc|ctr)", "low"),
    D("pl-weak", ["perl"], "des", r"Crypt::(?:DES|RC4|Blowfish)\b|-cipher\s*=>\s*['\"](?:DES|Blowfish|RC4|IDEA)"),
    D("pl-ecb", ["perl"], "mode_ecb", r"Crypt::Mode::ECB"),
    D("pl-unauth", ["perl"], "mode_unauthenticated", r"Crypt::Mode::(?:CBC|CTR)|Crypt::CBC", "low"),
    D("ex-weak", ["elixir"], "des", r":crypto\.crypto_(?:one_time|init)\(\s*:(?:des_\w+|rc4|blowfish_\w+)"),
    D("ex-ecb", ["elixir"], "mode_ecb", r":crypto\.crypto_(?:one_time|init)\(\s*:aes_\d+_ecb"),
    D("ex-unauth", ["elixir"], "mode_unauthenticated", r":crypto\.crypto_(?:one_time|init)\(\s*:aes_\d+_(?:cbc|ctr)", "low"),
    D("ex-rsa-pkcs1", ["elixir"], "rsa_pkcs1v15_enc", r":rsa_pkcs1_padding"),

    # ---------------------------------------------------------------- insecure randomness
    D("py-random", ["python"], "prng_insecure",
      r"(?<![\w.])random\.(?:random|randint|randrange|choice|choices|getrandbits|randbytes|sample|shuffle|uniform)\s*\(|numpy\.random\.|np\.random\."),
    D("py-seed", ["python"], "prng_seeded_time", r"(?<![\w.])random\.seed\s*\("),
    D("js-random", JS, "prng_insecure", r"\bMath\.random\s*\("),
    D("jvm-random", JVM, "prng_insecure", r"\bnew\s+(?:java\.util\.)?Random\s*\(|(?<!Secure)\bRandom\s*\(\s*\)\s*\.|ThreadLocalRandom|\bMath\.random\s*\(|scala\.util\.Random|kotlin\.random\.Random|(?<![\w.])Random\.next\w+\(", flags=0),
    D("cs-random", ["csharp"], "prng_insecure", r"\bnew\s+Random\s*\(|\bRandom\.Shared\b", flags=0),
    D("go-mathrand", ["go"], "prng_insecure", r"\"math/rand(?:/v2)?\""),
    D("go-seed", ["go"], "prng_seeded_time", r"\brand\.Seed\(|rand\.NewSource\("),
    D("rs-random", ["rust"], "prng_insecure", r"\bSmallRng\b|\bfastrand::|\bXorShiftRng\b|\boorandom\b"),
    D("rs-seed", ["rust"], "prng_seeded_time", r"\bseed_from_u64\s*\(|\bStdRng::from_seed\("),
    D("c-random", CFAM, "prng_insecure", r"(?<![\w.>])(?:rand|random|drand48|lrand48)\s*\(\s*\)|std::(?:mt19937|minstd_rand|default_random_engine|rand\b)"),
    D("c-seed", CFAM, "prng_seeded_time", r"\bsrand(?:om)?\s*\(\s*(?:\(\w+\)\s*)?time\s*\("),
    D("swift-random", ["swift"], "prng_insecure", r"\b(?:drand48|rand|random)\s*\(\s*\)|srand48\(", flags=0),
    D("php-random", ["php"], "prng_insecure", r"(?<![\w>])(?:rand|mt_rand|uniqid|lcg_value|array_rand|str_shuffle|shuffle)\s*\("),
    D("php-seed", ["php"], "prng_seeded_time", r"\b(?:mt_)?srand\s*\("),
    D("rb-random", ["ruby"], "prng_insecure", r"(?<![\w.:])rand\s*\(|\bRandom\.(?:new|rand)\b|\.(?:sample|shuffle)\b(?!\s*\(\s*random:\s*SecureRandom)"),
    D("rb-seed", ["ruby"], "prng_seeded_time", r"(?<![\w.])srand\s*\("),
    D("dart-random", ["dart"], "prng_insecure", r"\bRandom\(\s*\d*\s*\)", flags=0),
    D("r-random", ["r"], "prng_insecure", r"(?<![\w.:])(?:sample|runif|rnorm|sample\.int)\s*\("),
    D("r-seed", ["r"], "prng_seeded_time", r"\bset\.seed\s*\("),
    D("jl-random", ["julia"], "prng_insecure", r"(?<![\w.])(?:rand|randstring|randperm|shuffle)\s*\((?!\s*RandomDevice)"),
    D("jl-seed", ["julia"], "prng_seeded_time", r"Random\.seed!\s*\("),
    D("lua-random", ["lua"], "prng_insecure", r"\bmath\.random\s*\("),
    D("lua-seed", ["lua"], "prng_seeded_time", r"\bmath\.randomseed\s*\("),
    D("pl-random", ["perl"], "prng_insecure", r"(?<![\w:$>])rand\s*[\(\d]"),
    D("pl-seed", ["perl"], "prng_seeded_time", r"(?<![\w:])srand\s*\("),
    D("ex-random", ["elixir"], "prng_insecure", r":rand\.(?:uniform|bytes)\b|\bEnum\.(?:random|shuffle|take_random)\b|:random\."),
    D("ex-seed", ["elixir"], "prng_seeded_time", r":rand\.seed\("),

    # ---------------------------------------------------------------- TLS misconfiguration
    D("py-tls-off", ["python"], "tls_verify_disabled", r"verify\s*=\s*False|CERT_NONE|_create_unverified_context|cert_reqs\s*=\s*['\"]CERT_NONE"),
    D("py-tls-host", ["python"], "tls_hostname_disabled", r"check_hostname\s*=\s*False|assert_hostname\s*=\s*False"),
    D("py-tls-old", ["python"], "tls_old_version", r"PROTOCOL_TLSv1(?:_1)?\b|TLSVersion\.TLSv1(?:_1)?\b|PROTOCOL_SSLv23"),
    D("js-tls-off", JS, "tls_verify_disabled", r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[^\n]*['\"]?0"),
    D("js-tls-host", JS, "tls_hostname_disabled", r"checkServerIdentity\s*:\s*\([^)]*\)\s*=>\s*(?:undefined|null|\{\s*\})|checkServerIdentity\s*:\s*\(\)\s*=>"),
    D("js-tls-old", JS, "tls_old_version", r"(?:minVersion|maxVersion)\s*:\s*['\"`]TLSv1(?:\.1)?['\"`]|secureProtocol\s*:\s*['\"`](?:TLSv1|TLSv1_1|SSLv3)_"),
    D("jvm-tls-off", JVM, "tls_verify_disabled",
      r"checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+\w+(?:\s*,\s*\w+)*)?\s*(?::\s*Unit\s*)?(?:=\s*)?\{\s*\}|InsecureTrustManagerFactory|TrustAllStrategy|TrustSelfSignedStrategy|getAcceptedIssuers\s*\(\)\s*(?:\{\s*return\s+null|=\s*null)"),
    D("jvm-tls-host", JVM, "tls_hostname_disabled", r"NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|HostnameVerifier[^;{]*\{[^}]*return\s+true|setHostnameVerifier\s*\(\s*\([^)]*\)\s*->\s*true|hostnameVerifier\s*\{\s*_\s*,\s*_\s*->\s*true"),
    D("jvm-tls-old", JVM, "tls_old_version", r"SSLContext\.getInstance\(\s*\"(?:SSL|SSLv3|TLSv1|TLSv1\.1)\"|setEnabledProtocols\([^)]*\"(?:TLSv1|TLSv1\.1|SSLv3)\""),
    D("cs-tls-off", ["csharp"], "tls_verify_disabled", r"ServerCertificate(?:Custom)?ValidationCallback\s*\+?=\s*(?:\([^)]*\)|[\w\s,]+)\s*=>\s*true|DangerousAcceptAnyServerCertificateValidator|RemoteCertificateValidationCallback[^;]*=>\s*true"),
    D("cs-tls-old", ["csharp"], "tls_old_version", r"SslProtocols\.(?:Tls|Tls11|Ssl3|Ssl2)\b|SecurityProtocolType\.(?:Tls|Tls11|Ssl3)\b", flags=0),
    D("go-tls-off", ["go"], "tls_verify_disabled", r"InsecureSkipVerify\s*[:=]\s*true"),
    D("go-tls-old", ["go"], "tls_old_version", r"(?:MinVersion|MaxVersion)\s*[:=]\s*tls\.Version(?:TLS10|TLS11|SSL30)"),
    D("go-tls-weak", ["go"], "tls_weak_cipher",
      r"\btls\.InsecureCipherSuites\(\)|\btls\.TLS_\w*_(?:RC4_128|3DES_EDE_CBC)_\w+|\btls\.TLS_RSA_WITH_AES_\d+_CBC_SHA256\b"),
    D("rs-tls-off", ["rust"], "tls_verify_disabled", r"danger_accept_invalid_certs\s*\(\s*true|dangerous\(\)\s*\.set_certificate_verifier|NoCertificateVerification|SslVerifyMode::NONE|set_verify\(\s*SslVerifyMode::NONE"),
    D("rs-tls-host", ["rust"], "tls_hostname_disabled", r"danger_accept_invalid_hostnames\s*\(\s*true|verify_hostname\(\s*false"),
    D("rs-tls-old", ["rust"], "tls_old_version", r"min_protocol_version\(\s*Some\(\s*(?:Protocol|SslVersion)::(?:Tlsv10|Tlsv11|TLS1|TLS1_1|SSL3)"),
    D("c-tls-off", CFAM, "tls_verify_disabled", r"SSL_(?:CTX_)?set_verify\(\s*\w+\s*,\s*SSL_VERIFY_NONE|CURLOPT_SSL_VERIFYPEER\s*,\s*0|CURLOPT_SSL_VERIFYPEER\s*,\s*false"),
    D("c-tls-host", CFAM, "tls_hostname_disabled", r"CURLOPT_SSL_VERIFYHOST\s*,\s*0"),
    D("c-tls-old", CFAM, "tls_old_version", r"\b(?:TLSv1|TLSv1_1|SSLv3|SSLv23)_(?:client_)?method\s*\(|set_min_proto_version\([^)]*(?:TLS1_VERSION|TLS1_1_VERSION|SSL3_VERSION)"),
    D("swift-tls-off", ["swift"], "tls_verify_disabled", r"certificateVerification\s*=\s*\.none|\.useCredential\s*,\s*URLCredential\(trust:"),
    D("swift-tls-host", ["swift"], "tls_hostname_disabled", r"\.noHostnameVerification"),
    D("swift-tls-old", ["swift"], "tls_old_version", r"minimumTLSVersion\s*=\s*\.(?:tlsv1|tlsv11)\b|tls_protocol_version_t\.TLSv1[01]"),
    D("php-tls-off", ["php"], "tls_verify_disabled", r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|['\"]verify_peer['\"]\s*=>\s*false|['\"]verify['\"]\s*=>\s*false"),
    D("php-tls-host", ["php"], "tls_hostname_disabled", r"CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0)|['\"]verify_peer_name['\"]\s*=>\s*false"),
    D("php-tls-old", ["php"], "tls_old_version", r"STREAM_CRYPTO_METHOD_(?:TLSv1_0|TLSv1_1|SSLv3)_|CURL_SSLVERSION_(?:TLSv1_0|TLSv1_1|SSLv3)"),
    D("rb-tls-off", ["ruby"], "tls_verify_disabled", r"VERIFY_NONE"),
    D("rb-tls-old", ["ruby"], "tls_old_version", r"ssl_version\s*=\s*:(?:TLSv1|SSLv3)\b|min_version\s*=\s*(?:OpenSSL::SSL::)?(?:TLS1_VERSION|TLS1_1_VERSION|:TLS1(?:_1)?\b)"),
    D("dart-tls-off", ["dart"], "tls_verify_disabled", r"badCertificateCallback\s*=\s*\([^)]*\)\s*(?:=>\s*true|\{\s*return\s+true)"),
    D("r-tls-off", ["r"], "tls_verify_disabled", r"ssl_verifypeer\s*=\s*(?:0|FALSE|0L)"),
    D("r-tls-host", ["r"], "tls_hostname_disabled", r"ssl_verifyhost\s*=\s*(?:0|FALSE|0L)"),
    D("jl-tls-off", ["julia"], "tls_verify_disabled", r"require_ssl_verification\s*=\s*false|MBEDTLS_SSL_VERIFY_NONE|SSLConfig\(\s*false\s*\)"),
    D("lua-tls-off", ["lua"], "tls_verify_disabled", r"verify\s*=\s*['\"]none['\"]|verify\s*=\s*\{\s*['\"]none['\"]"),
    D("lua-tls-old", ["lua"], "tls_old_version", r"protocol\s*=\s*['\"](?:tlsv1|tlsv1_1|sslv3|sslv23)['\"]"),
    D("pl-tls-off", ["perl"], "tls_verify_disabled", r"SSL_verify_mode\s*=>\s*(?:SSL_VERIFY_NONE|0)|verify_hostname\s*=>\s*0|PERL_LWP_SSL_VERIFY_HOSTNAME\}\s*=\s*0"),
    D("pl-tls-old", ["perl"], "tls_old_version", r"SSL_version\s*=>\s*['\"](?:TLSv1|TLSv1_1|SSLv3)['\"]"),
    D("ex-tls-off", ["elixir"], "tls_verify_disabled", r"verify:\s*:verify_none"),
    D("ex-tls-old", ["elixir"], "tls_old_version", r"versions:\s*\[[^\]]*:\"?tlsv1(?:\.1)?\"?(?!\.)"),

    # ---------------------------------------------------------------- static IVs / nonces
    D("py-static-iv", ["python"], "static_iv", r"\b(?:iv|nonce)\w*\s*=\s*(?:b['\"](?:\\x00)+['\"](?:\s*\*\s*\d+)?|bytes\(\s*\d+\s*\)|b['\"]0{8,}['\"]|b['\"]\\x00['\"]\s*\*\s*\d+)"),
    D("js-static-iv", JS, "static_iv", r"\b(?:iv|nonce)\w*\s*=\s*(?:Buffer\.alloc\(\s*\d+\s*\)|new\s+Uint8Array\(\s*\d+\s*\))"),
    D("jvm-static-iv", JVM, "static_iv", r"(?:IvParameterSpec|GCMParameterSpec\(\s*\d+\s*,)\s*\(?\s*new\s+byte\s*\[\s*\d+\s*\]\s*\)|(?:IvParameterSpec|GCMParameterSpec\(\s*\d+\s*,)\s*\(?\s*ByteArray\(\s*\d+\s*\)\s*\)"),
    D("cs-static-iv", ["csharp"], "static_iv", r"\.IV\s*=\s*new\s+byte\s*\[\s*\d+\s*\]"),
    D("c-static-iv", CFAM, "static_iv", r"(?:unsigned\s+char|uint8_t)\s+(?:iv|nonce)\w*\s*\[\s*\d*\s*\]\s*=\s*\{\s*0\s*\}"),
    D("swift-static-iv", ["swift"], "static_iv", r"\b(?:iv|nonce)\w*\s*=\s*(?:Data\(count:\s*\d+\)|\[UInt8\]\(repeating:\s*0)"),
    D("dart-static-iv", ["dart"], "static_iv", r"\b(?:iv|nonce)\w*\s*=\s*Uint8List\(\s*\d+\s*\)"),

    # ---------------------------------------------------------------- password hashing / KDF parameters
    D("py-pbkdf2", ["python"], "pbkdf2", r"PBKDF2HMAC\([^)]*?algorithm\s*=\s*hashes\.(?P<prf>SHA\d+)\(\)[^)]*?iterations\s*=\s*" + num("iterations"), flags=re.DOTALL),
    D("py-pbkdf2-b", ["python"], "pbkdf2", r"pbkdf2_hmac\(\s*['\"](?P<prf>\w+)['\"]\s*,[^,]+,[^,]+,\s*" + num("iterations")),
    D("py-bcrypt", ["python"], "bcrypt", r"gensalt\(\s*(?:rounds\s*=\s*)?" + num("cost") + r"\s*[,)]"),
    D("py-argon2", ["python"], "argon2id", r"PasswordHasher\((?P<args>[^)]*)\)", flags=re.DOTALL),
    D("py-scrypt", ["python"], "scrypt", r"scrypt\([^)]*?\bn\s*=\s*" + num("n") + r"[^)]*?\br\s*=\s*" + num("r") + r"[^)]*?\bp\s*=\s*" + num("p"), flags=re.DOTALL),
    D("js-pbkdf2", JS, "pbkdf2", r"pbkdf2(?:Sync)?\(\s*[^,]+,\s*[^,]+,\s*" + num("iterations") + r"\s*,\s*[^,]+,\s*['\"`](?P<prf>\w+)"),
    D("js-bcrypt", JS, "bcrypt", r"bcrypt\w*\.(?:hash|hashSync|genSalt|genSaltSync)\(\s*(?:[^,()]+,\s*)?" + num("cost") + r"\s*[,)]"),
    D("js-scrypt", JS, "scrypt", r"scrypt(?:Sync)?\(\s*[^,]+,\s*[^,]+,\s*[^,)]+\s*(?:\)|,\s*\{(?P<args>[^}]*)\})"),
    D("jvm-pbkdf2", JVM, "pbkdf2", r"PBEKeySpec\(\s*[^,]+,\s*[^,]+,\s*" + num("iterations") + r"\s*,"),
    D("jvm-pbkdf2-prf", JVM, "pbkdf2_prf", r"SecretKeyFactory\.getInstance\(\s*\"PBKDF2WithHmac(?P<prf>SHA\d+)\""),
    D("jvm-bcrypt", JVM, "bcrypt", r"(?:BCrypt\.gensalt|withDefaults\(\)\.hashToString|BCryptPasswordEncoder)\(\s*" + num("cost")),
    D("jvm-argon2", JVM, "argon2id", r"Argon2PasswordEncoder\(\s*\d+\s*,\s*\d+\s*,\s*" + num("parallelism") + r"\s*,\s*" + num("memory_kib") + r"\s*,\s*" + num("time_cost")),
    D("cs-pbkdf2", ["csharp"], "pbkdf2", r"(?:new\s+Rfc2898DeriveBytes|Rfc2898DeriveBytes\.Pbkdf2|KeyDerivation\.Pbkdf2)\([^;]*?(?:iterationCount:\s*)?\b" + num("iterations") + r"\s*,\s*HashAlgorithmName\.(?P<prf>SHA\d+)", flags=re.DOTALL),
    D("cs-bcrypt", ["csharp"], "bcrypt", r"BCrypt\.(?:HashPassword|EnhancedHashPassword|GenerateSalt)\([^;]*?(?:workFactor:\s*)?" + num("cost") + r"\s*\)"),
    D("go-pbkdf2", ["go"], "pbkdf2", r"pbkdf2\.Key\(\s*[^,]+,\s*[^,]+,\s*" + num("iterations") + r"\s*,\s*[^,]+,\s*(?P<prf>sha\d+)\.New"),
    D("go-bcrypt", ["go"], "bcrypt", r"bcrypt\.GenerateFromPassword\(\s*[^,]+,\s*" + num("cost") + r"\s*\)"),
    D("go-argon2", ["go"], "argon2id", r"argon2\.IDKey\(\s*[^,]+,\s*[^,]+,\s*" + num("time_cost") + r"\s*,\s*" + num("memory_kib") + r"\s*,\s*" + num("parallelism")),
    D("go-argon2i", ["go"], "argon2i", r"argon2\.Key\(\s*[^,]+,\s*[^,]+,\s*" + num("time_cost") + r"\s*,\s*" + num("memory_kib")),
    D("go-scrypt", ["go"], "scrypt", r"scrypt\.Key\(\s*[^,]+,\s*[^,]+,\s*" + num("n") + r"\s*,\s*" + num("r") + r"\s*,\s*" + num("p")),
    D("rs-pbkdf2", ["rust"], "pbkdf2", r"pbkdf2(?:_hmac)?(?:_array)?::<\s*(?:Hmac<\s*)?(?P<prf>Sha\d+)\s*>?\s*>\s*\(\s*[^,]+,\s*[^,]+,\s*" + num("iterations")),
    D("rs-bcrypt", ["rust"], "bcrypt", r"bcrypt::hash(?:_with_result)?\(\s*[^,]+,\s*" + num("cost")),
    D("rs-argon2", ["rust"], "argon2id", r"Params::new\(\s*" + num("memory_kib") + r"\s*,\s*" + num("time_cost") + r"\s*,\s*" + num("parallelism")),
    D("c-pbkdf2", CFAM, "pbkdf2", r"PKCS5_PBKDF2_HMAC\(\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*[^,]+,\s*" + num("iterations") + r"\s*,\s*EVP_(?P<prf>sha\d+)\(\)"),
    D("c-argon2", CFAM, "argon2id", r"argon2id_hash_(?:encoded|raw)\(\s*" + num("time_cost") + r"\s*,\s*" + num("memory_kib") + r"\s*,\s*" + num("parallelism")),
    D("c-sodium-pwhash", CFAM, "argon2id", r"crypto_pwhash(?:_str)?\([^;]*?crypto_pwhash_OPSLIMIT_(?P<ops>\w+)\s*,\s*crypto_pwhash_MEMLIMIT_(?P<mem>\w+)", flags=re.DOTALL),
    D("php-pbkdf2", ["php"], "pbkdf2", r"hash_pbkdf2\(\s*['\"](?P<prf>\w+)['\"]\s*,[^,]+,[^,]+,\s*" + num("iterations")),
    D("php-bcrypt", ["php"], "bcrypt", r"PASSWORD_BCRYPT\s*,\s*\[\s*['\"]cost['\"]\s*=>\s*" + num("cost")),
    D("rb-pbkdf2", ["ruby"], "pbkdf2", r"pbkdf2_hmac\([^)]*?(?:iterations:\s*)?" + num("iterations") + r"\s*,[^)]*?(?:hash:\s*|Digest(?:::|\.new\(\s*['\"]))(?P<prf>SHA\d+)", flags=re.DOTALL | re.IGNORECASE),
    D("rb-bcrypt", ["ruby"], "bcrypt", r"BCrypt::Password\.create\([^)]*cost:\s*" + num("cost")),
    D("dart-pbkdf2", ["dart"], "pbkdf2", r"Pbkdf2\([^)]*?iterations:\s*" + num("iterations"), flags=re.DOTALL),
    D("dart-argon2", ["dart"], "argon2id", r"Argon2id\([^)]*?memory:\s*" + num("memory_kib") + r"[^)]*?iterations:\s*" + num("time_cost"), flags=re.DOTALL),
    D("ex-pbkdf2", ["elixir"], "pbkdf2", r":crypto\.pbkdf2_hmac\(\s*:(?P<prf>sha\d+)\s*,[^,]+,[^,]+,\s*" + num("iterations")),
    D("ex-bcrypt", ["elixir"], "bcrypt", r"log_rounds:\s*" + num("cost")),
    D("pl-pbkdf2", ["perl"], "pbkdf2", r"pbkdf2\(\s*[^,]+,\s*[^,]+,\s*" + num("iterations") + r"\s*,\s*['\"](?P<prf>SHA\d+)"),
    D("pl-bcrypt", ["perl"], "bcrypt", r"bcrypt\(\s*[^,]+,\s*['\"]2b['\"]\s*,\s*" + num("cost")),
    D("lua-pbkdf2", ["lua"], "pbkdf2", r"type\s*=\s*['\"]PBKDF2['\"][^}]*?iter\s*=\s*" + num("iterations"), flags=re.DOTALL),

    # ---------------------------------------------------------------- key sizes / RSA / DSA
    D("py-rsa", ["python"], "rsa", r"rsa\.generate_private_key\([^)]*key_size\s*=\s*" + num("bits"), flags=re.DOTALL),
    D("py-rsa-pkcs1", ["python"], "rsa_pkcs1v15_enc", r"\.encrypt\([^)]*padding\.PKCS1v15\(\)|PKCS1_v1_5\.new\(", flags=re.DOTALL),
    D("py-dsa", ["python"], "dsa", r"dsa\.generate_private_key\(|\bDSA\.generate\("),
    D("js-rsa", JS, "rsa", r"modulusLength\s*:\s*" + num("bits")),
    # encryption only: crypto.sign / crypto.verify take RSA_PKCS1_PADDING for PKCS#1 v1.5 signatures
    D("js-rsa-pkcs1", JS, "rsa_pkcs1v15_enc",
      r"(?:publicEncrypt|privateDecrypt)\(\s*\{[^}]*RSA_PKCS1_PADDING"
      r"|\b(?P<opts>[A-Za-z_]\w*)\s*(?::\s*[\w.<>]+\s*)?=\s*\{[^}]*RSA_PKCS1_PADDING[^}]*\}[\s\S]{0,2000}?"
      r"(?:publicEncrypt|privateDecrypt)\(\s*(?P=opts)\b"),
    D("jvm-rsa", JVM, "rsa", r"KeyPairGenerator\.getInstance\(\s*\"RSA\"\s*\)[^;]*;\s*\w+\.initialize\(\s*" + num("bits"), flags=re.DOTALL),
    D("jvm-dsa", JVM, "dsa", r"KeyPairGenerator\.getInstance\(\s*\"DSA\"|Signature\.getInstance\(\s*\"SHA\d*withDSA\""),
    D("cs-rsa", ["csharp"], "rsa", r"(?:RSA\.Create|new\s+RSACryptoServiceProvider)\(\s*" + num("bits") + r"\s*\)"),
    D("go-rsa", ["go"], "rsa", r"rsa\.GenerateKey\(\s*[^,]+,\s*" + num("bits") + r"\s*\)"),
    D("go-dsa", ["go"], "dsa", r"\bdsa\.GenerateKey\(|\bdsa\.Sign\("),
    D("rs-rsa", ["rust"], "rsa", r"RsaPrivateKey::new\(\s*[^,]+,\s*" + num("bits") + r"\s*\)|Rsa::generate\(\s*" + num("bits2")),
    D("c-rsa", CFAM, "rsa", r"RSA_generate_key(?:_ex)?\(\s*(?:\w+\s*,\s*)?" + num("bits") + r"|set_rsa_keygen_bits\(\s*\w+\s*,\s*" + num("bits2")),
    D("php-rsa", ["php"], "rsa", r"['\"]private_key_bits['\"]\s*=>\s*" + num("bits")),
    D("rb-rsa", ["ruby"], "rsa", r"PKey::RSA\.(?:new|generate)\(\s*" + num("bits")),
    D("ex-rsa", ["elixir"], "rsa", r"generate_key\(\s*\{\s*:rsa\s*,\s*" + num("bits")),
    D("r-rsa", ["r"], "rsa", r"rsa_keygen\(\s*(?:bits\s*=\s*)?" + num("bits")),

    # ---------------------------------------------------------------- elliptic-curve and post-quantum public-key primitives
    # `ec_key` (a curve without its use) becomes ecdsa or ecdh in the analyzer, using `ec_sig_op` / `ec_ka_op`
    # markers found in the same file; named groups `curve*` and `pset*` carry the curve and parameter set.
    D("py-x25519", ["python"], "x25519", r"\bX25519Private[Kk]ey\.(?:generate|from_private_bytes)\s*\(|\bX25519PublicKey\.from_public_bytes\s*\(|"
      r"\bfrom\s+nacl\.public\s+import\b|\bnacl\.public\.(?:PrivateKey|Box)\b", fixed=KA),
    D("py-x448", ["python"], "x448", r"\bX448Private[Kk]ey\.(?:generate|from_private_bytes)\s*\(|\bX448PublicKey\.from_public_bytes\s*\(", fixed=KA),
    D("py-ed25519", ["python"], "ed25519", r"\bEd25519Private[Kk]ey\.(?:generate|from_private_bytes)\s*\(|\bEd25519PublicKey\.from_public_bytes\s*\(|"
      r"\bfrom\s+nacl\.signing\s+import\b|\bnacl\.signing\.(?:SigningKey|VerifyKey)\b", fixed=SIG),
    D("py-ed448", ["python"], "ed448", r"\bEd448Private[Kk]ey\.(?:generate|from_private_bytes)\s*\(|\bEd448PublicKey\.from_public_bytes\s*\(", fixed=SIG),
    D("py-ec-key", ["python"], "ec_key", r"\bec\.(?P<curve>SECP\d+[RK]1|BrainpoolP\d+R1)\s*\("),
    D("py-ecdsa-op", ["python"], "ec_sig_op", r"\bec\.ECDSA\s*\("),
    D("py-ecdh-op", ["python"], "ec_ka_op", r"\bec\.ECDH\s*\("),
    # HPKE KEMs over NIST curves (DHKEM(P-384), MLKEM1024-P384) use the curve for key agreement
    D("py-hpke-ec-op", ["python"], "ec_ka_op", r"\bKEM\.(?:P256|P384|P521|MLKEM1024_P384)\b"),
    D("py-mlkem", ["python"], "mlkem", r"\bMLKEM(?P<pset>512|768|1024)Private[Kk]ey\b|\bMLKEM(?P<pset2>512|768|1024)PublicKey\b", fixed=KA),
    D("py-mldsa", ["python"], "mldsa", r"\bMLDSA(?P<pset>44|65|87)Private[Kk]ey\b|\bMLDSA(?P<pset2>44|65|87)PublicKey\b", fixed=SIG),
    D("js-x25519", JS, "x25519", r"generateKeyPair(?:Sync)?\(\s*['\"`]x25519['\"`]|name\s*:\s*['\"`]X25519['\"`]|"
      r"\bx25519\.(?:getSharedSecret|getPublicKey|keygen|utils\.random(?:Private|Secret)Key)\s*\(", fixed=KA),
    D("js-x448", JS, "x448", r"generateKeyPair(?:Sync)?\(\s*['\"`]x448['\"`]|name\s*:\s*['\"`]X448['\"`]|\bx448\.(?:getSharedSecret|getPublicKey)\s*\(", fixed=KA),
    D("js-ed25519", JS, "ed25519", r"generateKeyPair(?:Sync)?\(\s*['\"`]ed25519['\"`]|name\s*:\s*['\"`]Ed25519['\"`]|"
      r"\bed25519\.(?:sign|verify|getPublicKey|keygen)\s*\(", fixed=SIG),
    D("js-ed448", JS, "ed448", r"generateKeyPair(?:Sync)?\(\s*['\"`]ed448['\"`]|name\s*:\s*['\"`]Ed448['\"`]|\bed448\.(?:sign|verify)\s*\(", fixed=SIG),
    D("js-ec-key", JS, "ec_key", r"generateKeyPair(?:Sync)?\(\s*['\"`]ec['\"`]\s*,\s*\{[^}]*?namedCurve\s*:\s*['\"`](?P<curve>[\w-]+)['\"`]",
      flags=re.IGNORECASE | re.DOTALL),
    D("js-ec-sig", JS, "ec_sig_op", r"\b(?:createSign|createVerify)\s*\(|\bcrypto\.(?:sign|verify)\s*\("),
    D("js-ec-ka", JS, "ec_ka_op", r"\bdiffieHellman\s*\(|\bderiveBits\s*\("),
    D("js-ecdh", JS, "ecdh", r"createECDH\(\s*['\"`](?P<curve>[\w-]+)['\"`]|name\s*:\s*['\"`]ECDH['\"`]\s*,\s*namedCurve\s*:\s*['\"`](?P<curve2>[\w-]+)|"
      r"\b(?P<curve3>p256|p384|p521|secp256k1)\.getSharedSecret\s*\(", fixed=KA),
    D("js-ecdsa", JS, "ecdsa", r"name\s*:\s*['\"`]ECDSA['\"`]\s*,\s*namedCurve\s*:\s*['\"`](?P<curve>[\w-]+)|\b(?P<curve2>p256|p384|p521|secp256k1)\.(?:sign|verify)\s*\(",
      fixed=SIG),
    D("js-mlkem", JS, "mlkem", r"\bml_kem(?P<pset>512|768|1024)\b|['\"`]ml-kem-(?P<pset2>512|768|1024)['\"`]", fixed=KA),
    D("js-mldsa", JS, "mldsa", r"\bml_dsa(?P<pset>44|65|87)\b|['\"`]ml-dsa-(?P<pset2>44|65|87)['\"`]", fixed=SIG),
    D("jvm-x25519", JVM, "x25519", r"(?:KeyPairGenerator|KeyAgreement|KeyFactory)\.getInstance\(\s*\"(?:X25519|XDH)\"|NamedParameterSpec\.X25519\b|"
      r"\bX25519(?:KeyPairGenerator|Agreement|PrivateKeyParameters)\b", fixed=KA),
    D("jvm-x448", JVM, "x448", r"getInstance\(\s*\"X448\"|NamedParameterSpec\.X448\b|\bX448(?:KeyPairGenerator|Agreement)\b", fixed=KA),
    D("jvm-ed25519", JVM, "ed25519", r"(?:KeyPairGenerator|Signature|KeyFactory)\.getInstance\(\s*\"(?:Ed25519|EdDSA)\"|NamedParameterSpec\.ED25519\b|"
      r"\bEd25519(?:Signer|KeyPairGenerator|PrivateKeyParameters)\b", fixed=SIG),
    D("jvm-ed448", JVM, "ed448", r"getInstance\(\s*\"Ed448\"|NamedParameterSpec\.ED448\b|\bEd448(?:Signer|KeyPairGenerator)\b", fixed=SIG),
    D("jvm-ec-key", JVM, "ec_key", r"ECGenParameterSpec\(\s*\"(?P<curve>[\w-]+)\"|ECNamedCurveTable\.getParameterSpec\(\s*\"(?P<curve2>[\w-]+)\""),
    D("jvm-ecdsa-op", JVM, "ec_sig_op", r"Signature\.getInstance\(\s*\"SHA\d+with(?:PLAIN-)?ECDSA(?:inP1363Format)?\"|\bECDSASigner\b"),
    D("jvm-ecdh-op", JVM, "ec_ka_op", r"KeyAgreement\.getInstance\(\s*\"ECDH\"|\bECDHBasicAgreement\b"),
    D("jvm-mlkem", JVM, "mlkem", r"MLKEMParameters\.ml_kem_(?P<pset>512|768|1024)\b|getInstance\(\s*\"ML-KEM(?:-(?P<pset2>512|768|1024))?\"", fixed=KA),
    D("jvm-mldsa", JVM, "mldsa", r"MLDSAParameters\.ml_dsa_(?P<pset>44|65|87)\b|getInstance\(\s*\"ML-DSA(?:-(?P<pset2>44|65|87))?\"", fixed=SIG),
    D("cs-x25519", ["csharp"], "x25519", r"KeyAgreementAlgorithm\.X25519\b|\bX25519(?:Agreement|KeyPairGenerator|PrivateKeyParameters)\b", fixed=KA),
    D("cs-ed25519", ["csharp"], "ed25519", r"SignatureAlgorithm\.Ed25519\b|\bEd25519(?:Signer|KeyPairGenerator|PrivateKeyParameters)\b", fixed=SIG),
    D("cs-ecdh", ["csharp"], "ecdh", r"ECDiffieHellman\.Create\(\s*ECCurve\.NamedCurves\.(?P<curve>\w+)", fixed=KA),
    D("cs-ecdsa", ["csharp"], "ecdsa", r"ECDsa\.Create\(\s*ECCurve\.NamedCurves\.(?P<curve>\w+)", fixed=SIG),
    D("cs-mlkem", ["csharp"], "mlkem", r"MLKem(?:Parameters)?\.ml_kem_(?P<pset>512|768|1024)\b|\bMLKem(?P<pset2>512|768|1024)\b", fixed=KA),
    D("cs-mldsa", ["csharp"], "mldsa", r"MLDsa(?:Parameters)?\.ml_dsa_(?P<pset>44|65|87)\b|\bMLDsa(?P<pset2>44|65|87)\b", fixed=SIG),
    D("go-x25519", ["go"], "x25519", r"\becdh\.X25519\(\)|\bcurve25519\.(?:X25519|ScalarMult|ScalarBaseMult)\s*\(|\bbox\.(?:GenerateKey|Seal|Open)\s*\(", fixed=KA),
    D("go-ed25519", ["go"], "ed25519", r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\s*\(", fixed=SIG),
    D("go-ecdh", ["go"], "ecdh", r"\becdh\.(?P<curve>P256|P384|P521)\(\)", fixed=KA),
    D("go-ecdsa", ["go"], "ecdsa", r"\becdsa\.GenerateKey\(\s*elliptic\.(?P<curve>P224|P256|P384|P521)\(\)", fixed=SIG),
    D("go-mlkem", ["go"], "mlkem", r"\bmlkem\.(?:GenerateKey|NewEncapsulationKey|NewDecapsulationKey)(?P<pset>768|1024)\s*\(", fixed=KA),
    D("go-mldsa", ["go"], "mldsa", r"\bmldsa(?P<pset>44|65|87)\.", fixed=SIG),
    D("rs-x25519", ["rust"], "x25519", r"\bx25519_dalek::|\b(?:EphemeralSecret|StaticSecret|ReusableSecret)::(?:random|random_from_rng|new)\b|\bagreement::X25519\b",
      fixed=KA),
    D("rs-ed25519", ["rust"], "ed25519", r"\bed25519_dalek::|\bsignature::ED25519\b|\bEd25519KeyPair::", fixed=SIG),
    D("rs-ecdh", ["rust"], "ecdh", r"\b(?P<curve>p256|p384|p521|k256)::ecdh\b|\bagreement::ECDH_(?P<curve2>P256|P384)\b", fixed=KA),
    D("rs-ecdsa", ["rust"], "ecdsa", r"\b(?P<curve>p256|p384|p521|k256)::ecdsa\b|\bECDSA_(?P<curve2>P256|P384)_SHA\d+", fixed=SIG),
    D("rs-mlkem", ["rust"], "mlkem", r"\bMlKem(?P<pset>512|768|1024)\b", fixed=KA),
    D("rs-mldsa", ["rust"], "mldsa", r"\bMlDsa(?P<pset>44|65|87)\b", fixed=SIG),
    D("c-x25519", CFAM, "x25519", r"\bEVP_PKEY_X25519\b|\bNID_X25519\b|EVP_PKEY_CTX_new_from_name\([^,]*,\s*\"X25519\"|"
      r"\bcrypto_box_(?:keypair|seed_keypair|easy|beforenm|seal)\s*\(|\bcrypto_scalarmult(?:_base)?\s*\(|"
      r"\bcrypto_kx_(?:keypair|client_session_keys|server_session_keys)\s*\(", fixed=KA),
    D("c-x448", CFAM, "x448", r"\bEVP_PKEY_X448\b|\bNID_X448\b", fixed=KA),
    D("c-ed25519", CFAM, "ed25519", r"\bEVP_PKEY_ED25519\b|\bNID_ED25519\b|EVP_PKEY_CTX_new_from_name\([^,]*,\s*\"ED25519\"|"
      r"\bcrypto_sign_(?:keypair|seed_keypair|detached|verify_detached)\s*\(", fixed=SIG),
    D("c-ed448", CFAM, "ed448", r"\bEVP_PKEY_ED448\b|\bNID_ED448\b", fixed=SIG),
    D("c-ec-key", CFAM, "ec_key", r"\bNID_(?P<curve>X9_62_prime256v1|X9_62_prime192v1|secp224r1|secp384r1|secp521r1|secp256k1)\b|"
      r"\bEVP_EC_gen\(\s*\"(?P<curve2>[\w-]+)\""),
    D("c-ecdsa-op", CFAM, "ec_sig_op", r"\bECDSA_(?:do_)?(?:sign|verify)(?:_ex)?\s*\("),
    D("c-ecdh-op", CFAM, "ec_ka_op", r"\bECDH_compute_key\s*\("),
    D("c-mlkem", CFAM, "mlkem", r"\"ML-KEM-(?P<pset>512|768|1024)\"|\bOQS_KEM_alg_ml_kem_(?P<pset2>512|768|1024)\b", fixed=KA),
    D("c-mldsa", CFAM, "mldsa", r"\"ML-DSA-(?P<pset>44|65|87)\"|\bOQS_SIG_alg_ml_dsa_(?P<pset2>44|65|87)\b", fixed=SIG),
    D("swift-x25519", ["swift"], "x25519", r"\bCurve25519\.KeyAgreement\b", fixed=KA),
    D("swift-ed25519", ["swift"], "ed25519", r"\bCurve25519\.Signing\b", fixed=SIG),
    D("swift-ecdh", ["swift"], "ecdh", r"\b(?P<curve>P256|P384|P521)\.KeyAgreement\b", fixed=KA),
    D("swift-ecdsa", ["swift"], "ecdsa", r"\b(?P<curve>P256|P384|P521)\.Signing\b", fixed=SIG),
    D("swift-mlkem", ["swift"], "mlkem", r"\bMLKEM(?P<pset>768|1024)\b", fixed=KA),
    D("swift-mldsa", ["swift"], "mldsa", r"\bMLDSA(?P<pset>65|87)\b", fixed=SIG),
    D("php-x25519", ["php"], "x25519", r"\bsodium_crypto_(?:box_keypair|box_seed_keypair|scalarmult(?:_base)?|kx_\w+|box_seal|box)\s*\(|"
      r"EC::createKey\(\s*['\"]Curve25519['\"]", fixed=KA),
    D("php-ed25519", ["php"], "ed25519", r"\bsodium_crypto_sign_(?:keypair|seed_keypair|detached|verify_detached|secretkey|publickey)\s*\(|"
      r"EC::createKey\(\s*['\"]Ed25519['\"]", fixed=SIG),
    D("php-ec-key", ["php"], "ec_key", r"['\"]curve_name['\"]\s*=>\s*['\"](?P<curve>[\w-]+)['\"]|EC::createKey\(\s*['\"](?P<curve2>(?:secp|nistp|prime|brainpool)\w+)['\"]"),
    D("php-ecdh-op", ["php"], "ec_ka_op", r"\bopenssl_pkey_derive\s*\("),
    D("rb-x25519", ["ruby"], "x25519", r"PKey\.generate_key\(\s*['\"]X25519['\"]|\bRbNaCl::(?:PrivateKey|Box|GroupElement|SimpleBox)\b", fixed=KA),
    D("rb-ed25519", ["ruby"], "ed25519", r"PKey\.generate_key\(\s*['\"]ED25519['\"]|\bRbNaCl::(?:SigningKey|VerifyKey)\b|\bEd25519::(?:SigningKey|VerifyKey)\b",
      fixed=SIG),
    D("rb-ec-key", ["ruby"], "ec_key", r"PKey::EC\.(?:generate|new)\(\s*['\"](?P<curve>[\w-]+)['\"]"),
    D("rb-ecdh-op", ["ruby"], "ec_ka_op", r"\.(?:dh_compute_key|derive)\s*\("),
    D("rb-ecdsa-op", ["ruby"], "ec_sig_op", r"\.dsa_(?:sign|verify)_asn1\s*\("),
    D("dart-x25519", ["dart"], "x25519", r"\bX25519\(\s*\)", fixed=KA),
    D("dart-ed25519", ["dart"], "ed25519", r"\bEd25519\(\s*\)", fixed=SIG),
    D("dart-ecdh", ["dart"], "ecdh", r"\bEcdh\.(?P<curve>p256|p384|p521)\s*\(|\bECDHBasicAgreement\b", fixed=KA),
    D("dart-ecdsa", ["dart"], "ecdsa", r"\bEcdsa\.(?P<curve>p256|p384|p521)\s*\(", fixed=SIG),
    D("dart-ec-key", ["dart"], "ec_key", r"\bECCurve_(?P<curve>secp\d+[rk]1|prime\d+v1|brainpoolp\d+r1)\s*\(\s*\)|ECDomainParameters\(\s*['\"](?P<curve2>\w+)['\"]"),
    D("dart-ecdsa-op", ["dart"], "ec_sig_op", r"\bECDSASigner\b"),
    D("r-x25519", ["r"], "x25519", r"\bx25519_keygen\s*\(|\bsodium::(?:diffie_hellman|simple_encrypt|auth_encrypt)\s*\(", fixed=KA),
    D("r-ed25519", ["r"], "ed25519", r"\bed25519_(?:keygen|sign|verify)\s*\(|\bsig_(?:keygen|sign|verify)\s*\(", fixed=SIG),
    D("r-ec-key", ["r"], "ec_key", r"\bec_keygen\s*\(\s*(?:curve\s*=\s*)?['\"](?P<curve>[\w-]+)['\"]"),
    D("r-ecdh-op", ["r"], "ec_ka_op", r"\becdh\s*\("),
    D("jl-x25519", ["julia"], "x25519", r":crypto_(?:scalarmult(?:_base)?|box_keypair|box_seed_keypair|box_easy|kx_\w+)\b", fixed=KA),
    D("jl-ed25519", ["julia"], "ed25519", r":crypto_sign_(?:keypair|seed_keypair|detached|verify_detached)\b", fixed=SIG),
    D("jl-ec-key", ["julia"], "ec_key", r"EVP_EC_gen[^\n]*?\"(?P<curve>[\w-]+)\""),
    D("lua-x25519", ["lua"], "x25519", r"type\s*=\s*['\"]X25519['\"]|\bcrypto_box_keypair\b|\bcrypto_scalarmult\b", fixed=KA),
    D("lua-ed25519", ["lua"], "ed25519", r"type\s*=\s*['\"]ED25519['\"]|\bcrypto_sign_(?:keypair|detached|verify_detached)\b", fixed=SIG),
    D("lua-ec-key", ["lua"], "ec_key", r"type\s*=\s*['\"]EC['\"][^}]*?curve\s*=\s*['\"](?P<curve>[\w-]+)['\"]", flags=re.IGNORECASE | re.DOTALL),
    D("pl-x25519", ["perl"], "x25519", r"\bCrypt::PK::X25519\b", fixed=KA),
    D("pl-x448", ["perl"], "x448", r"\bCrypt::PK::X448\b", fixed=KA),
    D("pl-ed25519", ["perl"], "ed25519", r"\bCrypt::PK::Ed25519\b", fixed=SIG),
    D("pl-ed448", ["perl"], "ed448", r"\bCrypt::PK::Ed448\b", fixed=SIG),
    D("pl-ec-key", ["perl"], "ec_key", r"generate_key\(\s*['\"](?P<curve>(?:secp|nistp|prime|brainpool)[\w-]*)['\"]"),
    D("pl-ecdh-op", ["perl"], "ec_ka_op", r"->shared_secret\s*\("),
    D("pl-ecdsa-op", ["perl"], "ec_sig_op", r"->(?:sign|verify)_(?:message|hash)\s*\("),
    D("ex-x25519", ["elixir"], "x25519", r":crypto\.(?:generate_key|compute_key)\(\s*:ecdh\s*,[^)\n]*?:x25519\b", fixed=KA),
    D("ex-x448", ["elixir"], "x448", r":crypto\.(?:generate_key|compute_key)\(\s*:ecdh\s*,[^)\n]*?:x448\b", fixed=KA),
    D("ex-ed25519", ["elixir"], "ed25519", r":crypto\.(?:generate_key|sign|verify)\(\s*:eddsa\b[^)\n]*?:ed25519\b", fixed=SIG),
    D("ex-ecdh", ["elixir"], "ecdh", r":crypto\.(?:generate_key|compute_key)\(\s*:ecdh\s*,[^)\n]*?:(?P<curve>secp\d+[rk]1|prime\d+v1|brainpoolP\d+r1)\b", fixed=KA),
    D("ex-ecdsa", ["elixir"], "ecdsa", r":crypto\.(?:sign|verify)\(\s*:ecdsa\s*,[^)\n]*?:(?P<curve>secp\d+[rk]1|prime\d+v1)\b|"
      r"generate_key\(\s*\{\s*:namedCurve\s*,\s*:(?P<curve2>secp\d+[rk]1|prime\d+v1)", fixed=SIG),

    # ---------------------------------------------------------------- JWT verification disabled
    D("py-jwt-noverify", ["python"], "jwt_no_verify", r"['\"]verify_signature['\"]\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|get_unverified_claims\(", flags=re.DOTALL),
    D("py-jwt-none", ["python"], "jwt_alg_none", r"algorithms\s*=\s*\[[^\]]*['\"]none['\"]"),
    D("js-jwt-noverify", JS, "jwt_no_verify", r"\bjwt\.decode\(|\bdecodeJwt\(", "medium"),
    D("js-jwt-none", JS, "jwt_alg_none", r"algorithms\s*:\s*\[[^\]]*['\"`]none['\"`]"),
    D("go-jwt-noverify", ["go"], "jwt_no_verify", r"\.ParseUnverified\(|SkipClaimsValidation|WithoutClaimsValidation"),
    D("rs-jwt-noverify", ["rust"], "jwt_no_verify", r"insecure_disable_signature_validation|dangerous_insecure_decode"),
    D("jvm-jwt-noverify", JVM, "jwt_no_verify", r"JWT\.decode\(|parseClaimsJwt\(|\.unsecured\(\)|PlainJWT\.parse\("),
    D("cs-jwt-noverify", ["csharp"], "jwt_no_verify", r"ValidateIssuerSigningKey\s*=\s*false|RequireSignedTokens\s*=\s*false|SignatureValidator\s*=\s*\("),
    D("rb-jwt-noverify", ["ruby"], "jwt_no_verify", r"JWT\.decode\(\s*[^,]+,\s*nil\s*,\s*false"),
    D("php-jwt-none", ["php"], "jwt_alg_none", r"['\"]none['\"]\s*\]"),
    D("ex-jwt-noverify", ["elixir"], "jwt_no_verify", r"Joken\.peek_claims|JOSE\.JWT\.peek"),
    D("dart-jwt-noverify", ["dart"], "jwt_no_verify", r"JWT\.decode\(", "medium"),
]

# Language-specific named constants for parameters
BUILTIN_CONSTANTS = {
    "go": {"bcrypt.DefaultCost": 10, "bcrypt.MinCost": 4, "bcrypt.MaxCost": 31},
    "rust": {"DEFAULT_COST": 12, "bcrypt::DEFAULT_COST": 12},
    "ruby": {"BCrypt::Engine::DEFAULT_COST": 12, "BCrypt::Engine::MIN_COST": 4},
    "c": {"crypto_pwhash_OPSLIMIT_MIN": 1, "crypto_pwhash_OPSLIMIT_INTERACTIVE": 2, "crypto_pwhash_OPSLIMIT_MODERATE": 3,
          "crypto_pwhash_OPSLIMIT_SENSITIVE": 4},
}
SODIUM_LIMITS = {"ops": {"MIN": 1, "INTERACTIVE": 2, "MODERATE": 3, "SENSITIVE": 4},
                 "mem": {"MIN": 8, "INTERACTIVE": 65536, "MODERATE": 262144, "SENSITIVE": 1048576}}

# Constant-time comparison helpers per language (their presence on a line suppresses nonct heuristics)
CT_FUNCS = re.compile(
    r"compare_digest|timingSafeEqual|MessageDigest\.isEqual|FixedTimeEquals|ConstantTimeCompare|hmac\.Equal|ct_eq|"
    r"constant_time_eq|verify_slice|CRYPTO_memcmp|sodium_memcmp|hash_equals|secure_compare|fixed_length_secure_compare|"
    r"isValidAuthenticationCode|constantTimeBytesEquality|slow_eq|String::Compare::ConstantTime|hash_equals|"
    r"Plug\.Crypto\.secure_compare|:crypto\.hash_equals|safe_str_cmp|verify_mac|\.verify\(")

MAC_NAME = re.compile(r"(?i:(?:^|[^a-z])(sig(?!n(?!ature|ed))|signature|mac|hmac|digest|tag|token_?hash|expected|computed|provided|received|"
                      r"supplied|calculated|actual|candidate|header_sig|auth_?tag))"
                      # camelCase suffixes: gotTag, headerSig, providedMac
                      r"|(?<=[a-z0-9])(?:Sig|Signature|Mac|MAC|Hmac|HMAC|Digest|Tag|TokenHash|AuthTag)(?![a-z])")

COMPARE_OPS = {
    # operands may be dereferenced or borrowed (Rust / C / Go: `expected == *provided`, `tag != &sig[..]`)
    "default": re.compile(r"([*&]*[\w.\[\]()$@:'\"`>-]+)\s*(===|!==|==|!=)\s*([*&]*[\w.\[\]()$@:'\"`>-]+)"),
    "perl": re.compile(r"([\w.\[\]()$@{}>-]+)\s+(eq|ne)\s+([\w.\[\]()$@{}>-]+)"),
}
CALL_COMPARES = re.compile(r"(?:Arrays\.equals|bytes\.Equal|SequenceEqual|contentEquals|sameElements|memcmp|strcmp|strncmp|"
                           r"identical|isEqual(?!\w)|\.equals)\s*\(([^;]{0,160})")
HARDCODED_NAME = re.compile(r"(?i)(?:secret|passw(?:or)?d|pepper|api_?key|hmac_?key|signing_?key|enc(?:ryption)?_?key|aes_?key|"
                            r"master_?key|private_?key|data_?key|(?<![a-z])key(?![a-z]))")
HARDCODED_ASSIGN = re.compile(
    r"(?P<name>[A-Za-z_$@][\w$]*)\s*(?::\s*[\w<>\[\]&*\s]+?)?\s*(?:=|:=|<-|=>|:)\s*"
    r"(?:b|u8|r)?(?P<q>['\"])(?P<val>[A-Za-z0-9+/=_\-]{16,})(?P=q)")
BYTE_ARRAY_ASSIGN = re.compile(
    r"(?P<name>[A-Za-z_$@][\w$]*)\s*(?:\[\s*\d*\s*\])?\s*(?::\s*[\w<>\[\]]+)?\s*=\s*(?:new\s+byte\s*\[\s*\]\s*|byteArrayOf\s*\(|"
    r"\[\]byte\s*|bytes\s*\(\s*|vec!\s*|&?\[|Uint8List\.fromList\(\s*\[|\{|\[UInt8\]\s*=?\s*\[)"
    r"\s*\{?\s*(?P<vals>(?:0x[0-9a-fA-F]{1,2}|\d{1,3})(?:\s*,\s*(?:0x[0-9a-fA-F]{1,2}|\d{1,3})){11,})")
