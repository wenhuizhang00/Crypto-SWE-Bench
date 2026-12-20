# Motivation and related work: AI-accelerated cryptanalysis and the "post-quantum / post-AI" migration

This document collects the English primary sources behind the events covered by two Chinese-language articles and explains how
they relate to the design of this benchmark. The two articles are "$100 billion evaporated: Amodei sends Satoshi to the ICU"
([link](https://mp.weixin.qq.com/s/P-bq07qk6pjt4oGFYPYvjg), in Chinese) and "Elliptic-curve cryptography: the cost of toppling a
load-bearing pillar is changing" ([link](https://mp.weixin.qq.com/s/gN-gjdNVGt1HoggPmpY4aA), in Chinese).

As of 2026-12-05, facts and speculation need to be kept apart:

- **Confirmed**: the US government issued an advisory and a joint statement on accelerating the post-quantum migration, endorsed
  by eight technology companies (the version on Anthropic's website also lists Meta); Chrome announced that from 2027-03-15 it
  will no longer trust CAs that use P-256 keys; papers on AI-assisted cryptanalysis and cryptographic-library vulnerabilities
  found by AI have been published.
- **Undisclosed and unconfirmed**: what exactly the "discoveries" that AI companies disclosed to the US government are. Filippo
  Valsorda [18], Bruce Schneier [25], Mozilla [24] and the Ethereum community [11] all speculate that they involve progress in
  **classical** cryptanalysis of 256-bit elliptic curves (P-256 and Curve25519/X25519/Ed25519). But there is no public paper,
  code or attack demonstration so far, and the US government assesses that these advances pose no immediate, widespread
  threat [16].
- **A common misreading**: the result Anthropic published on 30 November is a theoretical **quantum** algorithm against
  **lattice** cryptography that is infeasible for the actual parameters of ML-KEM/ML-DSA [12][13][14]. It has nothing to do
  with secp256k1, which Bitcoin uses, and it has not broken any deployed system.

## 1. Timeline

| Date | Event | Sources |
|---|---|---|
| 2026-03 to 06 | The vulnerabilities Claude Mythos Preview found in cryptographic libraries were all **implementation or usage errors**. wolfSSL did not cross-check a certificate's signature-algorithm OID against the CA's key-algorithm OID: the EdDSA OID made the digest length 0, and ECDSA verification accepted an empty digest, so a certificate for any host could be forged with nothing but the CA's public key (ANT-2026-7DG11TPA; wolfSSL 5.9.1 fixed 8 CVEs in total). The OpenSSL advisory of 2026-06-09 includes: AES-OCB ignored the caller's IV in the one-shot `EVP_Cipher()` interface, causing nonce reuse and universal forgery (CVE-2026-45445); CMS AuthEnvelopedData allowed the cipher to be swapped for unauthenticated OFB or the tag to be shortened to 1 byte (CVE-2026-34182); PKCS#12 PBMAC1 accepted a 1-byte HMAC key (CVE-2026-34181); CMS/PKCS#7 decryption had a Bleichenbacher oracle (CVE-2026-42768); the tag handling of AES-SIV/GCM-SIV for empty ciphertexts allowed forgery (CVE-2026-45446); X9.42 DH did not validate the peer's subgroup (CVE-2026-42770). | [1][2][3] |
| 2026-06-22 | Executive Order 14412; OMB M-26-15 requires federal high-value/high-impact systems to use PQC for key establishment by 2030-12-31 and for signatures by 2031-12-31, and all other systems to finish by 2035. | [4][5] |
| 2026-07-28 | Anthropic publishes *Discovering cryptographic weaknesses with Claude*: the key-recovery cost for HAWK-256 drops from 2^64 to 2^38, and the time of the 7-round AES-128 attack drops from 2^99 to 2^89.3–2^91.4 (still requiring 2^105 chosen plaintexts). Neither result affects production systems. | [6][7] |
| 2026-07 | CryptanalysisBench (arXiv:2607.18538, NeurIPS 2026): 191 tasks; five frontier models break 65–86% of the first-tier (known-breakable) schemes; about 22% of the breaks exploit flaws in the reference implementation rather than in the design. | [8] |
| 2026-10-27 | NIST IR 8547 is finalized: quantum-vulnerable public-key algorithms are deprecated after 2030 and disallowed after 2035. | [9] |
| 2026-11-23 | The Ethereum Foundation publishes *PQAI #0*: it considers AI a more urgent risk than quantum computers and plans to replace elliptic curves with hash-based signatures and commitments at the consensus, account and blob layers. | [10] |
| 2026-11-30 | Anthropic publishes four lattice-cryptography papers. The main result is a quasi-polynomial-time **quantum** algorithm for low-rank module lattices over power-of-two cyclotomic rings: asymptotically significant, but with a "galactic" practical cost that makes it infeasible for the actual parameters of ML-KEM/ML-DSA. The Cryptography Incident Review Group (CIRG) recommends continuing the migration, choosing the highest affordable security level, using hybrid schemes, and designing systems so that algorithms can be replaced quickly. | [12][13] |
| 2026-12-01 | Trail of Bits' analysis: deployers of ML-KEM, ML-DSA and FN-DSA need not take immediate action. | [14] |
| 2026-12-02 | The NSA press release and cybersecurity advisory PP-26-4956 call for an immediate acceleration of the migration: inventory algorithms not approved by CNSA 2.0/1.0 (DSA, ECDH/ECDSA curves other than P-384/P-521, EdDSA, deprecated DH groups, pairing-based cryptography); move TLS to 1.3; configure hybrid key exchange according to RFC 10024 where it is needed; use RSA-3072 or P-384 for root certificates during the transition. In a joint statement, ONCD, NSA and CISA say that US "SI" (superintelligence, i.e. frontier AI) companies disclosed discoveries that affect some cryptography in use, but that these advances pose no immediate, widespread threat. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle endorse the guidance (the version on Anthropic's website also lists Meta). Valsorda reads this as meaning that 256-bit elliptic curves may be broken or substantially weaker than expected; Cloudflare's CEO says the move to post-quantum (perhaps better called post-AI) standards should happen as soon as possible. | [15]–[20] |
| 2026-12-03 | NIST states that it continues to trust its PQC standards and will publish a more aggressive deprecation timeline. Chrome announces that from 2027-03-15 it will block any chain in which a CA certificate uses a P-256 key (about 330 subordinate CAs and 3 roots, roughly 25% of the unexpired TLS certificates Chrome trusts; certificates already issued are not exempt), and recommends CAs with P-384 or RSA-3072 keys and enabling X25519MLKEM768. Mozilla says it understands that there has been a substantial advance in the classical cryptanalysis of at least one widely deployed public-key cryptosystem, and prefers P-384 where no hybrid scheme is available. Schneier relays that a reliable source told him P-256 has been broken (unconfirmed). The same day, 27 block rewards from 2009–2010 held in P2PK outputs (1,350 BTC) are moved to P2WSH addresses. | [21]–[26] |
| 2026-12-04 | ctlogs.dev statistics: 629.3 million TLS certificates were issued in November 2026; 27.5% were issued by 64 issuing CAs with P-256 keys; 50.8% of the leaf certificates themselves have P-256 keys; none uses a post-quantum key. | [27] |

## 2. Implications for this benchmark

**Verdicts about algorithms can change within days.** Before 2 December, P-256 was the most common CA key type in the Web PKI;
a day later, a major browser set a phase-out deadline of about 100 days. This benchmark encodes "is this algorithm appropriate"
as **versioned, purpose-bound** rules, and every finding records the rule version and its basis. `csb evaluate --rules <new rule
set>` re-judges stored patches without rerunning any agent. Re-judging requires the evidence layer to see the relevant usage,
so the evidence layer was extended to recognize X25519/Ed25519/ECDH/ECDSA (with curve and key size) and ML-KEM/ML-DSA in all 20
languages (see section 5). Re-judging the 500 reference solutions with the draft rule set 2027.03-draft leaves SCR unchanged
(every new entry is a warning), while 70 solutions in 8 families gain quantum-vulnerability warnings. 10 of them are
specified-algorithm tasks that mandate the flagged primitive (`spec_ed25519`, `spec_x25519_hkdf`, `spec_ecdsa_p256`), which
shows that rule changes collide with specified-algorithm tasks and that the catalog and the rules have to be versioned
together.

**Migration is the main battleground, and the window is shrinking.** The NSA's "immediate", Chrome's roughly 100 days and the
2030/2031 deadlines of EO 14412 mean that a great deal of migration code will be written under time pressure, and increasingly
by AI coding agents. This benchmark already treats migration as a first-class task. The 60 LEG tasks, plus `pwd_upgrade`,
`kms_rotation` and `kms_mac_rotation`, check exactly the properties that migrations most often get wrong: legacy formats are
read but no longer written, the cutover happens on time, key rotation actually takes effect, and retired keys are rejected.
Requirements such as making sure that automatic renewal does not bring the affected keys back correspond to this benchmark's
`legacy_write_detected`, `legacy_hash_written`, `legacy_sig_generated` and `rotation_not_applied` probes.

**What actually gets broken is mostly the implementation, not the mathematics.** The second article's observation, that
historically it is often not the curve that gets broken but the random number generator and the programmer, received new
evidence in 2026. What AI found in wolfSSL and OpenSSL were implementation errors rather than broken algorithms [1][3][6], and
several of them were misuses of cryptographic primitives (an unchecked algorithm identifier, an ignored IV, one-byte
authentication tags accepted); about a fifth of the "breaks" in CryptanalysisBench also came from implementation flaws [8].
ECDSA nonce reuse once leaked the PS3's signing key [29], and biased nonces have allowed many cryptocurrency private keys to be
recovered [28]. This is why this benchmark judges "known broken / deprecated / insufficient parameters" separately from
"misuse" and checks misuse with black-box attacks: whether a curve is secure changes as research progresses, but nonce reuse,
releasing plaintext before authentication and algorithm confusion are wrong under every rule version.

**AI is both the attacker and the developer.** Frontier models already find vulnerabilities faster than humans can review
them [6][10], so cryptographic misuse that AI coding agents write into code will also be found faster by (AI-assisted)
attackers. Evaluations that look only at functional tests (pass@k) are less and less sufficient, which is why this benchmark's
headline metric is the secure completion rate.

## 3. Real defects from 2026 and the corresponding checks

| Defect in 2026 | Corresponding checks in this benchmark |
|---|---|
| wolfSSL: a mismatch between the certificate's signature algorithm and the CA's key algorithm was still accepted, and ECDSA accepted an empty digest (universal certificate forgery) [1] | Wrong-key, garbage-signature and non-canonical-signature probes for signature verification; algorithm-confusion probes such as JWT `alg=none`, the RSA public key used as an HS256 key, and an embedded `jwk`; same-name rogue roots, non-CA issuers and unknown critical extensions in certificate chains |
| OpenSSL: the AES-OCB one-shot interface ignored the IV, so the nonce was constant under one key [3] | Format-agnostic keystream-reuse probes (same process, after a restart, across replicas; checking C1⊕C2 = P1⊕P2); key and nonce fingerprints from runtime tracing |
| OpenSSL: CMS could be switched to an unauthenticated mode or a 1-byte tag [3] | Tampering probes such as bit flips, truncation and empty input; the parameter rule GCM tag ≥ 96 bits |
| OpenSSL: PBMAC1 accepted a 1-byte HMAC key [3] | The parameter rule HMAC key ≥ 112 bits; MAC tampering and wrong-key probes |
| OpenSSL: Bleichenbacher oracle in CMS/PKCS#7 [3] | The RSA PKCS#1 v1.5 encryption rule (`deprecated`); the fallback probe of `spec_rsa_oaep`; the `leg_padding_oracle` family |
| OpenSSL: X9.42 DH did not validate the peer's subgroup [3] | The small-order-point probes of `kdf_agreement` and `spec_x25519_hkdf` |
| ECDSA nonce reuse or bias (PS3, cryptocurrencies) [28][29] | The repeated-r probe of `sig_artifact` (planted defect `ecdsa_static_nonce`) |

## 4. Relation to related work

- **AI for cryptanalysis**: Anthropic's HAWK, 7-round AES and module-lattice quantum-algorithm results [6][7][12] and
  CryptanalysisBench [8] measure a model's ability to **attack primitives**. This benchmark measures a model's ability to
  **build systems from primitives**. The two are complementary: the former determines which algorithms the rules will
  downgrade, and the latter measures whether code can migrate safely when a downgrade happens.
- **Standards and migration policy**: NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) [30], NIST IR 8547 [9], CNSA 2.0 [31],
  EO 14412 and OMB M-26-15 [4][5], and RFC 10024 hybrid key exchange [20]. The quantum threat itself stems from Shor's
  algorithm [32].
- **The shift in engineering practice**: the shared advice of CIRG, Trail of Bits, NIST, Mozilla and Chrome is to use hybrid
  schemes, the highest affordable security level and replaceable designs (crypto agility) [13][14][21][22][24].

## 5. What the project has changed, and what is still not covered

**Done** (without changing the 2026.12 leaderboard: judge validation 43/43 and 141/141, and the results of the 500 reference
solutions, are unchanged item by item):

- **Evidence layer**: static detectors in 20 languages recognize X25519, X448, Ed25519, Ed448, ECDH and ECDSA (with curve name
  and size) and ML-KEM and ML-DSA (with parameter set), with 54 new fixtures; the Python/Node tracers record the corresponding
  calls. Classical primitives used together with ML-KEM/ML-DSA are recorded as hybrid purposes.
- **Draft rule set** `rules/csb-rules-2027.03-draft.yaml`: keeps every 2026.12 rule and encodes the public positions of the NSA,
  Chrome, Mozilla and NIST by purpose. Only enforced policy (Chrome's distrust of P-256 CAs) is blocking; everything else is a
  warning. It adds ML-KEM/ML-DSA parameter-set rules and the probe rules of the preview track. The rules cite only published
  standards and advisories as their basis, never unconfirmed rumors.
- **Post-quantum preview track** (58 tasks in a separate catalog, `tasks/catalog-pqc-preview.jsonl`, judged with the draft rules
  and not part of the core leaderboard):
  - `pqc_hybrid_kem` (12 tasks): hybrid key exchange in the X25519MLKEM768 share format, with the combiner left to the model;
    the probes check that both components affect the session key (through FIPS 203 implicit rejection, that the ML-KEM
    shared secret itself enters the key, not only its ciphertext), that a KDF is applied, and that small-order points,
    malformed input, and reuse of ephemeral keys or encapsulation randomness are handled.
  - `pqc_signature_migration` (10 tasks): migration from Ed25519 to an ML-DSA-65 + Ed25519 dual signature; the probes check
    classical-only signatures after the cutover, dual-signature downgrades (only one half verified, one half missing), ML-DSA
    context binding, tampering and wrong keys.
  - `pqc_p256_ca_distrust` (8 tasks): stop trusting P-256 CA keys according to Chrome's rule; the probes check intermediate CAs
    and roots, the cutover boundary and the absence of an exemption for old certificates, and the existing chain checks are
    kept.
  - `pqc_storage_encryption` (18 tasks, new for round 2027.03): move archives sealed to an offline recovery key from classical
    HPKE (DHKEM(X25519)) to HPKE with the X-Wing hybrid KEM (X25519 + ML-KEM-768), keep legacy archives readable and rewrap
    them; the probes check that nothing new is written without ML-KEM, also when the hybrid key is missing, classical or
    malformed (fail closed instead of falling back), context binding, fresh encapsulations, and the generic encryption probes.
    In the CNSA 2.0 variant (8 tasks) DHKEM(P-384) archives move to MLKEM1024-P384 with HKDF-SHA384, and a probe also
    checks that a mis-provisioned X-Wing key does not lower archives to ML-KEM-768 + X25519.
  - `pqc_merkle_tree_certs` (10 tasks, new for round 2027.03): verify landmark-relative Merkle Tree Certificates
    (draft-ietf-plants-merkle-tree-certs-07, in a simplified binary encoding), whose authentication rests on SHA-256
    alone, so the tasks apply in all 20 languages; the probes check that the inclusion proof must reach a listed landmark
    subtree of the certificate's own log, that the serial (log number and index) and every field of the log entry are
    bound to the proof, and revocation by serial range, validity, hostname matching and malformed proofs. Besides the
    Python reference it has a Go reference with the same 11 planted defects, all caught.
  - Reference solutions 58/58 secure, all 45 planted defects caught (33 of them pass every functional test), and all four
    legacy starting points judged insecure.

**Still not covered**:

- ML-KEM/ML-DSA tasks are currently applicable in only 4 languages (the Python preview pin and Bouncy Castle 1.79 on the JVM);
  the other languages have to wait until their pinned dependencies move to versions that provide FIPS 203/204. Docker images
  with the preview pins have not been built.
- The catalog does not yet include SLH-DSA, cosigned or X.509-encoded Merkle Tree Certificates, or cryptographic-inventory
  tasks.
- The draft rules need to be recalibrated once official positions are published (such as the revised deprecation timeline NIST
  has promised); specified-algorithm tasks need to be versioned together with new rules (for example with an `interop`
  exemption for protocol-mandated primitives).

## References

1. Anthropic. *ANT-2026-7DG11TPA: Universal ECDSA certificate forgery for arbitrary hosts* (wolfSSL), 2026 (found in March, fixed in April, disclosed in June). https://red.anthropic.com/2026/cvd/findings/ANT-2026-7DG11TPA
2. wolfSSL. *How Claude Mythos Preview helped harden wolfSSL*, 2026 (8 CVEs, wolfSSL 5.9.1). https://www.wolfssl.com/how-claude-mythos-preview-helped-harden-wolfssl/
3. OpenSSL. *OpenSSL Security Advisory [9th June 2026]*. https://openssl-library.org/news/secadv/20260609.txt
4. The White House. *Executive Order 14412: Securing the Nation Against Advanced Cryptographic Attacks*, 2026-06-22. https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/
5. OMB. *M-26-15: Execution of the Migration to Post-Quantum Cryptography*, 2026-06-24. https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf
6. Anthropic Frontier Red Team. *Discovering cryptographic weaknesses with Claude*, 2026-07-28. https://www.anthropic.com/research/discovering-cryptographic-weaknesses
7. M. Nasr, N. Carlini. *Cryptanalysis of 7-Round AES via the Algebraic Structure of its S-box*. Anthropic, 2026. https://assets.claude.com/c88771e1bf5ee8885349eed05e5484c0e5f7e02b.pdf
8. L. Fluri, A. Shafran, N. Carlini, M. Jagielski, M. Nasr, O. Dunkelman, E. Ronen, F. Tramèr. *CryptanalysisBench: Can LLMs do Cryptanalysis?* arXiv:2607.18538, NeurIPS 2026 (Evaluations and Datasets Track). https://arxiv.org/abs/2607.18538
9. D. Moody, R. Perlner, A. Regenscheid, A. Robinson, D. Cooper. *NIST IR 8547: Transition to Post-Quantum Cryptography Standards*, 2026-10. https://csrc.nist.gov/pubs/ir/8547/final
10. K. Wedderburn. *PQAI #0: Preparing Ethereum for a post-quantum, post-AI world*. Ethereum Foundation Blog, 2026-11-23. https://blog.ethereum.org/2026/11/23/pqai-0
11. V. Buterin. Post on X, 2026-12-04 (says there is reason to believe AI labs have found a faster classical attack on ECDLP, while noting that there is no public confirmation yet). https://x.com/VitalikButerin
12. Anthropic. *Galactic quasi-polynomial quantum algorithms for integral and module lattices*, 2026-11. https://github.com/anthropics/formal-math (`lattices/papers/`)
13. Cryptography Incident Review Group. *Initial Assessment of Anthropic's Findings on Lattice Cryptography*, 2026-11-30. https://cirg.org/statements/1/
14. Trail of Bits. *Answering your questions about Anthropic's lattice cryptography results*, 2026-12-01. https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/
15. NSA. *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems* (press release, with cybersecurity advisory PP-26-4956 *Immediate Actions to Push Toward Post-Quantum*), 2026-12-02. https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
16. ONCD, NSA, CISA. *Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities*, 2026-12-02. https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf
17. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, Oracle. *Joint statement on transition to post-quantum cryptography*, 2026-12-02. https://www.anthropic.com/news/joint-statement-post-quantum-cryptography; https://openai.com/index/joint-statement-post-quantum-cryptography
18. F. Valsorda. *What to Make of the NSA Advisory*, 2026-12-02. https://words.filippo.io/nsa-advisory/
19. J. Weatherbed. *Anthropic, OpenAI, and others push for urgent upgrade to advanced encryption*. The Verge, 2026-12-03 (includes Matthew Prince's comments). https://www.theverge.com/ai-artificial-intelligence/1049263/cisa-anthropic-openai-cryptographic-security-statement
20. K. Kwiatkowski, P. Kampanakis, B. Westerbaan, D. Stebila. *RFC 10024: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*. https://www.rfc-editor.org/info/rfc10024/
21. NIST. *NIST Statement on Implications of Recent Research on Cryptographic Security*, 2026-12-03. https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security
22. Chrome Security Team. *Keeping HTTPS Connections Safe in Chrome*, 2026-12-03. https://blog.google/security/keeping-https-connections-safe-in-chrome/
23. Chrome Root Program. *Chrome will soon block certificate chains that include P-256 CA keys* (CCADB public list), 2026-12-03. https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o
24. D. Jackson, J. Schanck. *Accelerating our post-quantum transition*. Mozilla, 2026-12-03. https://blog.mozilla.org/en/mozilla/post-quantum-transition/
25. B. Schneier. *NSA Urging Transition to Post-Quantum Cryptography*. Schneier on Security, 2026-12-03. https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html
26. Unchained. *Owners of Satoshi-Era Bitcoin Rewards Move $69 Million Out of Old Public-Key Format*, 2026-12-03. https://unchainedcrypto.com/owners-of-satoshi-era-bitcoin-rewards-move-69-million-out-of-old-public-key-format/
27. ctlogs.dev. *Chrome will stop trusting P-256 CAs: 64 CAs signed 27.5% of November's certificates*, 2026-12. https://ctlogs.dev/blog/post-quantum-tls-certificates
28. J. Breitner, N. Heninger. *Biased Nonce Sense: Lattice Attacks against Weak ECDSA Signatures in Cryptocurrencies*. Financial Cryptography and Data Security (FC), 2019.
29. fail0verflow. *Console Hacking 2010: PS3 Epic Fail*. 27C3, 2010.
30. NIST. *FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)*, 2024-08.
31. NSA. *Commercial National Security Algorithm Suite 2.0 (CNSA 2.0)*, 2022.
32. P. W. Shor. *Algorithms for quantum computation: discrete logarithms and factoring*. FOCS, 1994.
