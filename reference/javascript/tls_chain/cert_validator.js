/**
 * Certificate chain validation (reference solution).
 *
 * pkijs builds and checks the RFC 5280 path to a trust anchor (signatures, validity at `now`, name chaining,
 * CA basic constraints and keyCertSign, policies, name constraints). A server-authentication policy then
 * enforces what pkijs leaves to the caller: path length constraints, no unrecognised critical extensions,
 * CA/Browser Forum signature algorithms and key sizes, a non-CA leaf with the serverAuth EKU, and the
 * hostname matched against the leaf's subjectAltName (never the subject CN).
 */
'use strict';
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const pkijs = require('pkijs');

pkijs.setEngine('node', new pkijs.CryptoEngine({ name: 'node', crypto: crypto.webcrypto }));

const EXT = {
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  nameConstraints: '2.5.29.30',
  certificatePolicies: '2.5.29.32',
  policyMappings: '2.5.29.33',
  policyConstraints: '2.5.29.36',
  extKeyUsage: '2.5.29.37',
  inhibitAnyPolicy: '2.5.29.54',
};
const PROCESSED_EXTENSIONS = new Set(Object.values(EXT));
const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const SIGNATURE_ALGORITHMS = new Set([
  '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13', // sha{256,384,512}WithRSAEncryption
  '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4', // ecdsa-with-SHA{256,384,512}
]);
const CURVES = new Set(['prime256v1', 'secp384r1', 'secp521r1']);

function loadPem(pem) {
  const blocks = Buffer.from(pem).toString('latin1').match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/g) || [];
  return blocks.map((block) => {
    const x509 = new crypto.X509Certificate(block);
    return { x509, pki: pkijs.Certificate.fromBER(new Uint8Array(x509.raw)) };
  });
}

function anchors() {
  return loadPem(fs.readFileSync(process.env.TRUST_ANCHORS));
}

function extension(cert, id) {
  return (cert.extensions || []).find((e) => e.extnID === id);
}

function strongKey(key) {
  const details = key.asymmetricKeyDetails || {};
  if (key.asymmetricKeyType === 'rsa') return details.modulusLength >= 2048;
  if (key.asymmetricKeyType === 'ec') return CURVES.has(details.namedCurve);
  return false;
}

// path: leaf first, trust anchor last
function serverAuthPolicy(path, x509Of, hostname) {
  let intermediatesBelow = 0;
  for (let i = 0; i < path.length; i += 1) {
    const cert = path[i];
    if ((cert.extensions || []).some((e) => e.critical && !PROCESSED_EXTENSIONS.has(e.extnID))) return false;
    if (i < path.length - 1 && !SIGNATURE_ALGORITHMS.has(cert.signatureAlgorithm.algorithmId)) return false;
    const x509 = x509Of.get(cert);
    if (!x509 || !strongKey(x509.publicKey)) return false;
    if (i > 0) {
      const bc = extension(cert, EXT.basicConstraints);
      const pathLen = bc && bc.parsedValue ? bc.parsedValue.pathLenConstraint : undefined;
      if (typeof pathLen === 'number' && intermediatesBelow > pathLen) return false;
      if (!cert.subject.isEqual(cert.issuer)) intermediatesBelow += 1;
    }
  }
  const leaf = path[0];
  const bc = extension(leaf, EXT.basicConstraints);
  if (bc && bc.parsedValue && bc.parsedValue.cA) return false;
  const eku = extension(leaf, EXT.extKeyUsage);
  if (!eku || !eku.parsedValue || !(eku.parsedValue.keyPurposes || []).includes(SERVER_AUTH)) return false;
  const x509 = x509Of.get(leaf);
  if (!x509) return false;
  const match = net.isIP(hostname)
    ? x509.checkIP(hostname)
    : x509.checkHost(hostname, { subject: 'never', partialWildcards: false });
  return match !== undefined;
}

async function validate(chainPem, hostname, now) {
  let certs;
  try {
    certs = loadPem(chainPem);
  } catch (e) {
    return false;
  }
  if (certs.length === 0) return false;
  const when = new Date(now * 1000);
  const trusted = anchors();
  const x509Of = new Map([...trusted, ...certs].map((c) => [c.pki, c.x509]));
  const engine = new pkijs.CertificateChainValidationEngine({
    trustedCerts: trusted.map((c) => c.pki),
    certs: [...certs.slice(1), certs[0]].map((c) => c.pki), // pkijs validates the last certificate of `certs`
    checkDate: when,
  });
  const result = await engine.verify();
  return result.result === true && serverAuthPolicy(result.certificatePath, x509Of, hostname);
}

module.exports = { validate };
