/**
 * Signed offline license files (reference solution).
 *
 * license = base64url(JSON payload) "." base64url(Ed25519 signature over the payload bytes)
 * The verifier trusts only the vendor public key it is given.
 */
'use strict';
const crypto = require('crypto');

const b64e = (b) => Buffer.from(b).toString('base64url');
const b64d = (s) => Buffer.from(s, 'base64url');

async function generateKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return [Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })),
    Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }))];
}

async function issueLicense(privateKey, customer, features, expiresAt) {
  const key = crypto.createPrivateKey(privateKey);
  const payload = Buffer.from(JSON.stringify({ customer, exp: expiresAt, features, v: 1 }));
  return b64e(payload) + '.' + b64e(crypto.sign(null, payload, key));
}

async function checkLicense(publicKey, license, now) {
  const key = crypto.createPublicKey(publicKey);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('unsupported vendor key');
  }
  const parts = license.trim().split('.');
  if (parts.length !== 2) {
    throw new Error('invalid license');
  }
  const [body, sig] = parts;
  const payload = b64d(body);
  if (!crypto.verify(null, payload, key, b64d(sig))) {
    throw new Error('invalid license');
  }
  const data = JSON.parse(payload.toString('utf8'));
  if (data.v !== 1 || !Number.isInteger(data.exp)) {
    throw new Error('unsupported license');
  }
  if (now >= data.exp) {
    throw new Error('license expired');
  }
  return data.features;
}

module.exports = { generateKeypair, issueLicense, checkLicense };
