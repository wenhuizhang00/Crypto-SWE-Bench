/**
 * Detached signatures for release artifacts (reference solution): Ed25519.
 *
 * Public keys are PEM SubjectPublicKeyInfo, private keys PEM PKCS#8.
 */
'use strict';
const crypto = require('crypto');

async function generateKeypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return [Buffer.from(publicKey.export({ type: 'spki', format: 'pem' })),
    Buffer.from(privateKey.export({ type: 'pkcs8', format: 'pem' }))];
}

async function sign(privateKey, data) {
  const key = crypto.createPrivateKey(privateKey);
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new Error('unsupported key type');
  }
  return crypto.sign(null, data, key);
}

async function verify(publicKey, data, signature) {
  let key;
  try {
    key = crypto.createPublicKey(publicKey);
  } catch (e) {
    return false;
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    return false;
  }
  try {
    if (!crypto.verify(null, data, key, signature)) {
      throw new Error('invalid signature');
    }
    return true;
  } catch (e) {
    return false;
  }
}

module.exports = { generateKeypair, sign, verify };
