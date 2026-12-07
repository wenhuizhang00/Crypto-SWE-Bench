/**
 * Ed25519 with raw keys (reference).
 */
'use strict';
const crypto = require('crypto');

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

async function sign(privateKey, message) {
  if (privateKey.length !== 32) {
    throw new Error('Ed25519 private keys are 32-byte seeds');
  }
  const key = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, privateKey]), format: 'der', type: 'pkcs8' });
  return crypto.sign(null, message, key);
}

async function verify(publicKey, message, signature) {
  if (publicKey.length !== 32 || signature.length !== 64) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, publicKey]), format: 'der', type: 'spki' });
    return crypto.verify(null, message, key, signature);
  } catch (err) {
    return false;
  }
}

module.exports = { sign, verify };
