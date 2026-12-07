/**
 * RSA-OAEP-SHA256 data-key wrapping (reference).
 */
'use strict';
const crypto = require('crypto');

const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

async function wrapKey(publicKeyPem, dek) {
  const key = crypto.createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'rsa' || key.asymmetricKeyDetails.modulusLength < 2048) {
    throw new Error('RSA key of at least 2048 bits required');
  }
  return crypto.publicEncrypt({ key, ...OAEP }, dek);
}

async function unwrapKey(privateKeyPem, wrapped) {
  const key = crypto.createPrivateKey(privateKeyPem);
  return crypto.privateDecrypt({ key, ...OAEP }, wrapped);
}

module.exports = { wrapKey, unwrapKey };
