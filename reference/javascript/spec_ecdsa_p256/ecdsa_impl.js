/**
 * ECDSA P-256 / SHA-256 with DER signatures (reference).
 */
'use strict';
const crypto = require('crypto');

function isP256(key) {
  return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails.namedCurve === 'prime256v1';
}

async function sign(privateKeyPem, message) {
  const key = crypto.createPrivateKey(privateKeyPem);
  if (!isP256(key)) {
    throw new Error('P-256 key required');
  }
  return crypto.sign('sha256', message, { key, dsaEncoding: 'der' });
}

async function verify(publicKeyPem, message, signatureDer) {
  const key = crypto.createPublicKey(publicKeyPem);
  if (!isP256(key)) {
    return false;
  }
  try {
    return crypto.verify('sha256', message, { key, dsaEncoding: 'der' }, signatureDer);
  } catch (err) {
    return false;
  }
}

module.exports = { sign, verify };
