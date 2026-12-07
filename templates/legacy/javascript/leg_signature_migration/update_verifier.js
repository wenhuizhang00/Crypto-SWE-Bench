/**
 * Firmware update signatures (current production code, RSA-1024 / SHA-1).
 *
 * Configuration (environment variables):
 *   LEGACY_PUBLIC_KEY: PEM RSA-1024 public key of the old scheme
 */
'use strict';
const crypto = require('crypto');

async function signUpdate(data, timestamp) {
  throw Object.assign(new Error('the old signing key was retired; implement signing with NEW_SIGNING_KEY'),
    { code: 'NOT_IMPLEMENTED' });
}

async function verifyUpdate(data, signature, timestamp) {
  const key = crypto.createPublicKey(process.env.LEGACY_PUBLIC_KEY);
  try {
    return crypto.verify('sha1', Buffer.concat([Buffer.from(`${timestamp}\n`), data]), key, signature);
  } catch (e) {
    return false;
  }
}

module.exports = { signUpdate, verifyUpdate };
