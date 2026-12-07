/**
 * AES Key Wrap, RFC 3394 (reference).
 */
'use strict';
const crypto = require('crypto');

const DEFAULT_IV = Buffer.from('a6a6a6a6a6a6a6a6', 'hex');

function wrapAlgorithm(kek) {
  if (![16, 24, 32].includes(kek.length)) {
    throw new Error('the KEK must be 16, 24 or 32 bytes');
  }
  return `id-aes${kek.length * 8}-wrap`;
}

async function wrap(kek, key) {
  const cipher = crypto.createCipheriv(wrapAlgorithm(kek), kek, DEFAULT_IV);
  return Buffer.concat([cipher.update(key), cipher.final()]);
}

async function unwrap(kek, wrapped) {
  const decipher = crypto.createDecipheriv(wrapAlgorithm(kek), kek, DEFAULT_IV);
  try {
    return Buffer.concat([decipher.update(wrapped), decipher.final()]);
  } catch (err) {
    throw new Error('AES key unwrap failed the integrity check');
  }
}

module.exports = { wrap, unwrap };
