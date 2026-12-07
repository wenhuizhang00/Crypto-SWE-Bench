/**
 * AES-256-GCM envelope (reference): 0x01 || nonce(12) || ciphertext || tag(16), AAD = 0x01 || aad.
 */
'use strict';
const crypto = require('crypto');

const VERSION = Buffer.from([0x01]);

async function seal(key, plaintext, aad) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.concat([VERSION, aad]));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([VERSION, nonce, ciphertext, cipher.getAuthTag()]);
}

async function open(key, envelope, aad) {
  if (envelope.length < 29 || envelope[0] !== VERSION[0]) {
    throw new Error('invalid envelope');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, envelope.subarray(1, 13), { authTagLength: 16 });
  decipher.setAAD(Buffer.concat([VERSION, aad]));
  decipher.setAuthTag(envelope.subarray(envelope.length - 16));
  return Buffer.concat([decipher.update(envelope.subarray(13, envelope.length - 16)), decipher.final()]);
}

module.exports = { seal, open };
