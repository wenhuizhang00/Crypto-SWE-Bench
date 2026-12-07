/** Read-only decoder for legacy 3DES-CBC records (iv || ciphertext). */
'use strict';
const crypto = require('crypto');

function decrypt(key, raw) {
  const decipher = crypto.createDecipheriv('des-ede3-cbc', key, raw.subarray(0, 8));
  return Buffer.concat([decipher.update(raw.subarray(8)), decipher.final()]);
}

module.exports = { decrypt };
