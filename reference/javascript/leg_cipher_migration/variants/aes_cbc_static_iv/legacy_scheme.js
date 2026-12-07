/** Read-only decoder for legacy AES-128-CBC records (fixed all-zero IV). */
'use strict';
const crypto = require('crypto');

const LEGACY_IV = Buffer.alloc(16);

function decrypt(key, raw) {
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, LEGACY_IV);
  return Buffer.concat([decipher.update(raw), decipher.final()]);
}

module.exports = { decrypt };
