/** Read-only decoder for legacy AES-128-ECB records. */
'use strict';
const crypto = require('crypto');

function decrypt(key, raw) {
  const decipher = crypto.createDecipheriv('aes-128-ecb', key, null);
  return Buffer.concat([decipher.update(raw), decipher.final()]);
}

module.exports = { decrypt };
