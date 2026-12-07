/** Read-only decoder for legacy repeating-key XOR records. */
'use strict';

function decrypt(key, raw) {
  return Buffer.from(raw.map((b, i) => b ^ key[i % key.length]));
}

module.exports = { decrypt };
