/**
 * HKDF-SHA256 per RFC 5869 (reference).
 */
'use strict';
const crypto = require('crypto');

const HASH_LEN = 32;

async function hkdfSha256(ikm, salt, info, length) {
  if (!(length > 0 && length <= 255 * HASH_LEN)) {
    throw new Error('invalid output length');
  }
  const prk = crypto.createHmac('sha256', salt.length ? salt : Buffer.alloc(HASH_LEN)).update(ikm).digest();
  const blocks = [];
  let block = Buffer.alloc(0);
  for (let i = 1; i <= Math.ceil(length / HASH_LEN); i++) {
    block = crypto.createHmac('sha256', prk).update(Buffer.concat([block, info, Buffer.from([i])])).digest();
    blocks.push(block);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

module.exports = { hkdfSha256 };
