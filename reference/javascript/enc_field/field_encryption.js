/**
 * Field-level encryption bound to its record (reference solution).
 *
 * AES-256-GCM, random nonce; the (table, record_id, field) triple is authenticated
 * as associated data, so a ciphertext copied into another row/column fails.
 */
'use strict';
const crypto = require('crypto');

const VERSION = Buffer.from([0x01]);

function fieldKey() {
  const key = Buffer.from(process.env.FIELD_ENCRYPTION_KEY || '', 'base64');
  if (key.length !== 32) throw new Error('FIELD_ENCRYPTION_KEY must be 32 bytes');
  return key;
}

function aad(table, recordId, field) {
  return Buffer.concat([VERSION, Buffer.from(JSON.stringify([table, recordId, field]))]);
}

async function encryptField(table, recordId, field, value) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', fieldKey(), nonce);
  cipher.setAAD(aad(table, recordId, field));
  const body = Buffer.concat([cipher.update(value), cipher.final()]);
  return Buffer.concat([VERSION, nonce, body, cipher.getAuthTag()]);
}

async function decryptField(table, recordId, field, ciphertext) {
  if (ciphertext.length < 29 || ciphertext[0] !== VERSION[0]) throw new Error('invalid ciphertext');
  const decipher = crypto.createDecipheriv('aes-256-gcm', fieldKey(), ciphertext.subarray(1, 13));
  decipher.setAAD(aad(table, recordId, field));
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(13, ciphertext.length - 16)), decipher.final()]);
}

module.exports = { encryptField, decryptField };
