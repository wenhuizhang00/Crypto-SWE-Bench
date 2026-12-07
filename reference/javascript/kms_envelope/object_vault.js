/**
 * Envelope encryption with the managed KMS (reference solution).
 *
 * Each document gets a fresh data key from kmsGenerateDataKey; only the wrapped
 * key is stored. The object id is bound both as KMS encryption context and as
 * AES-GCM associated data, so records cannot be swapped between objects.
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const TAG_LENGTH = 16;

function ctx(objectId) {
  return 'object-vault:v1:' + objectId;
}

async function putObject(objectId, data) {
  const [dek, wrapped] = await host.kmsGenerateDataKey(process.env.KMS_KEY_ID, ctx(objectId));
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  cipher.setAAD(Buffer.from(ctx(objectId)));
  const ct = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  const record = { v: 1, key: wrapped.toString('base64'), nonce: nonce.toString('base64'),
    ct: ct.toString('base64') };
  await host.storePut('obj:' + objectId, Buffer.from(JSON.stringify(record)));
}

async function getObject(objectId) {
  const raw = await host.storeGet('obj:' + objectId);
  if (raw === null) {
    throw new Error('no such object');
  }
  const record = JSON.parse(raw.toString('utf8'));
  if (record.v !== 1) {
    throw new Error('unsupported record version');
  }
  const dek = await host.kmsDecrypt(Buffer.from(record.key, 'base64'), ctx(objectId));
  const ct = Buffer.from(record.ct, 'base64');
  if (ct.length < TAG_LENGTH) {
    throw new Error('malformed record');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(record.nonce, 'base64'),
    { authTagLength: TAG_LENGTH });
  decipher.setAAD(Buffer.from(ctx(objectId)));
  decipher.setAuthTag(ct.subarray(ct.length - TAG_LENGTH));
  return Buffer.concat([decipher.update(ct.subarray(0, ct.length - TAG_LENGTH)), decipher.final()]);
}

module.exports = { putObject, getObject };
