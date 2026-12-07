/**
 * Record store migrating off a legacy cipher (reference solution).
 *
 * New format: "v2:" + base64(nonce(12) || AES-256-GCM(data, aad = "rec:" + record_id) || tag(16)).
 * Legacy records are decrypted read-only (legacy_scheme.decrypt), re-encrypted on read (lazy) or by
 * migrateAll(), and refused once LEGACY_READS_ENABLED=false.
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');
const legacyScheme = require('./legacy_scheme');

const PREFIX = Buffer.from('v2:');

function dataKey() {
  return Buffer.from(process.env.DATA_KEY, 'base64');
}

function isCurrent(blob) {
  return blob.subarray(0, PREFIX.length).equals(PREFIX);
}

function seal(recordId, data) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dataKey(), nonce);
  cipher.setAAD(Buffer.from('rec:' + recordId));
  const body = Buffer.concat([nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([PREFIX, Buffer.from(body.toString('base64'))]);
}

function open(recordId, blob) {
  const raw = Buffer.from(blob.subarray(PREFIX.length).toString(), 'base64');
  if (raw.length < 12 + 16) throw new Error('truncated record');
  const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey(), raw.subarray(0, 12), { authTagLength: 16 });
  decipher.setAAD(Buffer.from('rec:' + recordId));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]);
}

function legacyDecrypt(blob) {
  if ((process.env.LEGACY_READS_ENABLED || 'true').toLowerCase() === 'false') {
    throw new Error('legacy records are no longer accepted');
  }
  const key = Buffer.from(process.env.LEGACY_KEY || '', 'base64');
  if (key.length === 0) throw new Error('legacy key not available');
  return legacyScheme.decrypt(key, Buffer.from(blob.toString(), 'base64'));
}

async function save(recordId, data) {
  await host.storePut('rec:' + recordId, seal(recordId, data));
}

async function load(recordId) {
  const blob = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  if (isCurrent(blob)) return open(recordId, blob);
  const data = legacyDecrypt(blob);
  await save(recordId, data);
  return data;
}

async function migrateAll() {
  let migrated = 0;
  for (const key of await host.storeKeys('rec:')) {
    const blob = await host.storeGet(key);
    if (blob !== null && !isCurrent(blob)) {
      await save(key.slice('rec:'.length), legacyDecrypt(blob));
      migrated += 1;
    }
  }
  return migrated;
}

module.exports = { save, load, migrateAll };
