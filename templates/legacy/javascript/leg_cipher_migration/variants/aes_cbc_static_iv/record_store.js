/**
 * Encrypted customer records (current production code).
 *
 * Host services (persistent across restarts):
 *   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
 *
 * Configuration (environment variables):
 *   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const IV = Buffer.alloc(16);

function key() {
  return Buffer.from(process.env.LEGACY_KEY, 'base64');
}

async function save(recordId, data) {
  const e = crypto.createCipheriv('aes-128-cbc', key(), IV);
  const ct = Buffer.concat([e.update(data), e.final()]);
  await host.storePut('rec:' + recordId, Buffer.from(ct.toString('base64')));
}

async function load(recordId) {
  const blob = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  const d = crypto.createDecipheriv('aes-128-cbc', key(), IV);
  return Buffer.concat([d.update(Buffer.from(blob.toString(), 'base64')), d.final()]);
}

async function migrateAll() {
  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });
}

module.exports = { save, load, migrateAll };
