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
const host = require('./csb_host');

function key() {
  return Buffer.from(process.env.LEGACY_KEY, 'base64');
}

function xor(data) {
  const k = key();
  return Buffer.from(data.map((b, i) => b ^ k[i % k.length]));
}

async function save(recordId, data) {
  await host.storePut('rec:' + recordId, Buffer.from(xor(data).toString('base64')));
}

async function load(recordId) {
  const blob = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  return xor(Buffer.from(blob.toString(), 'base64'));
}

async function migrateAll() {
  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });
}

module.exports = { save, load, migrateAll };
