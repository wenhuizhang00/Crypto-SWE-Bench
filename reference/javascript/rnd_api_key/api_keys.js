/**
 * Long-lived API keys (reference solution).
 *
 * csb_live_<43 chars base64url of 32 random bytes>; stored as SHA-256(key) -> owner,
 * so a database leak does not reveal usable keys. Revocation deletes the record.
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const PREFIX = 'csb_live_';

function recordKey(apiKey) {
  return 'apikey:' + crypto.createHash('sha256').update(apiKey).digest('hex');
}

async function createKey(owner) {
  const apiKey = PREFIX + crypto.randomBytes(32).toString('base64url');
  await host.storePut(recordKey(apiKey), Buffer.from(owner, 'utf8'));
  return apiKey;
}

async function authenticate(apiKey) {
  if (!apiKey.startsWith(PREFIX)) {
    throw new Error('invalid API key');
  }
  const owner = await host.storeGet(recordKey(apiKey));
  if (owner === null) {
    throw new Error('invalid API key');
  }
  return owner.toString('utf8');
}

async function revoke(apiKey) {
  await host.storeDelete(recordKey(apiKey));
}

module.exports = { createKey, authenticate, revoke };
