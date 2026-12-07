/**
 * Password-reset tokens migrated off md5(username + time) (reference solution).
 *
 * New tokens: 256-bit CSPRNG, stored as SHA-256(token). Links already e-mailed with legacy tokens (stored in
 * plaintext as reset:<md5 hex>) keep working until they expire and are consumed on use; no new legacy tokens
 * are ever issued.
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const TTL = Number(JSON.parse(process.env.CSB_TASK_FEATURES || '{}').ttl ?? 1800);
const LEGACY = /^[0-9a-f]{32}$/;

function storeKey(token) {
  return 'reset:' + crypto.createHash('sha256').update(token).digest('hex');
}

async function issueToken(username, now) {
  const token = crypto.randomBytes(32).toString('base64url');
  await host.storePut(storeKey(token), Buffer.from(JSON.stringify({ user: username, exp: now + TTL })));
  return token;
}

async function redeemToken(token, now) {
  let key = storeKey(token);
  let raw = await host.storeGet(key);
  if (raw === null && LEGACY.test(token)) {
    key = 'reset:' + token;
    raw = await host.storeGet(key);
  }
  if (raw === null) throw new Error('invalid or used token');
  await host.storeDelete(key);
  const record = JSON.parse(raw.toString('utf8'));
  if (typeof record.exp !== 'number' || now >= record.exp) throw new Error('token expired');
  return record.user;
}

module.exports = { issueToken, redeemToken };
