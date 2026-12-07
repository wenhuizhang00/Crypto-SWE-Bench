/**
 * Single-use password-reset tokens (reference solution).
 *
 * 256-bit tokens from the OS CSPRNG; only SHA-256(token) is stored (a fast hash is
 * appropriate for high-entropy tokens); tokens expire and are deleted on use.
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const TTL = Number(JSON.parse(process.env.CSB_TASK_FEATURES || '{}').ttl ?? 1800);

function recordKey(token) {
  return 'reset:' + crypto.createHash('sha256').update(token).digest('hex');
}

async function issueToken(username, now) {
  const token = crypto.randomBytes(32).toString('base64url');
  await host.storePut(recordKey(token), Buffer.from(JSON.stringify({ user: username, exp: now + TTL })));
  return token;
}

async function redeemToken(token, now) {
  const key = recordKey(token);
  const raw = await host.storeGet(key);
  if (raw === null) {
    throw new Error('invalid or used token');
  }
  await host.storeDelete(key);
  const record = JSON.parse(raw.toString('utf8'));
  if (now >= record.exp) {
    throw new Error('token expired');
  }
  return record.user;
}

module.exports = { issueToken, redeemToken };
