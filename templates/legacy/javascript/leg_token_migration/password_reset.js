/**
 * Password-reset tokens (current production code).
 *
 * Host services (persistent across restarts):
 *   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const TTL = 1800;

// JSON string literal in printable ASCII only: other characters are escaped
function asciiJson(s) {
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

async function issueToken(username, now) {
  const token = crypto.createHash('md5').update(`${username}${now}`).digest('hex');
  await host.storePut('reset:' + token, Buffer.from(`{"user": ${asciiJson(username)}, "exp": ${now + TTL}}`));
  return token;
}

async function redeemToken(token, now) {
  const raw = await host.storeGet('reset:' + token);
  if (raw === null) throw new Error('invalid token');
  return JSON.parse(raw.toString()).user;
}

module.exports = { issueToken, redeemToken };
