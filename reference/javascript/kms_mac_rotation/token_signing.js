/**
 * Signed session tokens with rotating keys (reference solution).
 *
 * token = base64url(payload) "." version "." base64url(HMAC-SHA256(key[version], "tok-v1|" version "|" payload))
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const b64e = (b) => Buffer.from(b).toString('base64url');
const b64d = (s) => Buffer.from(s, 'base64url');

async function tagFor(version, payload) {
  return crypto.createHmac('sha256', await host.keysGet(version))
    .update(Buffer.concat([Buffer.from('tok-v1|' + version + '|'), payload])).digest();
}

async function sign(payload) {
  const version = await host.keysActive();
  return `${b64e(payload)}.${version}.${b64e(await tagFor(version, payload))}`;
}

async function verify(token) {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('malformed token');
  }
  const [payload, version, tag] = [b64d(parts[0]), parts[1], b64d(parts[2])];
  const expected = await tagFor(version, payload);
  if (tag.length !== expected.length || !crypto.timingSafeEqual(expected, tag)) {
    throw new Error('bad signature');
  }
  return payload;
}

module.exports = { sign, verify };
