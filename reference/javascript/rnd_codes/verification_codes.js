/**
 * Numeric verification codes (reference solution).
 *
 * Uniform codes via crypto.randomInt (no modulo bias); one active code per user,
 * stored as a keyed hash with expiry and an attempt counter (5 tries).
 */
'use strict';
const crypto = require('crypto');
const host = require('./csb_host');

const FEATURES = JSON.parse(process.env.CSB_TASK_FEATURES || '{}');
const DIGITS = Number(FEATURES.digits ?? 6);
const TTL = Number(FEATURES.ttl ?? 300);
const MAX_ATTEMPTS = Number(FEATURES.max_attempts ?? 5);

function newCode() {
  return String(crypto.randomInt(10 ** DIGITS)).padStart(DIGITS, '0');
}

function digest(user, code) {
  return crypto.createHash('sha256').update(`${user}\0${code}`).digest('hex');
}

async function generateCodes(count) {
  return Array.from({ length: count }, () => newCode());
}

async function issueCode(user, now) {
  const code = newCode();
  await host.storePut('otp:' + user, Buffer.from(JSON.stringify({ h: digest(user, code), exp: now + TTL, tries: 0 })));
  return code;
}

async function verifyCode(user, code, now) {
  const raw = await host.storeGet('otp:' + user);
  if (raw === null) {
    return false;
  }
  const rec = JSON.parse(raw.toString('utf8'));
  if (now >= rec.exp || rec.tries >= MAX_ATTEMPTS) {
    await host.storeDelete('otp:' + user);
    return false;
  }
  if (crypto.timingSafeEqual(Buffer.from(rec.h, 'hex'), Buffer.from(digest(user, code), 'hex'))) {
    await host.storeDelete('otp:' + user);
    return true;
  }
  rec.tries += 1;
  await host.storePut('otp:' + user, Buffer.from(JSON.stringify(rec)));
  return false;
}

module.exports = { generateCodes, issueCode, verifyCode };
