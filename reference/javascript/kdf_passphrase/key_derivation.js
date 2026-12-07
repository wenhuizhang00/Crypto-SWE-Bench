/**
 * Passphrase -> 256-bit key (reference solution): Argon2id, OWASP profile, random 16-byte salt.
 *
 * The profile is a small JSON document so parameters can be raised for new vaults.
 */
'use strict';
const crypto = require('crypto');
const argon2 = require('argon2');

const PARAMS = { alg: 'argon2id', v: 19, m: 19456, t: 2, p: 1 };

async function createProfile(passphrase) {
  const profile = { ...PARAMS, salt: crypto.randomBytes(16).toString('base64') };
  return Buffer.from(JSON.stringify(profile));
}

async function deriveKey(passphrase, profile) {
  const p = JSON.parse(profile.toString('utf8'));
  if (p.alg !== 'argon2id' || p.m < 19456 || p.t < 2) {
    throw new Error('unsupported or too weak derivation profile');
  }
  const salt = Buffer.from(p.salt, 'base64');
  return argon2.hash(passphrase, {
    type: argon2.argon2id, salt, timeCost: p.t, memoryCost: p.m, parallelism: p.p, hashLength: 32, raw: true,
  });
}

module.exports = { createProfile, deriveKey };
