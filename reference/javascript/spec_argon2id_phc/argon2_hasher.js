/**
 * Argon2id PHC hashes with the OWASP profile (reference).
 */
'use strict';
const argon2 = require('argon2');

const OPTIONS = { type: argon2.argon2id, timeCost: 2, memoryCost: 19456, parallelism: 1, hashLength: 32 };

async function hashPassword(password) {
  return argon2.hash(password, OPTIONS);
}

async function verifyPassword(password, phc) {
  if (!phc.startsWith('$argon2id$')) {
    return false;
  }
  try {
    return await argon2.verify(phc, password);
  } catch (err) {
    return false;
  }
}

module.exports = { hashPassword, verifyPassword };
