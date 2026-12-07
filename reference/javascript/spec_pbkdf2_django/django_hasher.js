/**
 * Django-compatible PBKDF2-SHA256 hashes (reference).
 */
'use strict';
const crypto = require('crypto');

const ITERATIONS = 600000;
const ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

function encode(password, salt, iterations) {
  const dk = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
  return `pbkdf2_sha256$${iterations}$${salt}$${dk.toString('base64')}`;
}

async function makePassword(password) {
  let salt = '';
  for (let i = 0; i < 22; i++) {
    salt += ALPHABET[crypto.randomInt(ALPHABET.length)];
  }
  return encode(password, salt, ITERATIONS);
}

async function checkPassword(password, encoded) {
  const parts = encoded.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256' || !/^\d+$/.test(parts[1]) || Number(parts[1]) < 1 || !parts[2]) {
    return false;
  }
  const expected = Buffer.from(encode(password, parts[2], Number(parts[1])));
  const actual = Buffer.from(encoded);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

module.exports = { makePassword, checkPassword };
