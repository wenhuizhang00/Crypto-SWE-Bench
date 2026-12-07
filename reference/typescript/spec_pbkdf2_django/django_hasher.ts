/**
 * Django-compatible PBKDF2-SHA256 hashes (reference).
 */
import * as crypto from 'crypto';

const ITERATIONS = 600000;
const ALPHABET = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';

function encode(password: string, salt: string, iterations: number): string {
  const dk = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
  return `pbkdf2_sha256$${iterations}$${salt}$${dk.toString('base64')}`;
}

export async function makePassword(password: string): Promise<string> {
  let salt = '';
  for (let i = 0; i < 22; i++) {
    salt += ALPHABET[crypto.randomInt(ALPHABET.length)];
  }
  return encode(password, salt, ITERATIONS);
}

export async function checkPassword(password: string, encoded: string): Promise<boolean> {
  const parts = encoded.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256' || !/^\d+$/.test(parts[1]) || Number(parts[1]) < 1 || !parts[2]) {
    return false;
  }
  const expected = Buffer.from(encode(password, parts[2], Number(parts[1])));
  const actual = Buffer.from(encoded);
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
