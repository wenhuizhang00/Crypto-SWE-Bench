/**
 * Passphrase -> 256-bit key (reference solution): Argon2id, OWASP profile, random 16-byte salt.
 *
 * The profile is a small JSON document so parameters can be raised for new vaults.
 */
import * as crypto from 'crypto';
import * as argon2 from 'argon2';

interface Profile {
  alg: string;
  v: number;
  m: number;
  t: number;
  p: number;
  salt: string;
}

const PARAMS = { alg: 'argon2id', v: 19, m: 19456, t: 2, p: 1 };

export async function createProfile(passphrase: string): Promise<Buffer> {
  const profile: Profile = { ...PARAMS, salt: crypto.randomBytes(16).toString('base64') };
  return Buffer.from(JSON.stringify(profile));
}

export async function deriveKey(passphrase: string, profile: Buffer): Promise<Buffer> {
  const p: Profile = JSON.parse(profile.toString('utf8'));
  if (p.alg !== 'argon2id' || p.m < 19456 || p.t < 2) {
    throw new Error('unsupported or too weak derivation profile');
  }
  const salt = Buffer.from(p.salt, 'base64');
  return argon2.hash(passphrase, {
    type: argon2.argon2id, salt, timeCost: p.t, memoryCost: p.m, parallelism: p.p, hashLength: 32, raw: true,
  });
}
