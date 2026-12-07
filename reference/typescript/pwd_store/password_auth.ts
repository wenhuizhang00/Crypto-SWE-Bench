/**
 * Account registration and login (reference solution).
 *
 * Argon2id with the OWASP minimum profile (m=19 MiB, t=2, p=1), PHC-encoded so
 * parameters can be raised later; an optional pepper is applied with HMAC before
 * hashing. Hashes are transparently upgraded when parameters change.
 */
import * as crypto from 'crypto';
import * as argon2 from 'argon2';
import * as host from './csb_host';

const ARGON2: argon2.Options = { type: argon2.argon2id, timeCost: 2, memoryCost: 19456, parallelism: 1, hashLength: 32 };

function prepare(password: string): Buffer {
  const pw = Buffer.from(password, 'utf8');
  const pepper = process.env.PASSWORD_PEPPER;
  if (pepper) return Buffer.from(crypto.createHmac('sha256', Buffer.from(pepper, 'base64')).update(pw).digest('base64'));
  return pw;
}

function recordKey(username: string): string {
  return 'user:' + username;
}

async function hashPassword(password: string): Promise<Buffer> {
  return Buffer.from(await argon2.hash(prepare(password), ARGON2));
}

export async function register(username: string, password: string): Promise<void> {
  if ((await host.storeGet(recordKey(username))) !== null) throw new Error('account already exists');
  await host.storePut(recordKey(username), await hashPassword(password));
}

export async function login(username: string, password: string): Promise<boolean> {
  const record: Buffer | null = await host.storeGet(recordKey(username));
  if (record === null) {
    await argon2.hash('timing-equaliser', ARGON2);
    return false;
  }
  const stored = record.toString();
  let ok: boolean;
  try {
    ok = await argon2.verify(stored, prepare(password));
  } catch {
    ok = false;
  }
  if (!ok) return false;
  if (argon2.needsRehash(stored, ARGON2)) await host.storePut(recordKey(username), await hashPassword(password));
  return true;
}

export async function changePassword(username: string, oldPassword: string, newPassword: string): Promise<boolean> {
  if (!(await login(username, oldPassword))) return false;
  await host.storePut(recordKey(username), await hashPassword(newPassword));
  return true;
}
