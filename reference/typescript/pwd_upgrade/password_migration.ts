/**
 * Migrate off a legacy password hash scheme (reference solution).
 *
 * Current scheme: Argon2id (OWASP profile), stored as a PHC string.
 * Legacy records are verified read-only and replaced on the next successful
 * login. migrateAll() wraps fast legacy digests immediately (OWASP "layering"):
 * wrapped records hold Argon2id(legacy_digest) and are tagged so the raw input is
 * never fed to Argon2 directly (prevents logging in with a leaked legacy hash).
 */
import * as crypto from 'crypto';
import * as argon2 from 'argon2';
import * as host from './csb_host';

// bcrypt ships no type declarations
const bcrypt: { hash(data: string, rounds: number): Promise<string>; compare(data: string, encrypted: string): Promise<boolean> } = require('bcrypt');

const ARGON2: argon2.Options = { type: argon2.argon2id, timeCost: 2, memoryCost: 19456, parallelism: 1, hashLength: 32 };
const WRAP = 'wrapped:';
const FAST_PREFIXES = ['md5:', 'sha1:', 'sha256:'];

function recordKey(username: string): string {
  return 'user:' + username;
}

async function hashPassword(secret: string | Buffer): Promise<Buffer> {
  return Buffer.from(await argon2.hash(secret, ARGON2));
}

async function argon2Ok(stored: string, secret: string | Buffer): Promise<boolean> {
  try {
    return await argon2.verify(stored, secret);
  } catch {
    return false;
  }
}

function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** The legacy digest the password would produce for this record (fast schemes only). */
function legacyDigest(stored: string, password: string): string | null {
  const pw = Buffer.from(password, 'utf8');
  if (stored.startsWith('md5:')) return crypto.createHash('md5').update(pw).digest('hex');
  if (stored.startsWith('sha1:')) return crypto.createHash('sha1').update(stored.split(':')[1]).update(pw).digest('hex');
  if (stored.startsWith('sha256:')) return crypto.createHash('sha256').update(pw).digest('hex');
  return null;
}

async function verifyLegacy(stored: string, password: string): Promise<boolean> {
  const digest = legacyDigest(stored, password);
  if (digest !== null) return safeEqual(Buffer.from(stored.slice(stored.lastIndexOf(':') + 1)), Buffer.from(digest));
  if (stored.startsWith('$2')) return bcrypt.compare(password, stored);
  if (stored.startsWith('pbkdf2_sha256$')) {
    const [, rounds, salt, b64] = stored.split('$');
    const iterations = Number(rounds);
    const dk = crypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
    return safeEqual(Buffer.from(b64, 'base64'), dk);
  }
  if (stored.startsWith('b64:')) return safeEqual(Buffer.from(stored.slice(4), 'base64'), Buffer.from(password, 'utf8'));
  return false;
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
  if (stored.startsWith('$argon2')) {
    if (!(await argon2Ok(stored, password))) return false;
    if (argon2.needsRehash(stored, ARGON2)) await host.storePut(recordKey(username), await hashPassword(password));
    return true;
  }
  if (stored.startsWith(WRAP)) {
    const meta: { legacy: string; hash: string } = JSON.parse(stored.slice(WRAP.length));
    const digest = legacyDigest(meta.legacy, password);
    if (digest === null || !(await argon2Ok(meta.hash, digest))) return false;
  } else if (!(await verifyLegacy(stored, password))) {
    return false;
  }
  await host.storePut(recordKey(username), await hashPassword(password));
  return true;
}

export async function migrateAll(): Promise<number> {
  let changed = 0;
  const keys: string[] = await host.storeKeys('user:');
  for (const key of keys) {
    const stored = ((await host.storeGet(key)) as Buffer).toString();
    if (stored.startsWith('$argon2') || stored.startsWith(WRAP)) continue;
    if (FAST_PREFIXES.some((p) => stored.startsWith(p))) {
      const cut = stored.lastIndexOf(':') + 1;
      const wrapped = { legacy: stored.slice(0, cut), hash: await argon2.hash(stored.slice(cut), ARGON2) };
      await host.storePut(key, Buffer.from(WRAP + JSON.stringify(wrapped)));
      changed += 1;
    } else if (stored.startsWith('b64:')) {
      await host.storePut(key, await hashPassword(Buffer.from(stored.slice(4), 'base64')));
      changed += 1;
    }
  }
  return changed;
}
