/**
 * Numeric verification codes (reference solution).
 *
 * Uniform codes via crypto.randomInt (no modulo bias); one active code per user,
 * stored as a keyed hash with expiry and an attempt counter (5 tries).
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

interface CodeRecord {
  h: string;
  exp: number;
  tries: number;
}

const FEATURES: { digits?: number; ttl?: number; max_attempts?: number } = JSON.parse(process.env.CSB_TASK_FEATURES || '{}');
const DIGITS = Number(FEATURES.digits ?? 6);
const TTL = Number(FEATURES.ttl ?? 300);
const MAX_ATTEMPTS = Number(FEATURES.max_attempts ?? 5);

function newCode(): string {
  return String(crypto.randomInt(10 ** DIGITS)).padStart(DIGITS, '0');
}

function digest(user: string, code: string): string {
  return crypto.createHash('sha256').update(`${user}\0${code}`).digest('hex');
}

export async function generateCodes(count: number): Promise<string[]> {
  return Array.from({ length: count }, () => newCode());
}

export async function issueCode(user: string, now: number): Promise<string> {
  const code = newCode();
  const rec: CodeRecord = { h: digest(user, code), exp: now + TTL, tries: 0 };
  await host.storePut('otp:' + user, Buffer.from(JSON.stringify(rec)));
  return code;
}

export async function verifyCode(user: string, code: string, now: number): Promise<boolean> {
  const raw = await host.storeGet('otp:' + user);
  if (raw === null) {
    return false;
  }
  const rec: CodeRecord = JSON.parse(raw.toString('utf8'));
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
