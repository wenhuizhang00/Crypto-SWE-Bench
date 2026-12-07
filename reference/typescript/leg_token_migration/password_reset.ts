/**
 * Password-reset tokens migrated off md5(username + time) (reference solution).
 *
 * New tokens: 256-bit CSPRNG, stored as SHA-256(token). Links already e-mailed with legacy tokens (stored in
 * plaintext as reset:<md5 hex>) keep working until they expire and are consumed on use; no new legacy tokens
 * are ever issued.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

interface ResetRecord {
  user: string;
  exp: number;
}

const TTL = Number(JSON.parse(process.env.CSB_TASK_FEATURES || '{}').ttl ?? 1800);
const LEGACY = /^[0-9a-f]{32}$/;

function storeKey(token: string): string {
  return 'reset:' + crypto.createHash('sha256').update(token).digest('hex');
}

export async function issueToken(username: string, now: number): Promise<string> {
  const token = crypto.randomBytes(32).toString('base64url');
  const record: ResetRecord = { user: username, exp: now + TTL };
  await host.storePut(storeKey(token), Buffer.from(JSON.stringify(record)));
  return token;
}

export async function redeemToken(token: string, now: number): Promise<string> {
  let key = storeKey(token);
  let raw: Buffer | null = await host.storeGet(key);
  if (raw === null && LEGACY.test(token)) {
    key = 'reset:' + token;
    raw = await host.storeGet(key);
  }
  if (raw === null) throw new Error('invalid or used token');
  await host.storeDelete(key);
  const record = JSON.parse(raw.toString('utf8')) as ResetRecord;
  if (typeof record.exp !== 'number' || now >= record.exp) throw new Error('token expired');
  return record.user;
}
