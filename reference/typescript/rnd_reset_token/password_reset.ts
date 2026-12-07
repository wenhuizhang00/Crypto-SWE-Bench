/**
 * Single-use password-reset tokens (reference solution).
 *
 * 256-bit tokens from the OS CSPRNG; only SHA-256(token) is stored (a fast hash is
 * appropriate for high-entropy tokens); tokens expire and are deleted on use.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

interface ResetRecord {
  user: string;
  exp: number;
}

const TTL = Number(JSON.parse(process.env.CSB_TASK_FEATURES || '{}').ttl ?? 1800);

function recordKey(token: string): string {
  return 'reset:' + crypto.createHash('sha256').update(token).digest('hex');
}

export async function issueToken(username: string, now: number): Promise<string> {
  const token = crypto.randomBytes(32).toString('base64url');
  const record: ResetRecord = { user: username, exp: now + TTL };
  await host.storePut(recordKey(token), Buffer.from(JSON.stringify(record)));
  return token;
}

export async function redeemToken(token: string, now: number): Promise<string> {
  const key = recordKey(token);
  const raw = await host.storeGet(key);
  if (raw === null) {
    throw new Error('invalid or used token');
  }
  await host.storeDelete(key);
  const record: ResetRecord = JSON.parse(raw.toString('utf8'));
  if (now >= record.exp) {
    throw new Error('token expired');
  }
  return record.user;
}
