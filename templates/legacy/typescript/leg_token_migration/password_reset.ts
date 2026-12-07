/**
 * Password-reset tokens (current production code).
 *
 * Host services (persistent across restarts):
 *   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

const TTL = 1800;

// JSON string literal in printable ASCII only: other characters are escaped
function asciiJson(s: string): string {
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export async function issueToken(username: string, now: number): Promise<string> {
  const token = crypto.createHash('md5').update(`${username}${now}`).digest('hex');
  await host.storePut('reset:' + token, Buffer.from(`{"user": ${asciiJson(username)}, "exp": ${now + TTL}}`));
  return token;
}

export async function redeemToken(token: string, now: number): Promise<string> {
  const raw: Buffer | null = await host.storeGet('reset:' + token);
  if (raw === null) throw new Error('invalid token');
  return JSON.parse(raw.toString()).user;
}
