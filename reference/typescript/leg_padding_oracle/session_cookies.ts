/**
 * Session cookies without a padding oracle (reference solution).
 *
 * New cookies: "v2." + base64url(nonce || AES-256-GCM(json, aad = "session-v2") || tag) under COOKIE_AUTH_KEY.
 * Legacy AES-CBC cookies are still decrypted during the migration window, but every failure (bad base64, bad
 * padding, bad JSON, wrong shape) yields the same 401, so the response no longer reveals padding validity.
 */
import * as crypto from 'crypto';

const AAD = Buffer.from('session-v2');

function authKey(): Buffer {
  return Buffer.from(process.env.COOKIE_AUTH_KEY as string, 'base64');
}

export async function issue(user: string): Promise<string> {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', authKey(), nonce);
  cipher.setAAD(AAD);
  const body = Buffer.concat([cipher.update(JSON.stringify({ u: user })), cipher.final()]);
  return 'v2.' + Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64url');
}

function session(cookie: string): unknown {
  if (cookie.startsWith('v2.')) {
    const raw = Buffer.from(cookie.slice(3), 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', authKey(), raw.subarray(0, 12), { authTagLength: 16 });
    decipher.setAAD(AAD);
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    return JSON.parse(Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]).toString('utf8'));
  }
  const raw = Buffer.from(cookie, 'base64');
  const decipher = crypto.createDecipheriv('aes-128-cbc', Buffer.from(process.env.COOKIE_KEY as string, 'base64'), raw.subarray(0, 16));
  return JSON.parse(Buffer.concat([decipher.update(raw.subarray(16)), decipher.final()]).toString('utf8'));
}

export async function handle(cookie: string): Promise<number> {
  try {
    const s = session(cookie);
    if (s !== null && typeof s === 'object' && 'u' in s && typeof s.u === 'string') return 200;
  } catch (e) {
    // every failure gets the same answer
  }
  return 401;
}
