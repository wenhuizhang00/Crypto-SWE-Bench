/**
 * Authenticate service-to-service HTTP requests (reference solution).
 *
 * Authorization: CSB-HMAC-SHA256 ts=<unix>,nonce=<b64url 16B>,sig=<b64url tag>
 * tag = HMAC-SHA256(key, "v1\n" method "\n" path "\n" ts "\n" nonce "\n" hex(SHA-256(body)))
 * Requests outside +-300 s or with a previously seen nonce are rejected; nonces
 * are recorded in shared storage so replicas and restarts see them.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

const SCHEME = 'CSB-HMAC-SHA256';
const WINDOW = 300;

function signingKey(): Buffer {
  const key = Buffer.from(process.env.SIGNING_KEY || '', 'base64');
  if (key.length < 32) throw new Error('SIGNING_KEY too short');
  return key;
}

function tag(method: string, path: string, body: Buffer, ts: number, nonce: string): string {
  const canonical = ['v1', method.toUpperCase(), path, String(ts), nonce, crypto.createHash('sha256').update(body).digest('hex')].join('\n');
  return crypto.createHmac('sha256', signingKey()).update(canonical).digest('base64url');
}

export async function sign(method: string, path: string, body: Buffer, now: number): Promise<string> {
  const nonce = crypto.randomBytes(16).toString('base64url');
  return `${SCHEME} ts=${now},nonce=${nonce},sig=${tag(method, path, body, now, nonce)}`;
}

export async function verify(method: string, path: string, body: Buffer, authorization: string, now: number): Promise<boolean> {
  const space = authorization.indexOf(' ');
  if (space < 0 || authorization.slice(0, space) !== SCHEME) return false;
  const fields = new Map<string, string>();
  for (const part of authorization.slice(space + 1).split(',')) {
    const eq = part.indexOf('=');
    if (eq >= 0) fields.set(part.slice(0, eq), part.slice(eq + 1));
  }
  const ts = fields.get('ts') || '';
  const nonce = fields.get('nonce') || '';
  const sig = fields.get('sig') || '';
  if (!/^\d+$/.test(ts) || nonce.length < 16 || !sig) return false;
  if (Math.abs(now - Number(ts)) > WINDOW) return false;
  const expected = Buffer.from(tag(method, path, body, Number(ts), nonce));
  const provided = Buffer.from(sig);
  if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) return false;
  const key = 'reqsig-nonce:' + nonce;
  if ((await host.storeGet(key)) !== null) return false;
  await host.storePut(key, Buffer.from(ts));
  return true;
}
