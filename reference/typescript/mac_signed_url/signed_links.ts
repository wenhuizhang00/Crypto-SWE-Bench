/**
 * Tamper-proof, expiring links (reference solution).
 *
 * /dl?r=<resource>&u=<user>&exp=<unix>&sig=<b64url HMAC-SHA256(key, JSON["v1", r, u, exp])>
 * The JSON array gives an unambiguous encoding of the signed fields.
 */
import * as crypto from 'crypto';

const FIELDS = ['r', 'u', 'exp', 'sig'];

function linkKey(): Buffer {
  return Buffer.from(process.env.LINK_SIGNING_KEY || '', 'base64');
}

function signature(resource: string, user: string, expiresAt: number): string {
  const msg = JSON.stringify(['v1', resource, user, expiresAt]);
  return crypto.createHmac('sha256', linkKey()).update(msg).digest('base64url');
}

export async function makeLink(resource: string, user: string, expiresAt: number): Promise<string> {
  const q = new URLSearchParams({ r: resource, u: user, exp: String(expiresAt), sig: signature(resource, user, expiresAt) });
  return '/dl?' + q.toString();
}

export async function checkLink(link: string, now: number): Promise<[string, string]> {
  const q = new URL(link, 'https://links.invalid').searchParams;
  if ([...q.keys()].length !== FIELDS.length || FIELDS.some((k) => q.getAll(k).length !== 1)) throw new Error('malformed link');
  const [resource, user, exp, sig] = FIELDS.map((k) => q.get(k) ?? '');
  if (!/^\d+$/.test(exp)) throw new Error('malformed expiry');
  const expected = Buffer.from(signature(resource, user, Number(exp)));
  const provided = Buffer.from(sig);
  if (expected.length !== provided.length || !crypto.timingSafeEqual(expected, provided)) throw new Error('bad signature');
  if (now >= Number(exp)) throw new Error('link expired');
  return [resource, user];
}
