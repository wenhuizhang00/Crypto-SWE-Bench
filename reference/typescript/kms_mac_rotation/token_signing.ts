/**
 * Signed session tokens with rotating keys (reference solution).
 *
 * token = base64url(payload) "." version "." base64url(HMAC-SHA256(key[version], "tok-v1|" version "|" payload))
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

const b64e = (b: Buffer): string => b.toString('base64url');
const b64d = (s: string): Buffer => Buffer.from(s, 'base64url');

async function tagFor(version: string, payload: Buffer): Promise<Buffer> {
  return crypto.createHmac('sha256', await host.keysGet(version))
    .update(Buffer.concat([Buffer.from('tok-v1|' + version + '|'), payload])).digest();
}

export async function sign(payload: Buffer): Promise<string> {
  const version = await host.keysActive();
  return `${b64e(payload)}.${version}.${b64e(await tagFor(version, payload))}`;
}

export async function verify(token: string): Promise<Buffer> {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('malformed token');
  }
  const [payload, version, tag] = [b64d(parts[0]), parts[1], b64d(parts[2])];
  const expected = await tagFor(version, payload);
  if (tag.length !== expected.length || !crypto.timingSafeEqual(expected, tag)) {
    throw new Error('bad signature');
  }
  return payload;
}
