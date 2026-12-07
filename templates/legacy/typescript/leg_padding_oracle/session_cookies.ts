/**
 * Session cookies (current production code).
 *
 * Configuration (environment variables):
 *   COOKIE_KEY: base64 16-byte AES key of the existing (legacy) cookies
 */
import * as crypto from 'crypto';

function key(): Buffer {
  return Buffer.from(process.env.COOKIE_KEY as string, 'base64');
}

// JSON string literal in printable ASCII only: other characters are escaped
function asciiJson(s: string): string {
  return JSON.stringify(s).replace(/[\u007f-\uffff]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

export async function issue(user: string): Promise<string> {
  const iv = crypto.randomBytes(16);
  const e = crypto.createCipheriv('aes-128-cbc', key(), iv);
  const session = Buffer.from(`{"u": ${asciiJson(user)}}`);
  return Buffer.concat([iv, e.update(session), e.final()]).toString('base64');
}

export async function handle(cookie: string): Promise<number> {
  const raw = Buffer.from(cookie, 'base64');
  const d = crypto.createDecipheriv('aes-128-cbc', key(), raw.subarray(0, 16));
  let data: Buffer;
  try {
    data = Buffer.concat([d.update(raw.subarray(16)), d.final()]);
  } catch (e) {
    return 403;          // bad padding
  }
  try {
    const session = JSON.parse(data.toString());
    if (!('u' in session)) throw new Error('no user in session');
  } catch (e) {
    return 400;          // malformed session
  }
  return 200;
}
