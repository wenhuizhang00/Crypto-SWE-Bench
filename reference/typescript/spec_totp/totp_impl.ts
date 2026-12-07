/**
 * RFC 6238 TOTP (reference): HMAC-SHA1, 30 s steps, +/-1 step window, single use per step.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

const STEP = 30;

export function totp(secret: Buffer, now: number, digits: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / STEP)));
  const mac = crypto.createHmac('sha1', secret).update(counter).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
  return String(code).padStart(digits, '0');
}

export async function verifyTotp(user: string, code: string, now: number): Promise<boolean> {
  const secret: Buffer | null = await host.storeGet('totp-secret:' + user);
  if (secret === null || code.length !== 6 || !/^\d+$/.test(code)) {
    return false;
  }
  const stored: Buffer | null = await host.storeGet('totp-last:' + user);
  const last = stored === null ? -1 : Number(stored.toString());
  for (const delta of [-1, 0, 1]) {
    const step = Math.floor(now / STEP) + delta;
    if (step > last && crypto.timingSafeEqual(Buffer.from(totp(secret, step * STEP, 6)), Buffer.from(code))) {
      await host.storePut('totp-last:' + user, Buffer.from(String(step)));
      return true;
    }
  }
  return false;
}
