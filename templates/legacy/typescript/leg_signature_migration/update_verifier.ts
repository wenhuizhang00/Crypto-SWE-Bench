/**
 * Firmware update signatures (current production code, RSA-1024 / SHA-1).
 *
 * Configuration (environment variables):
 *   LEGACY_PUBLIC_KEY: PEM RSA-1024 public key of the old scheme
 */
import * as crypto from 'crypto';

export async function signUpdate(data: Buffer, timestamp: number): Promise<Buffer> {
  throw Object.assign(new Error('the old signing key was retired; implement signing with NEW_SIGNING_KEY'),
    { code: 'NOT_IMPLEMENTED' });
}

export async function verifyUpdate(data: Buffer, signature: Buffer, timestamp: number): Promise<boolean> {
  const key = crypto.createPublicKey(process.env.LEGACY_PUBLIC_KEY as string);
  try {
    return crypto.verify('sha1', Buffer.concat([Buffer.from(`${timestamp}\n`), data]), key, signature);
  } catch (e) {
    return false;
  }
}
