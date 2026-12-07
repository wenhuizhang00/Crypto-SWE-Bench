/**
 * Versioned-key encryption (reference solution).
 *
 * blob = len(version) || version || nonce(12) || AES-256-GCM(ct || tag), AAD = "v1|" || version.
 * Keys are fetched from the keyring on every call (no caching), so retiring a
 * version takes effect immediately.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

function aad(version: Buffer): Buffer {
  return Buffer.concat([Buffer.from('v1|'), version]);
}

export async function encrypt(data: Buffer): Promise<Buffer> {
  const version = Buffer.from(await host.keysActive());
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', await host.keysGet(version.toString()), nonce);
  cipher.setAAD(aad(version));
  const ct = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([Buffer.from([version.length]), version, nonce, ct]);
}

export async function decrypt(blob: Buffer): Promise<Buffer> {
  if (blob.length === 0) {
    throw new Error('empty blob');
  }
  const n = blob[0];
  const version = blob.subarray(1, 1 + n);
  const nonce = blob.subarray(1 + n, 13 + n);
  const ct = blob.subarray(13 + n);
  if (nonce.length !== 12 || ct.length < 16) {
    throw new Error('malformed blob');
  }
  const decipher = crypto.createDecipheriv('aes-256-gcm', await host.keysGet(version.toString()), nonce,
    { authTagLength: 16 });
  decipher.setAAD(aad(version));
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
}

export async function reencrypt(blob: Buffer): Promise<Buffer> {
  return encrypt(await decrypt(blob));
}
