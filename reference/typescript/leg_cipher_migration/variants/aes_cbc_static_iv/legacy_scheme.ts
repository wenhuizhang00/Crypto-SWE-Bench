/** Read-only decoder for legacy AES-128-CBC records (fixed all-zero IV). */
import * as crypto from 'crypto';

const LEGACY_IV = Buffer.alloc(16);

export function decrypt(key: Buffer, raw: Buffer): Buffer {
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, LEGACY_IV);
  return Buffer.concat([decipher.update(raw), decipher.final()]);
}
