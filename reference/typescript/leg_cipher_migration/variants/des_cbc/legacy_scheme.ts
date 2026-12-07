/** Read-only decoder for legacy 3DES-CBC records (iv || ciphertext). */
import * as crypto from 'crypto';

export function decrypt(key: Buffer, raw: Buffer): Buffer {
  const decipher = crypto.createDecipheriv('des-ede3-cbc', key, raw.subarray(0, 8));
  return Buffer.concat([decipher.update(raw.subarray(8)), decipher.final()]);
}
