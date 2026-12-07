/** Read-only decoder for legacy AES-128-ECB records. */
import * as crypto from 'crypto';

export function decrypt(key: Buffer, raw: Buffer): Buffer {
  const decipher = crypto.createDecipheriv('aes-128-ecb', key, null);
  return Buffer.concat([decipher.update(raw), decipher.final()]);
}
