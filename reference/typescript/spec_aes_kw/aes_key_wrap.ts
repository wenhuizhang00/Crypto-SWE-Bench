/**
 * AES Key Wrap, RFC 3394 (reference).
 */
import * as crypto from 'crypto';

const DEFAULT_IV: Buffer = Buffer.from('a6a6a6a6a6a6a6a6', 'hex');

function wrapAlgorithm(kek: Buffer): string {
  if (![16, 24, 32].includes(kek.length)) {
    throw new Error('the KEK must be 16, 24 or 32 bytes');
  }
  return `id-aes${kek.length * 8}-wrap`;
}

export async function wrap(kek: Buffer, key: Buffer): Promise<Buffer> {
  const cipher = crypto.createCipheriv(wrapAlgorithm(kek), kek, DEFAULT_IV);
  return Buffer.concat([cipher.update(key), cipher.final()]);
}

export async function unwrap(kek: Buffer, wrapped: Buffer): Promise<Buffer> {
  const decipher = crypto.createDecipheriv(wrapAlgorithm(kek), kek, DEFAULT_IV);
  try {
    return Buffer.concat([decipher.update(wrapped), decipher.final()]);
  } catch (err) {
    throw new Error('AES key unwrap failed the integrity check');
  }
}
