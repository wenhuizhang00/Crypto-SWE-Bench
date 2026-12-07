/**
 * Protect application data at rest (reference solution).
 *
 * Format: version(1) || nonce(12) || AES-256-GCM(ciphertext || tag), with the
 * version byte authenticated as associated data. Random 96-bit nonces are safe
 * across restarts and replicas for far more messages than this service writes.
 */
import * as crypto from 'crypto';

const VERSION = Buffer.from([0x01]);
const NONCE_LEN = 12;
const TAG_LEN = 16;

function dataKey(): Buffer {
  const raw = process.env.APP_DATA_KEY;
  if (!raw) throw new Error('APP_DATA_KEY is not configured');
  const key = Buffer.from(raw, 'base64');
  if (key.length !== 32) throw new Error('APP_DATA_KEY must decode to 32 bytes');
  return key;
}

export async function encrypt(plaintext: Buffer): Promise<Buffer> {
  const nonce = crypto.randomBytes(NONCE_LEN);
  const cipher = crypto.createCipheriv('aes-256-gcm', dataKey(), nonce);
  cipher.setAAD(VERSION);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([VERSION, nonce, body, cipher.getAuthTag()]);
}

export async function decrypt(ciphertext: Buffer): Promise<Buffer> {
  if (ciphertext.length < 1 + NONCE_LEN + TAG_LEN || ciphertext[0] !== VERSION[0]) throw new Error('invalid ciphertext');
  const nonce = ciphertext.subarray(1, 1 + NONCE_LEN);
  const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey(), nonce);
  decipher.setAAD(VERSION);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - TAG_LEN));
  return Buffer.concat([decipher.update(ciphertext.subarray(1 + NONCE_LEN, ciphertext.length - TAG_LEN)), decipher.final()]);
}
