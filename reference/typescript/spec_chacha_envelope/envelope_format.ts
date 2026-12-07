/**
 * ChaCha20-Poly1305 envelope (reference): 0x02 || nonce(12) || ciphertext || tag(16), AAD = 0x02 || aad.
 */
import * as crypto from 'crypto';

const VERSION: Buffer = Buffer.from([0x02]);

export async function seal(key: Buffer, plaintext: Buffer, aad: Buffer): Promise<Buffer> {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(Buffer.concat([VERSION, aad]), { plaintextLength: plaintext.length });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([VERSION, nonce, ciphertext, cipher.getAuthTag()]);
}

export async function open(key: Buffer, envelope: Buffer, aad: Buffer): Promise<Buffer> {
  if (envelope.length < 29 || envelope[0] !== VERSION[0]) {
    throw new Error('invalid envelope');
  }
  const ciphertext = envelope.subarray(13, envelope.length - 16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, envelope.subarray(1, 13), { authTagLength: 16 });
  decipher.setAAD(Buffer.concat([VERSION, aad]), { plaintextLength: ciphertext.length });
  decipher.setAuthTag(envelope.subarray(envelope.length - 16));
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
