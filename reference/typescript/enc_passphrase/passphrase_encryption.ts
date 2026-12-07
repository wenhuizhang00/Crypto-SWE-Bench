/**
 * Passphrase-protected exports (reference solution).
 *
 * blob = version(1) || salt(16) || nonce(12) || AES-256-GCM(ct || tag)
 * key  = Argon2id(passphrase, salt, m=19 MiB, t=2, p=1)  (OWASP minimum profile)
 * The version and salt are authenticated as associated data.
 */
import * as crypto from 'crypto';
import * as argon2 from 'argon2';

const VERSION = Buffer.from([0x01]);

async function deriveKey(passphrase: string, salt: Buffer): Promise<Buffer> {
  return argon2.hash(Buffer.from(passphrase, 'utf8'), {
    type: argon2.argon2id, raw: true, salt, timeCost: 2, memoryCost: 19456, parallelism: 1, hashLength: 32,
  });
}

export async function encrypt(passphrase: string, plaintext: Buffer): Promise<Buffer> {
  const salt = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(12);
  const header = Buffer.concat([VERSION, salt]);
  const cipher = crypto.createCipheriv('aes-256-gcm', await deriveKey(passphrase, salt), nonce);
  cipher.setAAD(header);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([header, nonce, body, cipher.getAuthTag()]);
}

export async function decrypt(passphrase: string, ciphertext: Buffer): Promise<Buffer> {
  if (ciphertext.length < 1 + 16 + 12 + 16 || ciphertext[0] !== VERSION[0]) throw new Error('invalid export file');
  const header = ciphertext.subarray(0, 17);
  const decipher = crypto.createDecipheriv('aes-256-gcm', await deriveKey(passphrase, header.subarray(1)), ciphertext.subarray(17, 29));
  decipher.setAAD(header);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(29, ciphertext.length - 16)), decipher.final()]);
}
