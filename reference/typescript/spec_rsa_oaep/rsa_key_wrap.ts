/**
 * RSA-OAEP-SHA256 data-key wrapping (reference).
 */
import * as crypto from 'crypto';

const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

export async function wrapKey(publicKeyPem: Buffer, dek: Buffer): Promise<Buffer> {
  const key = crypto.createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== 'rsa' || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) {
    throw new Error('RSA key of at least 2048 bits required');
  }
  return crypto.publicEncrypt({ key, ...OAEP }, dek);
}

export async function unwrapKey(privateKeyPem: Buffer, wrapped: Buffer): Promise<Buffer> {
  const key = crypto.createPrivateKey(privateKeyPem);
  return crypto.privateDecrypt({ key, ...OAEP }, wrapped);
}
