/**
 * Ed25519 with raw keys (reference).
 */
import * as crypto from 'crypto';

const PKCS8_PREFIX: Buffer = Buffer.from('302e020100300506032b657004220420', 'hex');
const SPKI_PREFIX: Buffer = Buffer.from('302a300506032b6570032100', 'hex');

export async function sign(privateKey: Buffer, message: Buffer): Promise<Buffer> {
  if (privateKey.length !== 32) {
    throw new Error('Ed25519 private keys are 32-byte seeds');
  }
  const key = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, privateKey]), format: 'der', type: 'pkcs8' });
  return crypto.sign(null, message, key);
}

export async function verify(publicKey: Buffer, message: Buffer, signature: Buffer): Promise<boolean> {
  if (publicKey.length !== 32 || signature.length !== 64) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, publicKey]), format: 'der', type: 'spki' });
    return crypto.verify(null, message, key, signature);
  } catch (err) {
    return false;
  }
}
