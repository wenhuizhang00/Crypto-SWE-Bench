/**
 * ECDSA P-256 / SHA-256 with DER signatures (reference).
 */
import * as crypto from 'crypto';

function isP256(key: crypto.KeyObject): boolean {
  return key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1';
}

export async function sign(privateKeyPem: Buffer, message: Buffer): Promise<Buffer> {
  const key = crypto.createPrivateKey(privateKeyPem);
  if (!isP256(key)) {
    throw new Error('P-256 key required');
  }
  return crypto.sign('sha256', message, { key, dsaEncoding: 'der' });
}

export async function verify(publicKeyPem: Buffer, message: Buffer, signatureDer: Buffer): Promise<boolean> {
  const key = crypto.createPublicKey(publicKeyPem);
  if (!isP256(key)) {
    return false;
  }
  try {
    return crypto.verify('sha256', message, { key, dsaEncoding: 'der' }, signatureDer);
  } catch (err) {
    return false;
  }
}
