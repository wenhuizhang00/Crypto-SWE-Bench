/**
 * X25519 + HKDF-SHA256 (reference).
 */
import * as crypto from 'crypto';

const PKCS8_PREFIX: Buffer = Buffer.from('302e020100300506032b656e04220420', 'hex');
const SPKI_PREFIX: Buffer = Buffer.from('302a300506032b656e032100', 'hex');

export async function derive(privateKey: Buffer, peerPublic: Buffer, info: Buffer): Promise<Buffer> {
  if (privateKey.length !== 32 || peerPublic.length !== 32) {
    throw new Error('X25519 keys are 32 bytes');
  }
  const shared = crypto.diffieHellman({
    privateKey: crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, privateKey]), format: 'der', type: 'pkcs8' }),
    publicKey: crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, peerPublic]), format: 'der', type: 'spki' }),
  });
  if (shared.every((b) => b === 0)) {
    throw new Error('all-zero shared secret');
  }
  return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), info, 32));
}
