/**
 * Session keys from X25519 (reference solution).
 *
 * session = HKDF-SHA256(ikm = X25519(sk, peer), salt = SHA-256(transcript),
 *                       info = "csb-session-v1" || min(pkA, pkB) || max(pkA, pkB))
 * Raw 32-byte keys. Small-order peer keys (all-zero shared secret) are rejected.
 */
import * as crypto from 'crypto';

const SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

function rawPublic(key: crypto.KeyObject): Buffer {
  return key.export({ type: 'spki', format: 'der' }).subarray(SPKI_PREFIX.length);
}

export async function generateKeypair(): Promise<[Buffer, Buffer]> {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return [rawPublic(publicKey), privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(PKCS8_PREFIX.length)];
}

export async function deriveSessionKey(privateKey: Buffer, peerPublicKey: Buffer, transcript: Buffer): Promise<Buffer> {
  if (privateKey.length !== 32 || peerPublicKey.length !== 32) {
    throw new Error('X25519 keys must be 32 bytes');
  }
  const sk = crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, privateKey]), format: 'der', type: 'pkcs8' });
  const peer = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, peerPublicKey]), format: 'der', type: 'spki' });
  const shared = crypto.diffieHellman({ privateKey: sk, publicKey: peer });
  if (shared.equals(Buffer.alloc(32))) {
    throw new Error('invalid peer public key');
  }
  const mine = rawPublic(crypto.createPublicKey(sk));
  const [lo, hi] = Buffer.compare(mine, peerPublicKey) <= 0 ? [mine, peerPublicKey] : [peerPublicKey, mine];
  const info = Buffer.concat([Buffer.from('csb-session-v1'), lo, hi]);
  return Buffer.from(crypto.hkdfSync('sha256', shared, crypto.createHash('sha256').update(transcript).digest(), info, 32));
}
