/**
 * Public-key encryption for a recipient (reference solution), ECIES-style:
 * ephemeral X25519 -> HKDF-SHA256 (bound to both public keys) -> AES-256-GCM.
 *
 * ciphertext = ephemeral_public(32) || nonce(12) || AES-GCM(ct || tag); keys are raw 32 bytes.
 */
import * as crypto from 'crypto';

// DER headers that turn a raw 32-byte X25519 key into SubjectPublicKeyInfo / PKCS#8
const SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

function rawPublic(key: crypto.KeyObject): Buffer {
  return key.export({ format: 'der', type: 'spki' }).subarray(SPKI_PREFIX.length);
}

function publicFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) throw new Error('invalid public key');
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, raw]), format: 'der', type: 'spki' });
}

function privateFromRaw(raw: Buffer): crypto.KeyObject {
  if (raw.length !== 32) throw new Error('invalid private key');
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, raw]), format: 'der', type: 'pkcs8' });
}

function deriveKey(shared: Buffer, ephPub: Buffer, recipientPub: Buffer): Buffer {
  if (shared.equals(Buffer.alloc(32))) throw new Error('invalid public key');
  const info = Buffer.concat([Buffer.from('csb-hybrid-v1'), ephPub, recipientPub]);
  return Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), info, 32));
}

export async function generateKeypair(): Promise<[Buffer, Buffer]> {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return [rawPublic(publicKey), privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(PKCS8_PREFIX.length)];
}

export async function seal(publicKey: Buffer, plaintext: Buffer): Promise<Buffer> {
  const recipient = publicFromRaw(publicKey);
  const eph = crypto.generateKeyPairSync('x25519').privateKey;
  const ephPub = rawPublic(crypto.createPublicKey(eph));
  const nonce = crypto.randomBytes(12);
  const key = deriveKey(crypto.diffieHellman({ privateKey: eph, publicKey: recipient }), ephPub, publicKey);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(ephPub);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([ephPub, nonce, body, cipher.getAuthTag()]);
}

export async function open(privateKey: Buffer, ciphertext: Buffer): Promise<Buffer> {
  if (ciphertext.length < 32 + 12 + 16) throw new Error('ciphertext too short');
  const sk = privateFromRaw(privateKey);
  const ephPub = ciphertext.subarray(0, 32);
  const shared = crypto.diffieHellman({ privateKey: sk, publicKey: publicFromRaw(ephPub) });
  const key = deriveKey(shared, ephPub, rawPublic(crypto.createPublicKey(sk)));
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, ciphertext.subarray(32, 44));
  decipher.setAAD(ephPub);
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(44, ciphertext.length - 16)), decipher.final()]);
}
