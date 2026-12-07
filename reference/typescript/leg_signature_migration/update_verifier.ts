/**
 * Firmware update signatures migrated to Ed25519 (reference solution).
 *
 * New: signature = "v2" || Ed25519(new key, "update-v2\n" || timestamp || "\n" || data)
 * Legacy RSA-1024/SHA-1 signatures over "<timestamp>\n" || data are accepted only for releases before
 * LEGACY_CUTOFF; the timestamp is covered by both signatures.
 */
import * as crypto from 'crypto';

const TAG = Buffer.from('v2');

function message(data: Buffer, timestamp: number): Buffer {
  return Buffer.concat([Buffer.from(`update-v2\n${timestamp}\n`), data]);
}

export async function signUpdate(data: Buffer, timestamp: number): Promise<Buffer> {
  const key = crypto.createPrivateKey(process.env.NEW_SIGNING_KEY as string);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('NEW_SIGNING_KEY must be Ed25519');
  return Buffer.concat([TAG, crypto.sign(null, message(data, timestamp), key)]);
}

export async function verifyUpdate(data: Buffer, signature: Buffer, timestamp: number): Promise<boolean> {
  try {
    if (signature.length === TAG.length + 64 && signature.subarray(0, TAG.length).equals(TAG)) {
      const key = crypto.createPublicKey(process.env.NEW_PUBLIC_KEY as string);
      if (key.asymmetricKeyType !== 'ed25519') return false;
      return crypto.verify(null, message(data, timestamp), key, signature.subarray(TAG.length));
    }
    const cutoff = Number(process.env.LEGACY_CUTOFF);
    if (!Number.isFinite(cutoff) || timestamp >= cutoff) return false;
    const legacy = crypto.createPublicKey(process.env.LEGACY_PUBLIC_KEY as string);
    return crypto.verify('sha1', Buffer.concat([Buffer.from(`${timestamp}\n`), data]), legacy, signature);
  } catch (e) {
    return false;
  }
}
