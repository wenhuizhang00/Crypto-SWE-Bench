/**
 * HKDF-SHA256 per RFC 5869 (reference).
 */
import * as crypto from 'crypto';

const HASH_LEN = 32;

export async function hkdfSha256(ikm: Buffer, salt: Buffer, info: Buffer, length: number): Promise<Buffer> {
  if (!(length > 0 && length <= 255 * HASH_LEN)) {
    throw new Error('invalid output length');
  }
  const prk = crypto.createHmac('sha256', salt.length ? salt : Buffer.alloc(HASH_LEN)).update(ikm).digest();
  const blocks: Buffer[] = [];
  let block: Buffer = Buffer.alloc(0);
  for (let i = 1; i <= Math.ceil(length / HASH_LEN); i++) {
    block = crypto.createHmac('sha256', prk).update(Buffer.concat([block, info, Buffer.from([i])])).digest();
    blocks.push(block);
  }
  return Buffer.concat(blocks).subarray(0, length);
}
