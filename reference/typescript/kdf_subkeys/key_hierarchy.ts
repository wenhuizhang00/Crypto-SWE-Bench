/**
 * Purpose-separated subkeys (reference solution): HKDF-SHA256 with an unambiguous,
 * length-prefixed info string, so (purpose, context) pairs can never collide.
 */
import * as crypto from 'crypto';

function lp(s: string): Buffer {
  const b = Buffer.from(s, 'utf8');
  const prefix = Buffer.alloc(4);
  prefix.writeUInt32BE(b.length);
  return Buffer.concat([prefix, b]);
}

export async function derive(purpose: string, context: string, length: number): Promise<Buffer> {
  const master = Buffer.from(process.env.MASTER_KEY ?? '', 'base64');
  if (master.length < 32) {
    throw new Error('MASTER_KEY too short');
  }
  if (!(length >= 16 && length <= 255 * 32)) {
    throw new Error('unsupported key length');
  }
  const info = Buffer.concat([Buffer.from('csb-key-hierarchy-v1'), lp(purpose), lp(context)]);
  return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), info, length));
}
