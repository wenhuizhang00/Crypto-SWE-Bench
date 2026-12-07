/**
 * Encrypted customer records (current production code).
 *
 * Host services (persistent across restarts):
 *   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
 *
 * Configuration (environment variables):
 *   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
 */
import * as host from './csb_host';

function key(): Buffer {
  return Buffer.from(process.env.LEGACY_KEY as string, 'base64');
}

// Node's OpenSSL 3 build has no RC4 cipher, so the keystream is computed here.
function rc4(data: Buffer): Buffer {
  const k = key();
  const s = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 0, j = 0; i < 256; i += 1) {
    j = (j + s[i] + k[i % k.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out = Buffer.alloc(data.length);
  for (let n = 0, i = 0, j = 0; n < data.length; n += 1) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
    out[n] = data[n] ^ s[(s[i] + s[j]) & 0xff];
  }
  return out;
}

export async function save(recordId: string, data: Buffer): Promise<void> {
  await host.storePut('rec:' + recordId, Buffer.from(rc4(data).toString('base64')));
}

export async function load(recordId: string): Promise<Buffer> {
  const blob: Buffer | null = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  return rc4(Buffer.from(blob.toString(), 'base64'));
}

export async function migrateAll(): Promise<number> {
  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });
}
