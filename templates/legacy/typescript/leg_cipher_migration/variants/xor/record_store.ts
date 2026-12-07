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

function xor(data: Buffer): Buffer {
  const k = key();
  return Buffer.from(data.map((b, i) => b ^ k[i % k.length]));
}

export async function save(recordId: string, data: Buffer): Promise<void> {
  await host.storePut('rec:' + recordId, Buffer.from(xor(data).toString('base64')));
}

export async function load(recordId: string): Promise<Buffer> {
  const blob: Buffer | null = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  return xor(Buffer.from(blob.toString(), 'base64'));
}

export async function migrateAll(): Promise<number> {
  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });
}
