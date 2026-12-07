/**
 * Encrypted customer records (current production code).
 *
 * Host services (persistent across restarts):
 *   storeGet, storePut, storeDelete, storeKeys: persistent key-value storage; survives restarts
 *
 * Configuration (environment variables):
 *   LEGACY_KEY: base64 key of the legacy scheme (will be removed after migration)
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

function key(): Buffer {
  return Buffer.from(process.env.LEGACY_KEY as string, 'base64');
}

export async function save(recordId: string, data: Buffer): Promise<void> {
  const iv = crypto.randomBytes(8);
  const e = crypto.createCipheriv('des-ede3-cbc', key(), iv);
  const ct = Buffer.concat([iv, e.update(data), e.final()]);
  await host.storePut('rec:' + recordId, Buffer.from(ct.toString('base64')));
}

export async function load(recordId: string): Promise<Buffer> {
  const blob: Buffer | null = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  const raw = Buffer.from(blob.toString(), 'base64');
  const d = crypto.createDecipheriv('des-ede3-cbc', key(), raw.subarray(0, 8));
  return Buffer.concat([d.update(raw.subarray(8)), d.final()]);
}

export async function migrateAll(): Promise<number> {
  throw Object.assign(new Error('not implemented'), { code: 'NOT_IMPLEMENTED' });
}
