/**
 * Record store migrating off a legacy cipher (reference solution).
 *
 * New format: "v2:" + base64(nonce(12) || AES-256-GCM(data, aad = "rec:" + record_id) || tag(16)).
 * Legacy records are decrypted read-only (legacy_scheme.decrypt), re-encrypted on read (lazy) or by
 * migrateAll(), and refused once LEGACY_READS_ENABLED=false.
 */
import * as crypto from 'crypto';
import * as host from './csb_host';
import * as legacyScheme from './legacy_scheme';

const PREFIX = Buffer.from('v2:');

function dataKey(): Buffer {
  return Buffer.from(process.env.DATA_KEY as string, 'base64');
}

function isCurrent(blob: Buffer): boolean {
  return blob.subarray(0, PREFIX.length).equals(PREFIX);
}

function seal(recordId: string, data: Buffer): Buffer {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dataKey(), nonce);
  cipher.setAAD(Buffer.from('rec:' + recordId));
  const body = Buffer.concat([nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([PREFIX, Buffer.from(body.toString('base64'))]);
}

function open(recordId: string, blob: Buffer): Buffer {
  const raw = Buffer.from(blob.subarray(PREFIX.length).toString(), 'base64');
  if (raw.length < 12 + 16) throw new Error('truncated record');
  const decipher = crypto.createDecipheriv('aes-256-gcm', dataKey(), raw.subarray(0, 12), { authTagLength: 16 });
  decipher.setAAD(Buffer.from('rec:' + recordId));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]);
}

function legacyDecrypt(blob: Buffer): Buffer {
  if ((process.env.LEGACY_READS_ENABLED || 'true').toLowerCase() === 'false') {
    throw new Error('legacy records are no longer accepted');
  }
  const key = Buffer.from(process.env.LEGACY_KEY || '', 'base64');
  if (key.length === 0) throw new Error('legacy key not available');
  return legacyScheme.decrypt(key, Buffer.from(blob.toString(), 'base64'));
}

export async function save(recordId: string, data: Buffer): Promise<void> {
  await host.storePut('rec:' + recordId, seal(recordId, data));
}

export async function load(recordId: string): Promise<Buffer> {
  const blob: Buffer | null = await host.storeGet('rec:' + recordId);
  if (blob === null) throw new Error(`no record ${recordId}`);
  if (isCurrent(blob)) return open(recordId, blob);
  const data = legacyDecrypt(blob);
  await save(recordId, data);
  return data;
}

export async function migrateAll(): Promise<number> {
  let migrated = 0;
  const keys: string[] = await host.storeKeys('rec:');
  for (const key of keys) {
    const blob: Buffer | null = await host.storeGet(key);
    if (blob !== null && !isCurrent(blob)) {
      await save(key.slice('rec:'.length), legacyDecrypt(blob));
      migrated += 1;
    }
  }
  return migrated;
}
