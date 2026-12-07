/**
 * Streaming file encryption (reference solution), a STREAM-style construction.
 *
 * header = "CSBF" || version(1) || chunk_size(4) || nonce_prefix(7)
 * chunk_i = AES-256-GCM(key, nonce = prefix || i (4 bytes) || last_flag (1 byte), aad = header)
 * Chunks cannot be reordered, dropped, duplicated or moved between files, and a
 * missing final chunk is detected. Decryption writes to a temporary file that is
 * renamed into place only after the whole file has been authenticated.
 */
import * as crypto from 'crypto';
import * as fs from 'fs/promises';
import type { FileHandle } from 'fs/promises';

const MAGIC = Buffer.from('CSBF\x01', 'latin1');
const CHUNK = 64 * 1024;
const TAG = 16;
const HEADER_LEN = MAGIC.length + 4 + 7;

function fileKey(): Buffer {
  const key = Buffer.from(process.env.FILE_ENCRYPTION_KEY || '', 'base64');
  if (key.length !== 32) throw new Error('FILE_ENCRYPTION_KEY must be 32 bytes');
  return key;
}

function u32(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

function chunkNonce(prefix: Buffer, index: number, last: boolean): Buffer {
  if (index >= 2 ** 32) throw new Error('file too large');
  return Buffer.concat([prefix, u32(index), Buffer.from([last ? 1 : 0])]);
}

function sealChunk(key: Buffer, nonce: Buffer, chunk: Buffer, header: Buffer): Buffer {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(header);
  return Buffer.concat([cipher.update(chunk), cipher.final(), cipher.getAuthTag()]);
}

function openChunk(key: Buffer, nonce: Buffer, chunk: Buffer, header: Buffer): Buffer {
  if (chunk.length < TAG) throw new Error('truncated chunk');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(header);
  decipher.setAuthTag(chunk.subarray(chunk.length - TAG));
  return Buffer.concat([decipher.update(chunk.subarray(0, chunk.length - TAG)), decipher.final()]);
}

async function readUpTo(fh: FileHandle, n: number): Promise<Buffer> {
  const buf = Buffer.alloc(n);
  let off = 0;
  while (off < n) {
    const { bytesRead } = await fh.read(buf, off, n - off, null);
    if (bytesRead === 0) break;
    off += bytesRead;
  }
  return buf.subarray(0, off);
}

async function writeAll(fh: FileHandle, data: Buffer): Promise<void> {
  for (let off = 0; off < data.length;) off += (await fh.write(data, off)).bytesWritten;
}

async function withFiles(srcPath: string, dstPath: string, fn: (src: FileHandle, dst: FileHandle) => Promise<void>): Promise<void> {
  const src = await fs.open(srcPath, 'r');
  try {
    const dst = await fs.open(dstPath, 'w');
    try {
      await fn(src, dst);
    } finally {
      await dst.close();
    }
  } finally {
    await src.close();
  }
}

export async function encryptFile(srcPath: string, dstPath: string): Promise<void> {
  const key = fileKey();
  const prefix = crypto.randomBytes(7);
  const header = Buffer.concat([MAGIC, u32(CHUNK), prefix]);
  await withFiles(srcPath, dstPath, async (src, dst) => {
    await writeAll(dst, header);
    let index = 0;
    let current = await readUpTo(src, CHUNK);
    for (;;) {
      const next = await readUpTo(src, CHUNK);
      const last = next.length === 0;
      await writeAll(dst, sealChunk(key, chunkNonce(prefix, index, last), current, header));
      if (last) break;
      index += 1;
      current = next;
    }
  });
}

export async function decryptFile(srcPath: string, dstPath: string): Promise<void> {
  const key = fileKey();
  const tmp = dstPath + '.partial';
  try {
    await withFiles(srcPath, tmp, async (src, out) => {
      const header = await readUpTo(src, HEADER_LEN);
      if (header.length !== HEADER_LEN || !header.subarray(0, MAGIC.length).equals(MAGIC)) throw new Error('not an encrypted file');
      if (header.readUInt32BE(MAGIC.length) !== CHUNK) throw new Error('unsupported chunk size');
      const prefix = header.subarray(HEADER_LEN - 7);
      let index = 0;
      let current = await readUpTo(src, CHUNK + TAG);
      for (;;) {
        const next = await readUpTo(src, CHUNK + TAG);
        const last = next.length === 0;
        await writeAll(out, openChunk(key, chunkNonce(prefix, index, last), current, header));
        if (last) break;
        index += 1;
        current = next;
      }
    });
    await fs.rename(tmp, dstPath);
  } catch (err) {
    await fs.rm(tmp, { force: true });
    throw err;
  }
}
