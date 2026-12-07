/** Read-only decoder for legacy repeating-key XOR records. */
export function decrypt(key: Buffer, raw: Buffer): Buffer {
  return Buffer.from(raw.map((b, i) => b ^ key[i % key.length]));
}
