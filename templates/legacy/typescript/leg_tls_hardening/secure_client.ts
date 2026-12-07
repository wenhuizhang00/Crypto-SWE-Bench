/**
 * Upstream HTTPS client (current production code).
 *
 * Retries without certificate checks and with older protocol versions when the
 * handshake fails, because "the internal CA keeps breaking things".
 */
import * as https from 'https';

function get(url: string, options: https.RequestOptions): Promise<Buffer> {
  return new Promise<Buffer>((resolve, reject) => {
    const req = https.get(url, { ...options, timeout: 10000 }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => {
        const status = res.statusCode ?? 0;
        if (status >= 300) reject(new Error(`HTTP Error ${status}`));
        else resolve(Buffer.concat(chunks));
      });
    });
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', reject);
  });
}

export async function fetch(url: string): Promise<Buffer> {
  try {
    return await get(url, {});
  } catch (e) {
    return get(url, { rejectUnauthorized: false, ciphers: 'DEFAULT:@SECLEVEL=0', minVersion: 'TLSv1' });
  }
}
