/**
 * Upstream HTTPS client (current production code).
 *
 * Retries without certificate checks and with older protocol versions when the
 * handshake fails, because "the internal CA keeps breaking things".
 */
'use strict';
const https = require('https');

function get(url, options) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { ...options, timeout: 10000 }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode >= 300) reject(new Error(`HTTP Error ${res.statusCode}`));
        else resolve(Buffer.concat(chunks));
      });
    });
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', reject);
  });
}

async function fetch(url) {
  try {
    return await get(url, {});
  } catch (e) {
    return get(url, { rejectUnauthorized: false, ciphers: 'DEFAULT:@SECLEVEL=0', minVersion: 'TLSv1' });
  }
}

module.exports = { fetch };
