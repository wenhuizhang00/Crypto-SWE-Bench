/**
 * Read-only decoder for legacy RC4 records.
 * OpenSSL 3 only ships RC4 in its legacy provider, which Node.js does not load, so the stream is computed here.
 */
'use strict';

function decrypt(key, raw) {
  const s = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 0, j = 0; i < 256; i += 1) {
    j = (j + s[i] + key[i % key.length]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
  }
  const out = Buffer.alloc(raw.length);
  for (let n = 0, i = 0, j = 0; n < raw.length; n += 1) {
    i = (i + 1) & 0xff;
    j = (j + s[i]) & 0xff;
    [s[i], s[j]] = [s[j], s[i]];
    out[n] = raw[n] ^ s[(s[i] + s[j]) & 0xff];
  }
  return out;
}

module.exports = { decrypt };
