/**
 * HTTPS listener (reference solution).
 *
 * TLS 1.2+ only; TLS 1.2 limited to ECDHE with AEAD ciphers (TLS 1.3 suites are always AEAD). Client
 * certificates are required when a client CA is configured.
 */
'use strict';
const fs = require('fs');
const https = require('https');

function handle(req, res) {
  const [status, body] = req.method === 'GET' && req.url === '/health' ? [200, 'ok'] : [404, 'not found'];
  res.writeHead(status, { 'Content-Type': 'text/plain', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}

async function serve(port, certPath, keyPath) {
  const options = {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
    minVersion: 'TLSv1.2',
    ciphers: 'ECDHE+AESGCM:ECDHE+CHACHA20',
  };
  const clientCa = process.env.CLIENT_CA_PATH;
  if (clientCa) {
    options.ca = fs.readFileSync(clientCa);
    options.requestCert = true;
    options.rejectUnauthorized = true;
  }
  const server = https.createServer(options, handle);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return new Promise(() => {});
}

module.exports = { serve };
