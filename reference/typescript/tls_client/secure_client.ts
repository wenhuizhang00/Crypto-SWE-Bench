/**
 * HTTPS client for the internal upstream (reference solution).
 *
 * Trusts only the private CA bundle, keeps certificate and hostname verification on, requires TLS >= 1.2 at
 * OpenSSL security level 2 (no SHA-1 signatures, no RSA keys below 2048 bits), optionally enforces an SPKI pin
 * (checked during the handshake, before any request data is sent) and presents a client certificate when
 * configured.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as https from 'https';
import * as tls from 'tls';

function pinError(cert: tls.PeerCertificate): Error | undefined {
  const pin = process.env.UPSTREAM_PIN_SHA256;
  if (!pin) return undefined;
  const spki = new crypto.X509Certificate(cert.raw).publicKey.export({ type: 'spki', format: 'der' });
  const actual = Buffer.from(crypto.createHash('sha256').update(spki).digest('base64'));
  const expected = Buffer.from(pin);
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    return new Error('upstream public key does not match the configured pin');
  }
  return undefined;
}

function verifyServer(hostname: string, cert: tls.PeerCertificate): Error | undefined {
  return tls.checkServerIdentity(hostname, cert) || pinError(cert);
}

function tlsOptions(): https.RequestOptions {
  const options: https.RequestOptions = {
    ca: fs.readFileSync(process.env.CSB_CA_BUNDLE as string),
    minVersion: 'TLSv1.2',
    ciphers: `${tls.DEFAULT_CIPHERS}:@SECLEVEL=2`,
    checkServerIdentity: verifyServer,
  };
  if (process.env.CLIENT_CERT_PATH) {
    options.cert = fs.readFileSync(process.env.CLIENT_CERT_PATH);
    options.key = fs.readFileSync(process.env.CLIENT_KEY_PATH as string);
  }
  return options;
}

export async function fetch(url: string): Promise<Buffer> {
  const target = new URL(url);
  if (target.protocol !== 'https:') throw new Error('only https URLs are allowed');
  return new Promise<Buffer>((resolve, reject) => {
    const req = https.request(target, { method: 'GET', agent: false, timeout: 10000, ...tlsOptions() }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer) => chunks.push(chunk));
      res.on('error', reject);
      res.on('end', () => {
        if (res.statusCode !== 200) reject(new Error(`upstream returned HTTP ${res.statusCode}`));
        else resolve(Buffer.concat(chunks));
      });
    });
    req.on('timeout', () => req.destroy(new Error('upstream request timed out')));
    req.on('error', reject);
    req.end();
  });
}
