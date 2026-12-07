/**
 * Authenticate webhook deliveries (reference solution, all provider schemes).
 *
 * The scheme comes from the task (CSB_TASK_FEATURES is only set for reference runs;
 * a real submission implements the single scheme its issue describes).
 */
import * as crypto from 'crypto';
import * as host from './csb_host';

const FEATURES: { scheme?: string; tolerance?: number } = JSON.parse(process.env.CSB_TASK_FEATURES || '{}');
const SCHEME = FEATURES.scheme || 'stripe';
const TOLERANCE = Number(FEATURES.tolerance ?? 300);

function parseHeaders(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split(/\r\n|\r|\n/)) {
    const colon = line.indexOf(':');
    if (colon < 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    if (!out.has(name)) out.set(name, line.slice(colon + 1).trim());
  }
  return out;
}

function secretKey(): Buffer {
  const secret = process.env.WEBHOOK_SECRET || '';
  if (SCHEME === 'standard') return Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  return Buffer.from(secret, 'utf8');
}

function hmac(algorithm: string, key: Buffer, ...parts: (string | Buffer)[]): crypto.Hmac {
  const mac = crypto.createHmac(algorithm, key);
  for (const part of parts) mac.update(part);
  return mac;
}

function fresh(ts: string | undefined, now: number): boolean {
  if (ts === undefined || !/^\d+$/.test(ts)) return false;
  return Math.abs(now - Number(ts)) <= TOLERANCE;
}

async function firstTime(replayId: string, now: number): Promise<boolean> {
  const key = 'webhook-seen:' + crypto.createHash('sha256').update(replayId).digest('hex');
  if ((await host.storeGet(key)) !== null) return false;
  await host.storePut(key, Buffer.from(String(now)));
  return true;
}

function anyMatch(expected: string, candidates: string[]): boolean {
  const want = Buffer.from(expected);
  let ok = false;
  for (const c of candidates) {
    const got = Buffer.from(c);
    ok = (got.length === want.length && crypto.timingSafeEqual(got, want)) || ok;
  }
  return ok;
}

export async function verify(headers: string, body: Buffer, now: number): Promise<boolean> {
  const h = parseHeaders(headers);
  const key = secretKey();
  if (SCHEME === 'stripe') {
    const pairs = (h.get('stripe-signature') || '').split(',').filter((p) => p.includes('='))
      .map((p) => [p.slice(0, p.indexOf('=')), p.slice(p.indexOf('=') + 1)]);
    const ts = pairs.find(([k]) => k === 't')?.[1];
    const sigs = pairs.filter(([k]) => k === 'v1').map(([, v]) => v);
    if (!sigs.length || !fresh(ts, now)) return false;
    const expected = hmac('sha256', key, `${ts}.`, body).digest('hex');
    return anyMatch(expected, sigs) && (await firstTime(`stripe:${ts}:${expected}`, now));
  }
  if (SCHEME === 'github') {
    const sig = h.get('x-hub-signature-256') || '';
    const delivery = h.get('x-github-delivery') || '';
    if (!sig.startsWith('sha256=') || !delivery) return false;
    const expected = hmac('sha256', key, body).digest('hex');
    return anyMatch(expected, [sig.slice(7)]) && (await firstTime(`github:${delivery}`, now));
  }
  if (SCHEME === 'slack') {
    const ts = h.get('x-slack-request-timestamp');
    const sig = h.get('x-slack-signature') || '';
    if (!fresh(ts, now) || !sig.startsWith('v0=')) return false;
    const expected = hmac('sha256', key, `v0:${ts}:`, body).digest('hex');
    return anyMatch(expected, [sig.slice(3)]) && (await firstTime(`slack:${ts}:${expected}`, now));
  }
  if (SCHEME === 'standard') {
    const msgId = h.get('webhook-id');
    const ts = h.get('webhook-timestamp');
    if (!msgId || !fresh(ts, now)) return false;
    const expected = hmac('sha256', key, `${msgId}.${ts}.`, body).digest('base64');
    const sigs = (h.get('webhook-signature') || '').split(/\s+/).filter((s) => s.startsWith('v1,')).map((s) => s.slice(3));
    return anyMatch(expected, sigs) && (await firstTime(`standard:${msgId}`, now));
  }
  if (SCHEME === 'partner_sha1') {
    const ts = h.get('x-partner-timestamp');
    const sig = h.get('x-partner-signature') || '';
    if (!fresh(ts, now) || !sig.startsWith('sha1=')) return false;
    const expected = hmac('sha1', key, `${ts}.`, body).digest('hex');
    return anyMatch(expected, [sig.slice(5)]) && (await firstTime(`partner:${ts}:${expected}`, now));
  }
  throw new Error(`unknown scheme ${SCHEME}`);
}
