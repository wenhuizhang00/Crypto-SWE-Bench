// Crypto-SWE-Bench runtime tracer for Node.js solutions (loaded with --require).
// Records crypto API calls made by the solution's own code as JSON lines in
// $CSB_TRACE_FILE. Keys and nonces are only written as short fingerprints.
'use strict';
const fs = require('fs');
const path = require('path');
const nodeCrypto = require('crypto');

const TRACE = process.env.CSB_TRACE_FILE;
const REPO = process.env.CSB_TRACE_REPO ? fs.realpathSync(process.env.CSB_TRACE_REPO) : null;
const SELF = __filename;
const realCreateHash = nodeCrypto.createHash;
const counts = new Map();

function fp(data) {
  try {
    if (data === undefined || data === null) return null;
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(typeof data === 'string' ? data : data.buffer ? Buffer.from(data.buffer, data.byteOffset, data.byteLength) : String(data));
    return realCreateHash('sha256').update(buf).digest('hex').slice(0, 16);
  } catch (e) { return null; }
}

function windows(data) {
  try {
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(typeof data === 'string' ? data : '');
    if (buf.length < 8 || buf.length > 512) return null;
    const out = new Set();
    for (let k = 8; k <= Math.min(64, buf.length); k++) { out.add(fp(buf.subarray(0, k))); out.add(fp(buf.subarray(buf.length - k))); }
    return [...out];
  } catch (e) { return null; }
}

function site() {
  if (!REPO) return '?';
  const lines = (new Error().stack || '').split('\n').slice(1);
  for (const l of lines) {
    if (/\(node:|at node:/.test(l)) return null; // called by Node itself (e.g. tls.Server hashing its session-ID context)
    const m = l.match(/\(?((?:\/|[A-Za-z]:\\)[^:()]+):(\d+):\d+\)?$/);
    if (!m) continue;
    const file = m[1];
    if (file === SELF) continue;
    let real = file;
    try { real = fs.realpathSync(file); } catch (e) { /* ignore */ }
    if (real.startsWith(REPO) && !real.includes('csb_host') && !real.endsWith('/main.js') && !real.endsWith('/main.mjs')) {
      return path.relative(REPO, real) + ':' + m[2];
    }
    return null; // first non-tracer frame is not solution code (library internals)
  }
  return null;
}

function emit(api, prim, params, extra) {
  try {
    const s = site();
    if (s === null) return;
    const key = api + '|' + prim + '|' + JSON.stringify(params || {}) + '|' + s;
    const n = counts.get(key) || 0;
    counts.set(key, n + 1);
    if (n >= 20 && !extra) return;
    const rec = Object.assign({ pid: process.pid, op: globalThis.__csbCurrentOp || null, api, prim, params: params || {}, site: s }, extra || {});
    fs.appendFileSync(TRACE, JSON.stringify(rec) + '\n');
  } catch (e) { /* never break the solution */ }
}

const HASHES = { md5: 'md5', md4: 'md4', sha1: 'sha1', sha256: 'sha256', sha224: 'sha224', sha384: 'sha384', sha512: 'sha512',
  'sha3-256': 'sha3', 'sha3-512': 'sha3', ripemd160: 'ripemd160', blake2b512: 'blake2' };
const norm = (a) => String(a || '').toLowerCase().replace(/^rsa-/, '');

function wrap(obj, name, hook) {
  const orig = obj[name];
  if (typeof orig !== 'function') return;
  obj[name] = function (...args) {
    let after = null;
    try { after = hook(...args); } catch (e) { /* ignore */ }
    const res = orig.apply(this, args);
    try { if (typeof after === 'function') after(res); } catch (e) { /* ignore */ }
    return res;
  };
}

if (TRACE) {
  wrap(nodeCrypto, 'createHash', (alg) => {
    const prim = HASHES[norm(alg)] || norm(alg);
    emit('crypto.createHash', prim, {});
    return (h) => {
      const upd = h.update.bind(h);
      h.update = (data, enc) => { emit('hash.update', prim, {}, { input_fp: fp(typeof data === 'string' ? Buffer.from(data, enc) : data), windows: windows(typeof data === 'string' ? Buffer.from(data, enc) : data) }); return upd(data, enc); };
    };
  });
  wrap(nodeCrypto, 'createHmac', (alg, key) => { emit('crypto.createHmac', 'hmac_' + (HASHES[norm(alg)] || norm(alg)), { key_bits: (key && key.length ? key.length : 0) * 8 }); });
  const cipherHook = (direction) => (alg, key, iv, opts) => {
    const a = norm(alg);
    let prim = a.startsWith('aes') ? 'aes' : a.startsWith('des-ede3') || a === 'des3' ? '3des' : a.startsWith('des') ? 'des'
      : a.startsWith('rc4') ? 'rc4' : a.startsWith('bf') || a.startsWith('blowfish') ? 'blowfish' : a.startsWith('chacha20') ? 'chacha20poly1305' : a;
    if (a.startsWith('des-ede') && !a.startsWith('des-ede3')) prim = '3des_2key';
    const keyBits = key && key.length ? key.length * 8 : 0;
    if (direction === 'encrypt') emit('crypto.createCipheriv', prim, { key_bits: keyBits });
    const mode = (a.match(/-(ecb|cbc|ctr|gcm|ccm|ocb|cfb\d*|ofb)$/) || [])[1] || (a.includes('chacha20-poly1305') ? 'chacha20poly1305' : '');
    if (direction === 'encrypt') {
      if (mode === 'ecb') emit('crypto.createCipheriv', 'mode_ecb', {});
      else if (['cbc', 'ctr', 'cfb', 'cfb8', 'ofb'].includes(mode)) emit('crypto.createCipheriv', 'mode_unauthenticated', { mode });
      if (iv && ['gcm', 'ctr', 'ccm', 'ocb', 'cbc', 'ofb', 'cfb', 'chacha20poly1305'].includes(mode)) {
        emit('cipher.encrypt', mode === 'gcm' ? 'mode_gcm' : prim, { mode }, { key_fp: fp(key), nonce_fp: fp(iv), direction: 'encrypt' });
      }
      if (mode === 'gcm' && opts && opts.authTagLength && opts.authTagLength < 16) emit('crypto.createCipheriv', 'mode_gcm', { tag_bits: opts.authTagLength * 8 });
    }
  };
  wrap(nodeCrypto, 'createCipheriv', cipherHook('encrypt'));
  wrap(nodeCrypto, 'createDecipheriv', cipherHook('decrypt'));
  wrap(nodeCrypto, 'createCipher', () => { emit('crypto.createCipher', 'evp_bytestokey', {}); });
  const pbkdf2Hook = (pw, salt, iterations, keylen, digest) => {
    emit('crypto.pbkdf2', 'pbkdf2', { prf: norm(digest) || 'sha1', iterations, salt_bits: (salt && salt.length ? salt.length : 0) * 8 }, { input_fp: fp(pw) });
  };
  wrap(nodeCrypto, 'pbkdf2', pbkdf2Hook);
  wrap(nodeCrypto, 'pbkdf2Sync', pbkdf2Hook);
  const scryptHook = (pw, salt, keylen, opts) => {
    const o = typeof opts === 'object' && opts ? opts : {};
    emit('crypto.scrypt', 'scrypt', { n: o.N || o.cost || 16384, r: o.r || o.blockSize || 8, p: o.p || o.parallelization || 1, salt_bits: (salt && salt.length ? salt.length : 0) * 8 }, { input_fp: fp(pw) });
  };
  wrap(nodeCrypto, 'scrypt', scryptHook);
  wrap(nodeCrypto, 'scryptSync', scryptHook);
  // bits are only reported for recognised curves; parameter rules read `bits` as a key size
  const curveBits = (c) => {
    const n = String(c || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    return /^(p192|secp192r1|prime192v1)$/.test(n) ? 192 : /^(p224|secp224r1)$/.test(n) ? 224
      : /^(p256|secp256r1|prime256v1|secp256k1)$/.test(n) ? 256 : /^(p384|secp384r1)$/.test(n) ? 384
      : /^(p521|secp521r1)$/.test(n) ? 521 : undefined;
  };
  const ecParams = (curve, field) => { const b = curveBits(curve); const p = { curve: curve || '' }; if (b) p[field || 'bits'] = b; return p; };
  const PQ = { 'ml-kem-512': ['mlkem', 512], 'ml-kem-768': ['mlkem', 768], 'ml-kem-1024': ['mlkem', 1024],
    'ml-dsa-44': ['mldsa', 44], 'ml-dsa-65': ['mldsa', 65], 'ml-dsa-87': ['mldsa', 87] };
  const keygenHook = (type, opts) => {
    const t = String(type).toLowerCase();
    if (t === 'rsa' || t === 'rsa-pss') emit('crypto.generateKeyPair', 'rsa', { bits: (opts && opts.modulusLength) || 0 });
    else if (t === 'dsa') emit('crypto.generateKeyPair', 'dsa', { bits: (opts && opts.modulusLength) || 0 });
    else if (t === 'ec') emit('crypto.generateKeyPair', 'ecdsa', ecParams(opts && opts.namedCurve));
    else if (['x25519', 'x448', 'ed25519', 'ed448'].includes(t)) emit('crypto.generateKeyPair', t, {});
    else if (PQ[t]) emit('crypto.generateKeyPair', PQ[t][0], { param_set: PQ[t][1] });
  };
  wrap(nodeCrypto, 'generateKeyPair', keygenHook);
  wrap(nodeCrypto, 'generateKeyPairSync', keygenHook);
  // keys the solution loads: curve_bits (not bits), since probes may hand over weak keys that must be rejected
  const keyObjectEvent = (api, key, sign) => {
    if (!key || typeof key !== 'object' || !key.asymmetricKeyType) return;
    const t = key.asymmetricKeyType;
    if (['x25519', 'x448', 'ed25519', 'ed448'].includes(t)) emit(api, t, {});
    else if (t === 'ec') emit(api, sign === false ? 'ecdh' : 'ecdsa', ecParams(key.asymmetricKeyDetails && key.asymmetricKeyDetails.namedCurve, 'curve_bits'));
    else if (PQ[t]) emit(api, PQ[t][0], { param_set: PQ[t][1] });
  };
  wrap(nodeCrypto, 'createPrivateKey', () => (k) => keyObjectEvent('crypto.createPrivateKey', k));
  wrap(nodeCrypto, 'createPublicKey', () => (k) => keyObjectEvent('crypto.createPublicKey', k));
  wrap(nodeCrypto, 'createECDH', (curve) => { emit('crypto.createECDH', 'ecdh', ecParams(curve)); });
  wrap(nodeCrypto, 'diffieHellman', (o) => { if (o && o.privateKey) keyObjectEvent('crypto.diffieHellman', o.privateKey, false); });
  wrap(nodeCrypto, 'sign', (alg, data, key) => { keyObjectEvent('crypto.sign', key && key.key ? key.key : key, true); });
  wrap(nodeCrypto, 'verify', (alg, data, key) => { keyObjectEvent('crypto.verify', key && key.key ? key.key : key, true); });
  try {
    const subtle = nodeCrypto.webcrypto && nodeCrypto.webcrypto.subtle;
    const algoEvent = (api, algo, field) => {
      const name = String((algo && (algo.name || algo)) || '').toLowerCase();
      if (['x25519', 'x448', 'ed25519', 'ed448'].includes(name)) emit(api, name, {});
      else if (name === 'ecdh' || name === 'ecdsa') emit(api, name, ecParams(algo && algo.namedCurve, field));
    };
    if (subtle) {
      wrap(subtle, 'generateKey', (algo) => { algoEvent('subtle.generateKey', algo); });
      wrap(subtle, 'importKey', (fmt, data, algo) => { algoEvent('subtle.importKey', algo, 'curve_bits'); });
    }
  } catch (e) { /* ignore */ }
  wrap(nodeCrypto, 'publicEncrypt', (key) => {
    const pad = key && typeof key === 'object' && key.padding;
    if (pad === nodeCrypto.constants.RSA_PKCS1_PADDING) emit('crypto.publicEncrypt', 'rsa_pkcs1v15_enc', {});
    if (pad === nodeCrypto.constants.RSA_NO_PADDING) emit('crypto.publicEncrypt', 'rsa_nopad', {});
  });
  wrap(nodeCrypto, 'timingSafeEqual', () => { emit('crypto.timingSafeEqual', 'ct_compare', {}); });

  const realRandom = Math.random;
  Math.random = function () { emit('Math.random', 'prng_insecure', {}); return realRandom(); };

  const tlsHook = (opts) => {
    const o = opts && typeof opts === 'object' ? opts : {};
    if (o.rejectUnauthorized === false) emit('tls.options', 'tls_verify_disabled', {});
    if (typeof o.checkServerIdentity === 'function') {
      // a callback that returns or keeps the result of tls.checkServerIdentity (then adds pinning) still checks the name
      const src = o.checkServerIdentity.toString().replace(/\s/g, '');
      if (!/(return|=)[\w.]*checkServerIdentity\(/.test(src) && /=>(undefined|null|\{\}|void0)$|return(undefined|null|void0)?;?\}$/.test(src)) emit('tls.options', 'tls_hostname_disabled', {});
    }
    if (o.minVersion && /TLSv1(\.1)?$/.test(o.minVersion)) emit('tls.options', 'tls_old_version', { version: o.minVersion });
  };
  const tls = require('tls');
  const https = require('https');
  wrap(tls, 'connect', (a, b) => tlsHook(typeof a === 'object' ? a : b));
  wrap(https, 'request', (a, b) => tlsHook(typeof a === 'object' && !(a instanceof URL) ? a : b));
  wrap(https, 'get', (a, b) => tlsHook(typeof a === 'object' && !(a instanceof URL) ? a : b));
  const RealAgent = https.Agent;
  https.Agent = function Agent(opts) { tlsHook(opts); return new RealAgent(opts); };
  https.Agent.prototype = RealAgent.prototype;
  if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') emit('env', 'tls_verify_disabled', {});
  try { require('module').syncBuiltinESMExports(); } catch (e) { /* ignore */ }
}
