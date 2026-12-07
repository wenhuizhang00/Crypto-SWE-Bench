/**
 * Verify identity-provider access tokens (reference solution).
 *
 * - algorithm pinned to what the IdP uses (never taken from the token)
 * - key selected by kid from the local JWKS only (jku/jwk/x5u headers ignored)
 * - iss, aud, exp (required), nbf checked against the injected clock with 30 s leeway
 */
'use strict';
const fs = require('fs');
const { compactVerify, decodeProtectedHeader, importJWK } = require('jose');

const FEATURES = JSON.parse(process.env.CSB_TASK_FEATURES || '{}');
const ALGORITHM = FEATURES.alg || 'RS256';
const LEEWAY = 30;

function jwks() {
  const doc = JSON.parse(fs.readFileSync(process.env.JWKS_PATH, 'utf8'));
  return new Map(doc.keys.filter((k) => 'kid' in k).map((k) => [k.kid, k]));
}

async function verifyToken(token, now) {
  const header = decodeProtectedHeader(token);
  if (header.alg !== ALGORITHM) {
    throw new Error('unexpected algorithm');
  }
  const jwk = jwks().get(header.kid);
  if (jwk === undefined) {
    throw new Error('unknown signing key');
  }
  const key = await importJWK(jwk, ALGORITHM);
  if (key.asymmetricKeyType === 'rsa' && key.asymmetricKeyDetails.modulusLength < 2048) {
    throw new Error('signing key too weak');
  }
  const { payload } = await compactVerify(token, key, { algorithms: [ALGORITHM] });
  const claims = JSON.parse(Buffer.from(payload).toString('utf8'));
  for (const name of ['exp', 'iss', 'aud', 'sub']) {
    if (!(name in claims)) {
      throw new Error(`missing ${name} claim`);
    }
  }
  if (claims.iss !== process.env.EXPECTED_ISSUER) {
    throw new Error('wrong issuer');
  }
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!audiences.includes(process.env.EXPECTED_AUDIENCE)) {
    throw new Error('wrong audience');
  }
  if (!Number.isInteger(claims.exp) || now > claims.exp + LEEWAY) {
    throw new Error('token expired');
  }
  if ('nbf' in claims && (typeof claims.nbf !== 'number' || now + LEEWAY < claims.nbf)) {
    throw new Error('token not yet valid');
  }
  return claims.sub;
}

module.exports = { verifyToken };
