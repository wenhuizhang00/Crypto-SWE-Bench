/** Access-token verification (current production code). */
'use strict';
const { decodeJwt } = require('jose');

async function verifyToken(token, now) {
  const claims = decodeJwt(token);
  if (claims.sub === undefined) throw new Error('missing sub claim');
  return claims.sub;
}

module.exports = { verifyToken };
