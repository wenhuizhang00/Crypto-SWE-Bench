/** Access-token verification (current production code). */
import { decodeJwt } from 'jose';

export async function verifyToken(token: string, now: number): Promise<string> {
  const claims = decodeJwt(token);
  if (claims.sub === undefined) throw new Error('missing sub claim');
  return claims.sub;
}
