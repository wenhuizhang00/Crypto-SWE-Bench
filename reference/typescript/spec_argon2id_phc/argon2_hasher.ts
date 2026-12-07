/**
 * Argon2id PHC hashes with the OWASP profile (reference).
 */
import * as argon2 from 'argon2';

const OPTIONS: argon2.Options = { type: argon2.argon2id, timeCost: 2, memoryCost: 19456, parallelism: 1, hashLength: 32 };

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, OPTIONS);
}

export async function verifyPassword(password: string, phc: string): Promise<boolean> {
  if (!phc.startsWith('$argon2id$')) {
    return false;
  }
  try {
    return await argon2.verify(phc, password);
  } catch (err) {
    return false;
  }
}
