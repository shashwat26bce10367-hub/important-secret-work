import crypto from 'node:crypto';
import { constantTimeEquals, hashSecretWithSalt } from './hashing.ts';

export interface GeneratedSecret {
  rawSecret: string;
  keyPrefix: string;
  salt: string;
  secretHash: string;
}

export function generateAgentSecret(prefix = 'tf_cred'): GeneratedSecret {
  const tokenBody = crypto.randomBytes(32).toString('base64url');
  const rawSecret = `${prefix}_${tokenBody}`;
  const keyPrefix = rawSecret.slice(0, 14);
  const salt = crypto.randomBytes(16).toString('hex');
  const secretHash = hashSecretWithSalt(rawSecret, salt);
  return { rawSecret, keyPrefix, salt, secretHash };
}

export function verifyAgentSecret(
  rawSecret: string,
  salt: string,
  storedHash: string
): boolean {
  if (!rawSecret || !salt || !storedHash) {
    return false;
  }
  const candidate = hashSecretWithSalt(rawSecret, salt);
  return constantTimeEquals(candidate, storedHash);
}

export function defaultExpiryIso(days = 30): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}
