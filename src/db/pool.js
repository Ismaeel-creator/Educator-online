import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(scryptCallback);

export function createPool({ connectionString = process.env.DATABASE_URL, max = Number(process.env.DB_POOL_MAX || (process.env.VERCEL ? 1 : 10)), ssl = process.env.DATABASE_SSL === 'true' } = {}) {
  if (!connectionString) throw new Error('DATABASE_URL is required for PostgreSQL mode');
  return import('pg').then(({ Pool }) => new Pool({ connectionString, max, idleTimeoutMillis: 30_000, connectionTimeoutMillis: 5_000, ...(ssl ? { ssl: { rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false' } } : {}) }));
}
export const hashToken = token => createHash('sha256').update(token).digest('hex');
export const safeEqual = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };
export async function encodePassword(password) { const salt = randomBytes(16).toString('hex'); const hash = (await scrypt(password, salt, 64)).toString('hex'); return `scrypt$${salt}$${hash}`; }
export async function verifyPassword(password, encoded) { const [scheme, salt, expected] = String(encoded || '').split('$'); if (scheme !== 'scrypt' || !salt || !expected) return false; const actual = (await scrypt(password, salt, 64)).toString('hex'); return safeEqual(actual, expected); }
