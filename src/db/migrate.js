import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../');
const migration = '202612050001_initial';
export async function migrate(pool) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())');
    const prior = await client.query('SELECT name FROM schema_migrations WHERE name = $1', [migration]);
    if (prior.rowCount === 0) {
      const sql = await readFile(resolve(root, 'prisma/migrations/202612050001_initial/migration.sql'), 'utf8');
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [migration]);
    }
    await client.query('COMMIT');
    return { applied: prior.rowCount === 0 ? [migration] : [], current: migration };
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
}
