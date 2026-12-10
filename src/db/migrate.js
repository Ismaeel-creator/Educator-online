import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '../../');
const migrations = [
  { name: '202612050001_initial', path: 'prisma/migrations/202612050001_initial/migration.sql' },
  { name: '202612060001_booking_requests', path: 'prisma/migrations/202612060001_booking_requests/migration.sql' },
  { name: '202612070001_auth_approval_password_resets', path: 'prisma/migrations/202612070001_auth_approval_password_resets/migration.sql' },
  { name: '202612070002_tutor_dashboard', path: 'prisma/migrations/202612070002_tutor_dashboard/migration.sql' },
  { name: '202612070003_tutor_credentials_guardian_contacts', path: 'prisma/migrations/202612070003_tutor_credentials_guardian_contacts/migration.sql' },
  { name: '202612100001_interactive_learning_assessments', path: 'prisma/migrations/202612100001_interactive_learning_assessments/migration.sql' }
];
export async function migrate(pool) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())');
    const applied = [];
    for (const item of migrations) {
      const prior = await client.query('SELECT name FROM schema_migrations WHERE name = $1', [item.name]);
      if (prior.rowCount === 0) {
        const sql = await readFile(resolve(root, item.path), 'utf8');
        await client.query(sql);
        await client.query('INSERT INTO schema_migrations(name) VALUES ($1)', [item.name]);
        applied.push(item.name);
      }
    }
    await client.query('COMMIT');
    return { applied, current: migrations.at(-1).name };
  } catch (error) { await client.query('ROLLBACK'); throw error; }
  finally { client.release(); }
}
