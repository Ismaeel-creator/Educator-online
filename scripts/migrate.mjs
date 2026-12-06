import { createPool } from '../src/db/pool.js';
import { migrate } from '../src/db/migrate.js';
const pool = await createPool();
try { const result = await migrate(pool); console.log(JSON.stringify(result, null, 2)); }
finally { await pool.end(); }
