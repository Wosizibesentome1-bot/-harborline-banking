'use strict';

const TABLES = [
  { name: 'demo_users', columns: ['id','first_name','last_name','username','email','phone','country','city','account_type','password_hash','created_at'] },
  { name: 'demo_accounts', columns: ['id','user_id','account_type','balance_minor','created_at'] },
  { name: 'demo_ledger', columns: ['id','user_id','account_id','direction','amount_minor','reason','admin_username','balance_after_minor','created_at'] }
];

module.exports = async function migrateToNeon(sourcePool, targetUrl) {
  if (!targetUrl) throw new Error('NEON_DATABASE_URL is missing');
  const { Pool } = require('pg');
  const targetPool = new Pool({
    connectionString: targetUrl,
    max: 2,
    connectionTimeoutMillis: 15000,
    ssl: { rejectUnauthorized: false }
  });
  const source = await sourcePool.connect();
  const target = await targetPool.connect();
  let targetTransaction = false;
  let sourceTransaction = false;

  try {
    await source.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
    sourceTransaction = true;
    await target.query('BEGIN');
    targetTransaction = true;

    const ddl = [
      "CREATE TABLE IF NOT EXISTS demo_users (id BIGSERIAL PRIMARY KEY, first_name VARCHAR(60) NOT NULL, last_name VARCHAR(60) NOT NULL, username VARCHAR(40) NOT NULL, email VARCHAR(160) NOT NULL, phone VARCHAR(30) DEFAULT '', country VARCHAR(100) NOT NULL, city VARCHAR(100) DEFAULT '', account_type VARCHAR(30) NOT NULL DEFAULT 'Personal', password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
      'CREATE UNIQUE INDEX IF NOT EXISTS demo_users_email_lower_uq ON demo_users (LOWER(email))',
      'CREATE UNIQUE INDEX IF NOT EXISTS demo_users_username_lower_uq ON demo_users (LOWER(username))',
      "CREATE TABLE IF NOT EXISTS demo_accounts (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE, account_type VARCHAR(20) NOT NULL CHECK (account_type IN ('everyday','savings')), balance_minor BIGINT NOT NULL DEFAULT 0 CHECK (balance_minor >= 0), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(user_id, account_type))",
      "CREATE TABLE IF NOT EXISTS demo_ledger (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE, account_id BIGINT NOT NULL REFERENCES demo_accounts(id) ON DELETE CASCADE, direction VARCHAR(10) NOT NULL CHECK (direction IN ('add','subtract')), amount_minor BIGINT NOT NULL CHECK (amount_minor > 0), reason VARCHAR(240) NOT NULL, admin_username VARCHAR(100) NOT NULL, balance_after_minor BIGINT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
      'CREATE INDEX IF NOT EXISTS demo_ledger_user_created_idx ON demo_ledger(user_id, created_at DESC)'
    ];
    for (const sql of ddl) await target.query(sql);

    const sourceRows = [];
    let existingTargetRows = 0;
    for (const table of TABLES) {
      const rows = await source.query('SELECT ' + table.columns.join(',') + ' FROM ' + table.name + ' ORDER BY id');
      sourceRows.push(rows.rows);
      const count = await target.query('SELECT COUNT(*)::int AS n FROM ' + table.name);
      existingTargetRows += Number(count.rows[0].n);
    }
    if (existingTargetRows !== 0) {
      throw new Error('Neon already contains records; migration stopped without overwriting them.');
    }

    for (let i = 0; i < TABLES.length; i++) {
      const table = TABLES[i];
      const rows = sourceRows[i];
      for (let offset = 0; offset < rows.length; offset += 300) {
        const batch = rows.slice(offset, offset + 300);
        const values = [];
        const tuples = batch.map(row => '(' + table.columns.map(column => {
          values.push(row[column]);
          return '$' + values.length;
        }).join(',') + ')');
        if (tuples.length) {
          await target.query(
            'INSERT INTO ' + table.name + ' (' + table.columns.join(',') + ') VALUES ' + tuples.join(','),
            values
          );
        }
      }
    }

    const counts = {};
    for (let i = 0; i < TABLES.length; i++) {
      const table = TABLES[i];
      const actual = Number((await target.query('SELECT COUNT(*)::int AS n FROM ' + table.name)).rows[0].n);
      if (actual !== sourceRows[i].length) {
        throw new Error('Row-count verification failed for ' + table.name);
      }
      counts[table.name] = actual;
      await target.query(
        "SELECT setval(pg_get_serial_sequence('" + table.name + "','id'), COALESCE((SELECT MAX(id) FROM " + table.name + "), 1), (SELECT COUNT(*) > 0 FROM " + table.name + "))"
      );
    }

    await target.query('COMMIT');
    targetTransaction = false;
    await source.query('COMMIT');
    sourceTransaction = false;
    console.log('NEON_MIGRATION_VERIFIED ' + JSON.stringify(counts));
    return counts;
  } catch (error) {
    if (targetTransaction) await target.query('ROLLBACK').catch(() => {});
    if (sourceTransaction) await source.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    source.release();
    target.release();
    await targetPool.end();
  }
};
