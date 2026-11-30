'use strict';
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const required = ['DATABASE_URL', 'JWT_SECRET', 'ADMIN_USERNAME', 'ADMIN_PASSWORD', 'FRONTEND_ORIGIN'];
for (const key of required) {
  if (!process.env[key]) {
    console.error('Missing required environment variable:', key);
    process.exit(1);
  }
}
const app = express();
app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors({
  origin: [...process.env.FRONTEND_ORIGIN.split(',').map(s => s.trim()), 'https://harborline-admin-panel.onrender.com'],
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '20kb' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : false
});

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false });
const registerLimiter = rateLimit({ windowMs: 60 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false });
const adminLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 6, standardHeaders: 'draft-7', legacyHeaders: false });
const publicAdminLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 60, standardHeaders: 'draft-7', legacyHeaders: false });

function issueToken(subject, role) {
  return jwt.sign({ role }, process.env.JWT_SECRET, { subject: String(subject), expiresIn: '12h', issuer: 'harborline-demo' });
}
function requireAuth(role) {
  return (req, res, next) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!token) return res.status(401).json({ error: 'Please sign in to continue.' });
    try {
      const payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: 'harborline-demo' });
      if (role && payload.role !== role) return res.status(403).json({ error: 'You do not have permission to access this page.' });
      req.auth = payload;
      next();
    } catch {
      return res.status(401).json({ error: 'Your session has expired. Please sign in again.' });
    }
  };
}
function publicProfile(row, accounts = []) {
  return {
    id: row.id,
    firstName: row.first_name,
    lastName: row.last_name,
    fullName: [row.first_name, row.last_name].filter(Boolean).join(' '),
    username: row.username,
    email: row.email,
    phone: row.phone || '',
    country: row.country || '',
    city: row.city || '',
    accountType: row.account_type,
    createdAt: row.created_at,
    accounts
  };
}
function toMinorUnits(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0 || n > 100000000 || !/^\d+(\.\d{1,2})?$/.test(String(value))) return null;
  const minor = Math.round(n * 100);
  return Number.isSafeInteger(minor) ? minor : null;
}
async function migrateToNeon() {
  if (process.env.MIGRATE_TO_NEON !== 'true') return;
  if (!process.env.NEON_DATABASE_URL) throw new Error('NEON_DATABASE_URL is required for migration');
  const target = new Pool({ connectionString: process.env.NEON_DATABASE_URL, max: 2, connectionTimeoutMillis: 15000, ssl: { rejectUnauthorized: false } });
  const client = await target.connect();
  try {
    await client.query('BEGIN');
    await client.query(`
      CREATE TABLE IF NOT EXISTS demo_users (
        id BIGSERIAL PRIMARY KEY, first_name VARCHAR(60) NOT NULL, last_name VARCHAR(60) NOT NULL,
        username VARCHAR(40) NOT NULL, email VARCHAR(160) NOT NULL, phone VARCHAR(30) DEFAULT '',
        country VARCHAR(100) NOT NULL, city VARCHAR(100) DEFAULT '', account_type VARCHAR(30) NOT NULL DEFAULT 'Personal',
        password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE UNIQUE INDEX IF NOT EXISTS demo_users_email_lower_uq ON demo_users (LOWER(email));
      CREATE UNIQUE INDEX IF NOT EXISTS demo_users_username_lower_uq ON demo_users (LOWER(username));
      CREATE TABLE IF NOT EXISTS demo_accounts (
        id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
        account_type VARCHAR(20) NOT NULL CHECK (account_type IN ('everyday','savings')),
        balance_minor BIGINT NOT NULL DEFAULT 0 CHECK (balance_minor >= 0), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        UNIQUE(user_id, account_type)
      );
      CREATE TABLE IF NOT EXISTS demo_ledger (
        id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
        account_id BIGINT NOT NULL REFERENCES demo_accounts(id) ON DELETE CASCADE,
        direction VARCHAR(10) NOT NULL CHECK (direction IN ('add','subtract')),
        amount_minor BIGINT NOT NULL CHECK (amount_minor > 0), reason VARCHAR(240) NOT NULL,
        admin_username VARCHAR(100) NOT NULL, balance_after_minor BIGINT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS demo_ledger_user_created_idx ON demo_ledger(user_id, created_at DESC);
    `);
    const specs = [
      ['demo_users', 'id,first_name,last_name,username,email,phone,country,city,account_type,password_hash,created_at'],
      ['demo_accounts', 'id,user_id,account_type,balance_minor,created_at'],
      ['demo_ledger', 'id,user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor,created_at']
    ];
    const sourceRows = [];
    const targetRows = [];
    for (const [table, columns] of specs) {
      sourceRows.push((await pool.query('SELECT ' + columns + ' FROM ' + table + ' ORDER BY id')).rows);
      targetRows.push((await client.query('SELECT ' + columns + ' FROM ' + table + ' ORDER BY id')).rows);
    }
    const targetTotal = targetRows.reduce((n, rows) => n + rows.length, 0);
    const sourceTotal = sourceRows.reduce((n, rows) => n + rows.length, 0);
    if (targetTotal > 0) {
      const identical = specs.every((spec, i) => JSON.stringify(sourceRows[i]) === JSON.stringify(targetRows[i]));
      if (!identical) throw new Error('Neon already contains data that does not exactly match the source; migration stopped safely');
      await client.query('COMMIT');
      console.log('Neon migration already verified; row counts match:', specs.map((s, i) => s[0] + '=' + sourceRows[i].length).join(', '));
      return;
    }
    for (let i = 0; i < specs.length; i++) {
      const [table, columns] = specs[i];
      const names = columns.split(',');
      const rows = sourceRows[i];
      for (let offset = 0; offset < rows.length; offset += 500) {
        const batch = rows.slice(offset, offset + 500);
        const values = [];
        const tuples = batch.map((row, rowIndex) => '(' + names.map((name, colIndex) => {
          values.push(row[name]);
          return '
  await pool.query(`
    CREATE TABLE IF NOT EXISTS demo_users (
      id BIGSERIAL PRIMARY KEY,
      first_name VARCHAR(60) NOT NULL,
      last_name VARCHAR(60) NOT NULL,
      username VARCHAR(40) NOT NULL,
      email VARCHAR(160) NOT NULL,
      phone VARCHAR(30) DEFAULT '',
      country VARCHAR(100) NOT NULL,
      city VARCHAR(100) DEFAULT '',
      account_type VARCHAR(30) NOT NULL DEFAULT 'Personal',
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS demo_users_email_lower_uq ON demo_users (LOWER(email));
    CREATE UNIQUE INDEX IF NOT EXISTS demo_users_username_lower_uq ON demo_users (LOWER(username));
    CREATE TABLE IF NOT EXISTS demo_accounts (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      account_type VARCHAR(20) NOT NULL CHECK (account_type IN ('everyday','savings')),
      balance_minor BIGINT NOT NULL DEFAULT 0 CHECK (balance_minor >= 0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id, account_type)
    );
    CREATE TABLE IF NOT EXISTS demo_ledger (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      account_id BIGINT NOT NULL REFERENCES demo_accounts(id) ON DELETE CASCADE,
      direction VARCHAR(10) NOT NULL CHECK (direction IN ('add','subtract')),
      amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
      reason VARCHAR(240) NOT NULL,
      admin_username VARCHAR(100) NOT NULL,
      balance_after_minor BIGINT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS demo_ledger_user_created_idx ON demo_ledger(user_id, created_at DESC);
  `);
}
app.get('/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'Harborline demo API' }); }
  catch { res.status(503).json({ ok: false }); }
});
app.post('/api/register', registerLimiter, async (req, res) => {
  const firstName = String(req.body.firstName || '').trim();
  const lastName = String(req.body.lastName || '').trim();
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const country = String(req.body.country || '').trim();
  const city = String(req.body.city || '').trim();
  const phone = String(req.body.phone || '').trim();
  const accountType = String(req.body.accountType || 'Personal').trim();
  const password = String(req.body.password || '');
  if (!firstName || !lastName || !username || !email || !country || !password) return res.status(400).json({ error: 'Complete all required fields.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a valid sample email address.' });
  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–40 characters and use letters, numbers, dots, dashes or underscores.' });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Your demo password must be between 8 and 72 characters.' });
  if (!['Personal','Business','Savings'].includes(accountType)) return res.status(400).json({ error: 'Choose a valid sample account type.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const hash = await bcrypt.hash(password, 12);
    const created = await client.query(
      'INSERT INTO demo_users(first_name,last_name,username,email,phone,country,city,account_type,password_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *',
      [firstName,lastName,username,email,phone,country,city,accountType,hash]
    );
    const user = created.rows[0];
    const accounts = await client.query(
      "INSERT INTO demo_accounts(user_id,account_type) VALUES($1,'everyday'),($1,'savings') RETURNING account_type,balance_minor",
      [user.id]
    );
    await client.query('COMMIT');
    const token = issueToken(user.id, 'user');
    res.status(201).json({ token, profile: publicProfile(user, accounts.rows) });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.status(409).json({ error: 'That email address or username is already registered. Try signing in instead.' });
    console.error('Registration error:', err.message);
    res.status(500).json({ error: 'We could not create your sample profile right now. Please try again.' });
  } finally { client.release(); }
});
app.post('/api/login', loginLimiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!email || !password) return res.status(400).json({ error: 'Enter your email address and demo password.' });
  try {
    const found = await pool.query('SELECT * FROM demo_users WHERE LOWER(email)=LOWER($1)', [email]);
    const user = found.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [user.id]);
    res.json({ token: issueToken(user.id, 'user'), profile: publicProfile(user, accounts.rows) });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Unable to sign in right now. Please try again.' });
  }
});
app.get('/api/me', requireAuth('user'), async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM demo_users WHERE id=$1', [req.auth.sub]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Sample profile not found.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [req.auth.sub]);
    const history = await pool.query('SELECT direction,amount_minor,reason,balance_after_minor,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 10', [req.auth.sub]);
    res.json({ profile: publicProfile(result.rows[0], accounts.rows), history: history.rows });
  } catch (err) {
    console.error('Profile lookup error:', err.message);
    res.status(500).json({ error: 'Unable to load your sample profile.' });
  }
});

app.get('/api/public-admin/stats', publicAdminLimiter, async (_req, res) => {
  try { const r=await pool.query(`SELECT COUNT(DISTINCT u.id)::int AS profiles, COALESCE(SUM(a.balance_minor),0)::text AS total_minor FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id`); const ledger=await pool.query('SELECT COUNT(*)::int AS adjustments FROM demo_ledger'); res.json({profiles:r.rows[0].profiles,totalMinor:r.rows[0].total_minor,adjustments:ledger.rows[0].adjustments}); }
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load demo summary.'});}
});
app.get('/api/public-admin/profiles', publicAdminLimiter, async (req,res)=>{
  const search=String(req.query.search||'').trim().slice(0,20);
  try { const r=await pool.query(`SELECT u.id, COALESCE(MAX(a.balance_minor) FILTER (WHERE a.account_type='everyday'),0)::text AS everyday_minor, COALESCE(MAX(a.balance_minor) FILTER (WHERE a.account_type='savings'),0)::text AS savings_minor FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id WHERE ($1='' OR u.id::text=$1) GROUP BY u.id ORDER BY u.id DESC LIMIT 100`,[search]); res.json({profiles:r.rows.map(x=>({id:x.id,everydayMinor:x.everyday_minor,savingsMinor:x.savings_minor}))});}
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load sample profiles.'});}
});
app.get('/api/public-admin/profiles/:id', publicAdminLimiter, async(req,res)=>{
  try { const user=await pool.query('SELECT id FROM demo_users WHERE id=$1',[req.params.id]); if(!user.rows[0])return res.status(404).json({error:'Sample profile not found.'}); const accounts=await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1',[req.params.id]); const history=await pool.query('SELECT direction,amount_minor,reason,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 30',[req.params.id]); const balance=type=>String((accounts.rows.find(a=>a.account_type===type)||{}).balance_minor||0); res.json({profile:{id:user.rows[0].id,everydayMinor:balance('everyday'),savingsMinor:balance('savings')},history:history.rows.map(x=>({direction:x.direction,amountMinor:x.amount_minor,reason:x.reason,createdAt:x.created_at}))});}
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load sample account.'});}
});
app.post('/api/public-admin/profiles/:id/adjust', publicAdminLimiter, async(req,res)=>{
  const accountType=String(req.body.accountType||''),direction=String(req.body.direction||''),reason=String(req.body.reason||'').trim().slice(0,240),amountMinor=toMinorUnits(req.body.amount);
  if(!['everyday','savings'].includes(accountType)||!['add','subtract'].includes(direction)||!reason||!amountMinor)return res.status(400).json({error:'Enter a valid amount, account, adjustment type and reason.'});
  const client=await pool.connect();
  try { await client.query('BEGIN'); const locked=await client.query('SELECT a.id,a.balance_minor FROM demo_accounts a JOIN demo_users u ON u.id=a.user_id WHERE u.id=$1 AND a.account_type=$2 FOR UPDATE',[req.params.id,accountType]); if(!locked.rows[0]){await client.query('ROLLBACK');return res.status(404).json({error:'Sample account not found.'});} const current=Number(locked.rows[0].balance_minor),next=direction==='add'?current+amountMinor:current-amountMinor; if(!Number.isSafeInteger(next)||next<0){await client.query('ROLLBACK');return res.status(400).json({error:'This adjustment would make the sample balance negative or too large.'});} await client.query('UPDATE demo_accounts SET balance_minor=$1 WHERE id=$2',[next,locked.rows[0].id]); await client.query('INSERT INTO demo_ledger(user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor) VALUES($1,$2,$3,$4,$5,$6,$7)',[req.params.id,locked.rows[0].id,direction,amountMinor,reason,'public-demo-panel',next]); await client.query('COMMIT');res.json({ok:true,balanceMinor:String(next),accountType});}
  catch(err){await client.query('ROLLBACK');console.error('Public demo adjustment error:',err.message);res.status(500).json({error:'Unable to update the illustrative balance.'});} finally{client.release();}
});

app.post('/api/admin/login', adminLimiter, (req, res) => {
  const username = String(req.body.username || '');
  const password = String(req.body.password || '');
  const safeEqual = (a,b) => {
    const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
    return aa.length === bb.length && require('crypto').timingSafeEqual(aa,bb);
  };
  if (!safeEqual(username, process.env.ADMIN_USERNAME) || !safeEqual(password, process.env.ADMIN_PASSWORD)) {
    return res.status(401).json({ error: 'Admin username or password is incorrect.' });
  }
  res.json({ token: issueToken('admin', 'admin'), admin: { username: process.env.ADMIN_USERNAME } });
});
app.get('/api/admin/stats', requireAuth('admin'), async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT COUNT(DISTINCT u.id)::int AS profiles,
      COALESCE(SUM(a.balance_minor),0)::text AS total_minor
      FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id
    `);
    const ledger = await pool.query('SELECT COUNT(*)::int AS adjustments FROM demo_ledger');
    res.json({ profiles: r.rows[0].profiles, totalMinor: r.rows[0].total_minor, adjustments: ledger.rows[0].adjustments });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to load admin summary.' }); }
});
app.get('/api/admin/profiles', requireAuth('admin'), async (req, res) => {
  const search = String(req.query.search || '').trim().slice(0,100);
  try {
    const r = await pool.query(`
      SELECT u.id,u.first_name,u.last_name,u.username,u.email,u.phone,u.country,u.city,u.account_type,u.created_at,
      COALESCE(json_agg(json_build_object('accountType',a.account_type,'balanceMinor',a.balance_minor)) FILTER (WHERE a.id IS NOT NULL),'[]') AS accounts
      FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id
      WHERE ($1='' OR u.email ILIKE $2 OR u.username ILIKE $2 OR (u.first_name||' '||u.last_name) ILIKE $2)
      GROUP BY u.id ORDER BY u.created_at DESC LIMIT 100
    `, [search, '%' + search + '%']);
    res.json({ profiles: r.rows.map(row => publicProfile(row, row.accounts)) });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to search sample profiles.' }); }
});
app.get('/api/admin/profiles/:id', requireAuth('admin'), async (req, res) => {
  try {
    const user = await pool.query('SELECT * FROM demo_users WHERE id=$1', [req.params.id]);
    if (!user.rows[0]) return res.status(404).json({ error: 'Sample profile not found.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [req.params.id]);
    const history = await pool.query('SELECT id,direction,amount_minor,reason,admin_username,balance_after_minor,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50', [req.params.id]);
    res.json({ profile: publicProfile(user.rows[0], accounts.rows), history: history.rows });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to load this profile.' }); }
});
app.post('/api/admin/profiles/:id/adjust', requireAuth('admin'), async (req, res) => {
  const accountType = String(req.body.accountType || '');
  const direction = String(req.body.direction || '');
  const reason = String(req.body.reason || '').trim().slice(0,240);
  const amountMinor = toMinorUnits(req.body.amount);
  if (!['everyday','savings'].includes(accountType) || !['add','subtract'].includes(direction) || !reason || !amountMinor) {
    return res.status(400).json({ error: 'Enter a valid amount, account, adjustment type and reason.' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const locked = await client.query('SELECT a.id,a.balance_minor FROM demo_accounts a JOIN demo_users u ON u.id=a.user_id WHERE u.id=$1 AND a.account_type=$2 FOR UPDATE', [req.params.id, accountType]);
    if (!locked.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Sample account not found.' }); }
    const current = Number(locked.rows[0].balance_minor);
    const next = direction === 'add' ? current + amountMinor : current - amountMinor;
    if (!Number.isSafeInteger(next) || next < 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'This adjustment would make the sample balance negative or too large.' }); }
    await client.query('UPDATE demo_accounts SET balance_minor=$1 WHERE id=$2', [next, locked.rows[0].id]);
    await client.query(
      'INSERT INTO demo_ledger(user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor) VALUES($1,$2,$3,$4,$5,$6,$7)',
      [req.params.id,locked.rows[0].id,direction,amountMinor,reason,process.env.ADMIN_USERNAME,next]
    );
    await client.query('COMMIT');
    res.json({ ok: true, balanceMinor: String(next), accountType });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Balance adjustment error:', err.message);
    res.status(500).json({ error: 'Unable to update the illustrative balance.' });
  } finally { client.release(); }
});
app.use((err, _req, res, _next) => {
  console.error('Unhandled API error:', err.message);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});
const port = Number(process.env.PORT || 10000);
initDb().then(migrateToNeon).then(() => app.listen(port, '0.0.0.0', () => console.log('Harborline demo API listening on', port)))
  .catch(err => { console.error('Database initialization failed:', err); process.exit(1); });
 + values.length;
        }).join(',') + ')');
        if (tuples.length) await client.query('INSERT INTO ' + table + ' (' + columns + ') VALUES ' + tuples.join(','), values);
      }
    }
    for (const [table] of specs) {
      await client.query("SELECT setval(pg_get_serial_sequence('" + table + "','id'), COALESCE((SELECT MAX(id) FROM " + table + "), 1), (SELECT COUNT(*) > 0 FROM " + table + "))");
    }
    const verified = [];
    for (let i = 0; i < specs.length; i++) {
      const count = Number((await client.query('SELECT COUNT(*)::int AS n FROM ' + specs[i][0])).rows[0].n);
      if (count !== sourceRows[i].length) throw new Error('Row-count verification failed for ' + specs[i][0]);
      verified.push(specs[i][0] + '=' + count);
    }
    await client.query('COMMIT');
    console.log('Neon migration completed and verified:', verified.join(', '), 'total=' + sourceTotal);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
    await target.end();
  }
}
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS demo_users (
      id BIGSERIAL PRIMARY KEY,
      first_name VARCHAR(60) NOT NULL,
      last_name VARCHAR(60) NOT NULL,
      username VARCHAR(40) NOT NULL,
      email VARCHAR(160) NOT NULL,
      phone VARCHAR(30) DEFAULT '',
      country VARCHAR(100) NOT NULL,
      city VARCHAR(100) DEFAULT '',
      account_type VARCHAR(30) NOT NULL DEFAULT 'Personal',
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE UNIQUE INDEX IF NOT EXISTS demo_users_email_lower_uq ON demo_users (LOWER(email));
    CREATE UNIQUE INDEX IF NOT EXISTS demo_users_username_lower_uq ON demo_users (LOWER(username));
    CREATE TABLE IF NOT EXISTS demo_accounts (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      account_type VARCHAR(20) NOT NULL CHECK (account_type IN ('everyday','savings')),
      balance_minor BIGINT NOT NULL DEFAULT 0 CHECK (balance_minor >= 0),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(user_id, account_type)
    );
    CREATE TABLE IF NOT EXISTS demo_ledger (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      account_id BIGINT NOT NULL REFERENCES demo_accounts(id) ON DELETE CASCADE,
      direction VARCHAR(10) NOT NULL CHECK (direction IN ('add','subtract')),
      amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
      reason VARCHAR(240) NOT NULL,
      admin_username VARCHAR(100) NOT NULL,
      balance_after_minor BIGINT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS demo_ledger_user_created_idx ON demo_ledger(user_id, created_at DESC);
  `);
}
app.get('/health', async (_req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true, service: 'Harborline demo API' }); }
  catch { res.status(503).json({ ok: false }); }
});
app.post('/api/register', registerLimiter, async (req, res) => {
  const firstName = String(req.body.firstName || '').trim();
  const lastName = String(req.body.lastName || '').trim();
  const username = String(req.body.username || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const country = String(req.body.country || '').trim();
  const city = String(req.body.city || '').trim();
  const phone = String(req.body.phone || '').trim();
  const accountType = String(req.body.accountType || 'Personal').trim();
  const password = String(req.body.password || '');
  if (!firstName || !lastName || !username || !email || !country || !password) return res.status(400).json({ error: 'Complete all required fields.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a valid sample email address.' });
  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–40 characters and use letters, numbers, dots, dashes or underscores.' });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Your demo password must be between 8 and 72 characters.' });
  if (!['Personal','Business','Savings'].includes(accountType)) return res.status(400).json({ error: 'Choose a valid sample account type.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const hash = await bcrypt.hash(password, 12);
    const created = await client.query(
      'INSERT INTO demo_users(first_name,last_name,username,email,phone,country,city,account_type,password_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *',
      [firstName,lastName,username,email,phone,country,city,accountType,hash]
    );
    const user = created.rows[0];
    const accounts = await client.query(
      "INSERT INTO demo_accounts(user_id,account_type) VALUES($1,'everyday'),($1,'savings') RETURNING account_type,balance_minor",
      [user.id]
    );
    await client.query('COMMIT');
    const token = issueToken(user.id, 'user');
    res.status(201).json({ token, profile: publicProfile(user, accounts.rows) });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.status(409).json({ error: 'That email address or username is already registered. Try signing in instead.' });
    console.error('Registration error:', err.message);
    res.status(500).json({ error: 'We could not create your sample profile right now. Please try again.' });
  } finally { client.release(); }
});
app.post('/api/login', loginLimiter, async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!email || !password) return res.status(400).json({ error: 'Enter your email address and demo password.' });
  try {
    const found = await pool.query('SELECT * FROM demo_users WHERE LOWER(email)=LOWER($1)', [email]);
    const user = found.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'Email or password is incorrect.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [user.id]);
    res.json({ token: issueToken(user.id, 'user'), profile: publicProfile(user, accounts.rows) });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Unable to sign in right now. Please try again.' });
  }
});
app.get('/api/me', requireAuth('user'), async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM demo_users WHERE id=$1', [req.auth.sub]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Sample profile not found.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [req.auth.sub]);
    const history = await pool.query('SELECT direction,amount_minor,reason,balance_after_minor,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 10', [req.auth.sub]);
    res.json({ profile: publicProfile(result.rows[0], accounts.rows), history: history.rows });
  } catch (err) {
    console.error('Profile lookup error:', err.message);
    res.status(500).json({ error: 'Unable to load your sample profile.' });
  }
});

app.get('/api/public-admin/stats', publicAdminLimiter, async (_req, res) => {
  try { const r=await pool.query(`SELECT COUNT(DISTINCT u.id)::int AS profiles, COALESCE(SUM(a.balance_minor),0)::text AS total_minor FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id`); const ledger=await pool.query('SELECT COUNT(*)::int AS adjustments FROM demo_ledger'); res.json({profiles:r.rows[0].profiles,totalMinor:r.rows[0].total_minor,adjustments:ledger.rows[0].adjustments}); }
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load demo summary.'});}
});
app.get('/api/public-admin/profiles', publicAdminLimiter, async (req,res)=>{
  const search=String(req.query.search||'').trim().slice(0,20);
  try { const r=await pool.query(`SELECT u.id, COALESCE(MAX(a.balance_minor) FILTER (WHERE a.account_type='everyday'),0)::text AS everyday_minor, COALESCE(MAX(a.balance_minor) FILTER (WHERE a.account_type='savings'),0)::text AS savings_minor FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id WHERE ($1='' OR u.id::text=$1) GROUP BY u.id ORDER BY u.id DESC LIMIT 100`,[search]); res.json({profiles:r.rows.map(x=>({id:x.id,everydayMinor:x.everyday_minor,savingsMinor:x.savings_minor}))});}
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load sample profiles.'});}
});
app.get('/api/public-admin/profiles/:id', publicAdminLimiter, async(req,res)=>{
  try { const user=await pool.query('SELECT id FROM demo_users WHERE id=$1',[req.params.id]); if(!user.rows[0])return res.status(404).json({error:'Sample profile not found.'}); const accounts=await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1',[req.params.id]); const history=await pool.query('SELECT direction,amount_minor,reason,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 30',[req.params.id]); const balance=type=>String((accounts.rows.find(a=>a.account_type===type)||{}).balance_minor||0); res.json({profile:{id:user.rows[0].id,everydayMinor:balance('everyday'),savingsMinor:balance('savings')},history:history.rows.map(x=>({direction:x.direction,amountMinor:x.amount_minor,reason:x.reason,createdAt:x.created_at}))});}
  catch(err){console.error(err.message);res.status(500).json({error:'Unable to load sample account.'});}
});
app.post('/api/public-admin/profiles/:id/adjust', publicAdminLimiter, async(req,res)=>{
  const accountType=String(req.body.accountType||''),direction=String(req.body.direction||''),reason=String(req.body.reason||'').trim().slice(0,240),amountMinor=toMinorUnits(req.body.amount);
  if(!['everyday','savings'].includes(accountType)||!['add','subtract'].includes(direction)||!reason||!amountMinor)return res.status(400).json({error:'Enter a valid amount, account, adjustment type and reason.'});
  const client=await pool.connect();
  try { await client.query('BEGIN'); const locked=await client.query('SELECT a.id,a.balance_minor FROM demo_accounts a JOIN demo_users u ON u.id=a.user_id WHERE u.id=$1 AND a.account_type=$2 FOR UPDATE',[req.params.id,accountType]); if(!locked.rows[0]){await client.query('ROLLBACK');return res.status(404).json({error:'Sample account not found.'});} const current=Number(locked.rows[0].balance_minor),next=direction==='add'?current+amountMinor:current-amountMinor; if(!Number.isSafeInteger(next)||next<0){await client.query('ROLLBACK');return res.status(400).json({error:'This adjustment would make the sample balance negative or too large.'});} await client.query('UPDATE demo_accounts SET balance_minor=$1 WHERE id=$2',[next,locked.rows[0].id]); await client.query('INSERT INTO demo_ledger(user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor) VALUES($1,$2,$3,$4,$5,$6,$7)',[req.params.id,locked.rows[0].id,direction,amountMinor,reason,'public-demo-panel',next]); await client.query('COMMIT');res.json({ok:true,balanceMinor:String(next),accountType});}
  catch(err){await client.query('ROLLBACK');console.error('Public demo adjustment error:',err.message);res.status(500).json({error:'Unable to update the illustrative balance.'});} finally{client.release();}
});

app.post('/api/admin/login', adminLimiter, (req, res) => {
  const username = String(req.body.username || '');
  const password = String(req.body.password || '');
  const safeEqual = (a,b) => {
    const aa = Buffer.from(String(a)); const bb = Buffer.from(String(b));
    return aa.length === bb.length && require('crypto').timingSafeEqual(aa,bb);
  };
  if (!safeEqual(username, process.env.ADMIN_USERNAME) || !safeEqual(password, process.env.ADMIN_PASSWORD)) {
    return res.status(401).json({ error: 'Admin username or password is incorrect.' });
  }
  res.json({ token: issueToken('admin', 'admin'), admin: { username: process.env.ADMIN_USERNAME } });
});
app.get('/api/admin/stats', requireAuth('admin'), async (_req, res) => {
  try {
    const r = await pool.query(`
      SELECT COUNT(DISTINCT u.id)::int AS profiles,
      COALESCE(SUM(a.balance_minor),0)::text AS total_minor
      FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id
    `);
    const ledger = await pool.query('SELECT COUNT(*)::int AS adjustments FROM demo_ledger');
    res.json({ profiles: r.rows[0].profiles, totalMinor: r.rows[0].total_minor, adjustments: ledger.rows[0].adjustments });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to load admin summary.' }); }
});
app.get('/api/admin/profiles', requireAuth('admin'), async (req, res) => {
  const search = String(req.query.search || '').trim().slice(0,100);
  try {
    const r = await pool.query(`
      SELECT u.id,u.first_name,u.last_name,u.username,u.email,u.phone,u.country,u.city,u.account_type,u.created_at,
      COALESCE(json_agg(json_build_object('accountType',a.account_type,'balanceMinor',a.balance_minor)) FILTER (WHERE a.id IS NOT NULL),'[]') AS accounts
      FROM demo_users u LEFT JOIN demo_accounts a ON a.user_id=u.id
      WHERE ($1='' OR u.email ILIKE $2 OR u.username ILIKE $2 OR (u.first_name||' '||u.last_name) ILIKE $2)
      GROUP BY u.id ORDER BY u.created_at DESC LIMIT 100
    `, [search, '%' + search + '%']);
    res.json({ profiles: r.rows.map(row => publicProfile(row, row.accounts)) });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to search sample profiles.' }); }
});
app.get('/api/admin/profiles/:id', requireAuth('admin'), async (req, res) => {
  try {
    const user = await pool.query('SELECT * FROM demo_users WHERE id=$1', [req.params.id]);
    if (!user.rows[0]) return res.status(404).json({ error: 'Sample profile not found.' });
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [req.params.id]);
    const history = await pool.query('SELECT id,direction,amount_minor,reason,admin_username,balance_after_minor,created_at FROM demo_ledger WHERE user_id=$1 ORDER BY created_at DESC LIMIT 50', [req.params.id]);
    res.json({ profile: publicProfile(user.rows[0], accounts.rows), history: history.rows });
  } catch (err) { console.error(err.message); res.status(500).json({ error: 'Unable to load this profile.' }); }
});
app.post('/api/admin/profiles/:id/adjust', requireAuth('admin'), async (req, res) => {
  const accountType = String(req.body.accountType || '');
  const direction = String(req.body.direction || '');
  const reason = String(req.body.reason || '').trim().slice(0,240);
  const amountMinor = toMinorUnits(req.body.amount);
  if (!['everyday','savings'].includes(accountType) || !['add','subtract'].includes(direction) || !reason || !amountMinor) {
    return res.status(400).json({ error: 'Enter a valid amount, account, adjustment type and reason.' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const locked = await client.query('SELECT a.id,a.balance_minor FROM demo_accounts a JOIN demo_users u ON u.id=a.user_id WHERE u.id=$1 AND a.account_type=$2 FOR UPDATE', [req.params.id, accountType]);
    if (!locked.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Sample account not found.' }); }
    const current = Number(locked.rows[0].balance_minor);
    const next = direction === 'add' ? current + amountMinor : current - amountMinor;
    if (!Number.isSafeInteger(next) || next < 0) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'This adjustment would make the sample balance negative or too large.' }); }
    await client.query('UPDATE demo_accounts SET balance_minor=$1 WHERE id=$2', [next, locked.rows[0].id]);
    await client.query(
      'INSERT INTO demo_ledger(user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor) VALUES($1,$2,$3,$4,$5,$6,$7)',
      [req.params.id,locked.rows[0].id,direction,amountMinor,reason,process.env.ADMIN_USERNAME,next]
    );
    await client.query('COMMIT');
    res.json({ ok: true, balanceMinor: String(next), accountType });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('Balance adjustment error:', err.message);
    res.status(500).json({ error: 'Unable to update the illustrative balance.' });
  } finally { client.release(); }
});
app.use((err, _req, res, _next) => {
  console.error('Unhandled API error:', err.message);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});
const port = Number(process.env.PORT || 10000);
initDb().then(() => app.listen(port, '0.0.0.0', () => console.log('Harborline demo API listening on', port)))
  .catch(err => { console.error('Database initialization failed:', err); process.exit(1); });
