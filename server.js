'use strict';
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const databaseEnvKey = process.env.USE_NEON_DATABASE === 'true' ? 'NEON_DATABASE_URL' : 'DATABASE_URL';
const required = [databaseEnvKey, 'JWT_SECRET', 'ADMIN_USERNAME', 'ADMIN_PASSWORD', 'FRONTEND_ORIGIN'];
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
app.use((req, res, next) => {
  if (process.env.MAINTENANCE_MODE === 'true' && req.path !== '/health') return res.status(503).json({ error: 'Temporarily unavailable during a database upgrade.' });
  next();
});

const pool = new Pool({
  connectionString: process.env[databaseEnvKey],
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
function currencyForCountry(country) {
  const name = String(country || '').trim().toLowerCase();
  const map = {
    'israel':'ILS','nigeria':'NGN','united states':'USD','united states of america':'USD',
    'united kingdom':'GBP','canada':'CAD','australia':'AUD','new zealand':'NZD',
    'south africa':'ZAR','ghana':'GHS','kenya':'KES','uganda':'UGX','tanzania':'TZS',
    'india':'INR','pakistan':'PKR','bangladesh':'BDT','sri lanka':'LKR','nepal':'NPR',
    'united arab emirates':'AED','saudi arabia':'SAR','qatar':'QAR','kuwait':'KWD',
    'bahrain':'BHD','oman':'OMR','japan':'JPY','china':'CNY','hong kong':'HKD',
    'singapore':'SGD','malaysia':'MYR','indonesia':'IDR','philippines':'PHP',
    'thailand':'THB','south korea':'KRW','turkey':'TRY','switzerland':'CHF',
    'sweden':'SEK','norway':'NOK','denmark':'DKK','poland':'PLN','czechia':'CZK',
    'czech republic':'CZK','hungary':'HUF','romania':'RON','bulgaria':'BGN',
    'russia':'RUB','ukraine':'UAH','brazil':'BRL','mexico':'MXN','argentina':'ARS',
    'chile':'CLP','colombia':'COP','peru':'PEN','jamaica':'JMD',
    'trinidad and tobago':'TTD','barbados':'BBD','bahamas':'BSD',
    'france':'EUR','germany':'EUR','italy':'EUR','spain':'EUR','portugal':'EUR',
    'ireland':'EUR','netherlands':'EUR','belgium':'EUR','austria':'EUR',
    'greece':'EUR','finland':'EUR','cyprus':'EUR','estonia':'EUR','latvia':'EUR',
    'lithuania':'EUR','slovakia':'EUR','slovenia':'EUR','croatia':'EUR',
    'luxembourg':'EUR','malta':'EUR'
  };
  return map[name] || 'USD';
}
function publicProfile(row, accounts = []) {
  const currency = currencyForCountry(row.country);
  return {
    id: row.id,
    currency,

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
    status: row.status || 'active',
    accounts
  };
}
function toMinorUnits(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0 || n > 100000000 || !/^\d+(\.\d{1,2})?$/.test(String(value))) return null;
  const minor = Math.round(n * 100);
  return Number.isSafeInteger(minor) ? minor : null;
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
    CREATE TABLE IF NOT EXISTS demo_beneficiaries (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      transfer_type VARCHAR(20) NOT NULL CHECK (transfer_type IN ('local','international')),
      full_name VARCHAR(120) NOT NULL,
      bank_name VARCHAR(120) NOT NULL,
      account_reference VARCHAR(80) NOT NULL,
      country VARCHAR(100) DEFAULT '',
      bank_address VARCHAR(240) DEFAULT '',
      swift_bic VARCHAR(20) DEFAULT '',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS demo_beneficiaries_user_idx ON demo_beneficiaries(user_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS demo_transfers (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES demo_users(id) ON DELETE CASCADE,
      account_id BIGINT NOT NULL REFERENCES demo_accounts(id) ON DELETE CASCADE,
      beneficiary_id BIGINT REFERENCES demo_beneficiaries(id) ON DELETE SET NULL,
      transfer_type VARCHAR(20) NOT NULL CHECK (transfer_type IN ('local','international')),
      recipient_name VARCHAR(120) NOT NULL,
      recipient_bank VARCHAR(120) NOT NULL,
      recipient_reference VARCHAR(80) NOT NULL,
      currency VARCHAR(3) NOT NULL DEFAULT 'NGN',
      amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
      reference VARCHAR(40) NOT NULL UNIQUE,
      status VARCHAR(20) NOT NULL DEFAULT 'demo_recorded' CHECK (status IN ('demo_recorded')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS demo_transfers_user_idx ON demo_transfers(user_id, created_at DESC);
  `);
  await pool.query('ALTER TABLE demo_users ADD COLUMN IF NOT EXISTS passcode_hash TEXT');
  await pool.query("ALTER TABLE demo_users ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','deactivated'))");
  await pool.query('ALTER TABLE demo_users ADD COLUMN IF NOT EXISTS deactivated_at TIMESTAMPTZ');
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
  const passcode = String(req.body.passcode || '');
  if (!firstName || !lastName || !username || !email || !country || !password || !passcode) return res.status(400).json({ error: 'Complete all required fields.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a valid sample email address.' });
  if (!/^[a-zA-Z0-9_.-]{3,40}$/.test(username)) return res.status(400).json({ error: 'Username must be 3–40 characters and use letters, numbers, dots, dashes or underscores.' });
  if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Your demo password must be between 8 and 72 characters.' });
  if (!/^\d{4}$/.test(passcode)) return res.status(400).json({ error: 'Your demo passcode must contain exactly 4 digits.' });
  if (!['Personal','Business','Savings'].includes(accountType)) return res.status(400).json({ error: 'Choose a valid sample account type.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const hash = await bcrypt.hash(password, 12);
    const passcodeHash = await bcrypt.hash(passcode, 12);
    const created = await client.query(
      'INSERT INTO demo_users(first_name,last_name,username,email,phone,country,city,account_type,password_hash,passcode_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *',
      [firstName,lastName,username,email,phone,country,city,accountType,hash,passcodeHash]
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
    if (user.status === 'deactivated') return res.status(403).json({ error: 'This profile is currently deactivated. Please contact support.' });
    const challengeToken = jwt.sign({ role: 'passcode_pending' }, process.env.JWT_SECRET, { subject: String(user.id), expiresIn: '5m', issuer: 'harborline-demo' });
    res.json({ challengeToken, profile: { email: user.email, fullName: [user.first_name,user.last_name].filter(Boolean).join(' ') }, passcodeSetupRequired: !user.passcode_hash });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Unable to sign in right now. Please try again.' });
  }
});
app.post('/api/verify-passcode', loginLimiter, async (req, res) => {
  const challengeToken = String(req.body.challengeToken || '');
  const passcode = String(req.body.passcode || '');
  if (!/^\d{4}$/.test(passcode)) return res.status(400).json({ error: 'Enter your 4-digit demo passcode.' });
  try {
    const challenge = jwt.verify(challengeToken, process.env.JWT_SECRET, { issuer: 'harborline-demo' });
    if (challenge.role !== 'passcode_pending') return res.status(401).json({ error: 'Please sign in again.' });
    const found = await pool.query('SELECT * FROM demo_users WHERE id=$1', [challenge.sub]);
    const user = found.rows[0];
    if (!user) return res.status(401).json({ error: 'Profile not found. Please sign in again.' });
    if (user.status === 'deactivated') return res.status(403).json({ error: 'This profile is currently deactivated. Please contact support.' });
    if (!user.passcode_hash) {
      const hash = await bcrypt.hash(passcode, 12);
      await pool.query('UPDATE demo_users SET passcode_hash=$1 WHERE id=$2 AND passcode_hash IS NULL', [hash,user.id]);
    } else if (!(await bcrypt.compare(passcode, user.passcode_hash))) {
      return res.status(401).json({ error: 'That passcode does not match this demo profile.' });
    }
    const accounts = await pool.query('SELECT account_type,balance_minor FROM demo_accounts WHERE user_id=$1 ORDER BY id', [user.id]);
    res.json({ token: issueToken(user.id, 'user'), profile: publicProfile(user, accounts.rows) });
  } catch (err) {
    if (err.name === 'TokenExpiredError' || err.name === 'JsonWebTokenError') return res.status(401).json({ error: 'Your sign-in step expired. Please enter your email and password again.' });
    console.error('Passcode verification error:', err.message);
    res.status(500).json({ error: 'Unable to verify your demo passcode.' });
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

// Public balance-management endpoints were removed. All balance adjustments require an authenticated admin token.


function validText(value, max) { const v=String(value||'').trim(); return v && v.length<=max ? v : null; }
app.get('/api/beneficiaries', requireAuth('user'), async (req,res) => {
  try {
    const r=await pool.query('SELECT id,transfer_type,full_name,bank_name,account_reference,country,bank_address,swift_bic,created_at FROM demo_beneficiaries WHERE user_id=$1 ORDER BY created_at DESC',[req.auth.sub]);
    res.json({beneficiaries:r.rows});
  } catch(err) { console.error('Beneficiary list error:',err.message); res.status(500).json({error:'Unable to load saved beneficiaries.'}); }
});
app.post('/api/beneficiaries', requireAuth('user'), async (req,res) => {
  const type=String(req.body.transferType||'local');
  const name=validText(req.body.fullName,120), bank=validText(req.body.bankName,120), account=validText(req.body.accountReference,80);
  const country=String(req.body.country||'').trim().slice(0,100), address=String(req.body.bankAddress||'').trim().slice(0,240), swift=String(req.body.swiftBic||'').trim().slice(0,20);
  if(!['local','international'].includes(type)||!name||!bank||!account) return res.status(400).json({error:'Enter valid beneficiary details.'});
  if(type==='international'&&(!country||!swift)) return res.status(400).json({error:'Country and SWIFT/BIC are required for an international beneficiary.'});
  try {
    const r=await pool.query('INSERT INTO demo_beneficiaries(user_id,transfer_type,full_name,bank_name,account_reference,country,bank_address,swift_bic) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,transfer_type,full_name,bank_name,account_reference,country,bank_address,swift_bic,created_at',[req.auth.sub,type,name,bank,account,country,address,swift]);
    res.status(201).json({beneficiary:r.rows[0]});
  } catch(err) { console.error('Beneficiary save error:',err.message); res.status(500).json({error:'Unable to save this beneficiary.'}); }
});
app.delete('/api/beneficiaries/:id', requireAuth('user'), async (req,res) => {
  try { const r=await pool.query('DELETE FROM demo_beneficiaries WHERE id=$1 AND user_id=$2 RETURNING id',[req.params.id,req.auth.sub]); if(!r.rowCount)return res.status(404).json({error:'Beneficiary not found.'}); res.json({ok:true}); }
  catch(err) { console.error('Beneficiary delete error:',err.message); res.status(500).json({error:'Unable to delete this beneficiary.'}); }
});
app.post('/api/transfers', requireAuth('user'), async (req,res) => {
  const type=String(req.body.transferType||'local'), accountType=String(req.body.accountType||'everyday');
  const amountMinor=toMinorUnits(req.body.amount), name=validText(req.body.recipientName,120), bank=validText(req.body.recipientBank,120), reference=validText(req.body.recipientReference,80);
  const currency=String(req.body.currency||'NGN').toUpperCase();
  const beneficiaryId=req.body.beneficiaryId?String(req.body.beneficiaryId):null;
  if(!['local','international'].includes(type)||!['everyday','savings'].includes(accountType)||!amountMinor||!name||!bank||!reference||!['NGN','USD','GBP','EUR'].includes(currency)) return res.status(400).json({error:'Complete all transfer fields with a valid amount and supported sample currency.'});
  if(type==='international'&&currency==='NGN') return res.status(400).json({error:'Choose a foreign sample currency for an international transfer.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    if(beneficiaryId){const b=await client.query('SELECT id FROM demo_beneficiaries WHERE id=$1 AND user_id=$2',[beneficiaryId,req.auth.sub]);if(!b.rowCount){await client.query('ROLLBACK');return res.status(400).json({error:'Selected beneficiary is not saved to this profile.'});}}
    const a=await client.query('SELECT id,balance_minor FROM demo_accounts WHERE user_id=$1 AND account_type=$2 FOR UPDATE',[req.auth.sub,accountType]);
    if(!a.rowCount){await client.query('ROLLBACK');return res.status(404).json({error:'Sample account not found.'});}
    const balance=Number(a.rows[0].balance_minor);
    if(!Number.isSafeInteger(balance)||balance<amountMinor){await client.query('ROLLBACK');return res.status(400).json({error:'Insufficient illustrative balance for this sample transfer.'});}
    const next=balance-amountMinor, transferRef='HL-DEMO-'+require('crypto').randomBytes(6).toString('hex').toUpperCase();
    await client.query('UPDATE demo_accounts SET balance_minor=$1 WHERE id=$2',[next,a.rows[0].id]);
    await client.query("INSERT INTO demo_ledger(user_id,account_id,direction,amount_minor,reason,admin_username,balance_after_minor) VALUES($1,$2,'subtract',$3,$4,'sample-transfer',$5)",[req.auth.sub,a.rows[0].id,amountMinor,'Sample transfer to '+name,next]);
    const saved=await client.query("INSERT INTO demo_transfers(user_id,account_id,beneficiary_id,transfer_type,recipient_name,recipient_bank,recipient_reference,currency,amount_minor,reference) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id,reference,status,created_at",[req.auth.sub,a.rows[0].id,beneficiaryId,type,name,bank,reference,currency,amountMinor,transferRef]);
    await client.query('COMMIT');
    res.status(201).json({transfer:saved.rows[0],balanceMinor:String(next),message:'Sample transfer recorded. No money was sent.'});
  } catch(err) { await client.query('ROLLBACK'); console.error('Sample transfer error:',err.message); res.status(500).json({error:'Unable to record this sample transfer.'}); }
  finally { client.release(); }
});
app.get('/api/transfers', requireAuth('user'), async (req,res) => {
  try { const r=await pool.query('SELECT id,transfer_type,recipient_name,recipient_bank,recipient_reference,currency,amount_minor,reference,status,created_at FROM demo_transfers WHERE user_id=$1 ORDER BY created_at DESC LIMIT 100',[req.auth.sub]); res.json({transfers:r.rows}); }
  catch(err) { console.error('Transfer history error:',err.message); res.status(500).json({error:'Unable to load sample transfer history.'}); }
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
      SELECT u.id,u.first_name,u.last_name,u.username,u.email,u.phone,u.country,u.city,u.account_type,u.created_at,u.status,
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
app.post('/api/admin/profiles/:id/status', requireAuth('admin'), async (req, res) => {
  const status = String(req.body.status || '');
  if (!['active','deactivated'].includes(status)) return res.status(400).json({ error: 'Choose a valid profile status.' });
  try {
    const r = await pool.query(
      "UPDATE demo_users SET status=$1, deactivated_at=CASE WHEN $1='deactivated' THEN NOW() ELSE NULL END WHERE id=$2 RETURNING id,status,deactivated_at",
      [status, req.params.id]
    );
    if (!r.rowCount) return res.status(404).json({ error: 'Profile not found.' });
    res.json({ ok: true, profile: r.rows[0] });
  } catch (err) { console.error('Profile status update error:', err.message); res.status(500).json({ error: 'Unable to update this profile status.' }); }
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
initDb().then(async () => { if (process.env.RUN_NEON_MIGRATION === 'true') { const counts = await require('./migrate-neon')(pool, process.env.NEON_DATABASE_URL); console.log('Neon migration completed:', JSON.stringify(counts)); } return app.listen(port, '0.0.0.0', () => console.log('Harborline demo API listening on', port)); })
  .catch(err => { console.error('Database initialization failed:', err); process.exit(1); });
