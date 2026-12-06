const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 10000;
const JWT_SECRET = process.env.JWT_SECRET || require('crypto').randomBytes(64).toString('hex');
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'https://calismak-com.onrender.com';
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.set('trust proxy', 1);
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(express.json({ limit: '10kb' }));
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin === FRONTEND_ORIGIN) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(origin === FRONTEND_ORIGIN ? 204 : 403);
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Çok fazla deneme yaptınız. Lütfen 15 dakika sonra tekrar deneyin.' } });

function normalizePhone(value) {
  let digits = String(value || '').replace(/\D/g, '');
  if (digits.startsWith('90') && digits.length === 12) digits = digits.slice(2);
  if (digits.startsWith('0') && digits.length === 11) digits = digits.slice(1);
  return /^5\d{9}$/.test(digits) ? digits : null;
}
function makeToken(user) {
  return jwt.sign({ sub: String(user.id), phone: user.phone }, JWT_SECRET, { expiresIn: '12h', issuer: 'calismak.com' });
}
function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  try {
    req.auth = jwt.verify(token, JWT_SECRET, { issuer: 'calismak.com' });
    next();
  } catch {
    res.status(401).json({ error: 'Oturumunuz sona erdi. Lütfen tekrar giriş yapın.' });
  }
}

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      full_name VARCHAR(100) NOT NULL,
      phone VARCHAR(10) NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  app.get('/health', async (_req, res) => {
    try { await pool.query('SELECT 1'); res.json({ status: 'ok' }); }
    catch { res.status(503).json({ status: 'unavailable' }); }
  });
  app.post('/api/auth/register', authLimiter, async (req, res) => {
    const fullName = String(req.body.fullName || '').trim();
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || '');
    if (fullName.length < 2 || fullName.length > 100) return res.status(400).json({ error: 'Lütfen geçerli ad ve soyad girin.' });
    if (!phone) return res.status(400).json({ error: 'Telefon numarası 5 ile başlamalı ve 10 rakam olmalıdır.' });
    if (password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Şifre en az 8 karakter olmalıdır.' });
    try {
      const hash = await bcrypt.hash(password, 12);
      const result = await pool.query('INSERT INTO users (full_name, phone, password_hash) VALUES ($1,$2,$3) RETURNING id, full_name, phone, created_at', [fullName, phone, hash]);
      const user = result.rows[0];
      res.status(201).json({ token: makeToken({ id: user.id, phone: user.phone }), user: { id: user.id, fullName: user.full_name, phone: user.phone } });
    } catch (err) {
      if (err.code === '23505') return res.status(409).json({ error: 'Bu telefon numarasıyla zaten bir hesap var. Giriş yapmayı deneyin.' });
      console.error('register error', err.message);
      res.status(500).json({ error: 'Kayıt şu anda tamamlanamadı. Lütfen tekrar deneyin.' });
    }
  });
  app.post('/api/auth/login', authLimiter, async (req, res) => {
    const phone = normalizePhone(req.body.phone);
    const password = String(req.body.password || '');
    if (!phone || !password) return res.status(400).json({ error: 'Telefon numarası veya şifre hatalı.' });
    try {
      const result = await pool.query('SELECT id, full_name, phone, password_hash FROM users WHERE phone=$1', [phone]);
      const user = result.rows[0];
      if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: 'Telefon numarası veya şifre hatalı.' });
      res.json({ token: makeToken(user), user: { id: user.id, fullName: user.full_name, phone: user.phone } });
    } catch (err) {
      console.error('login error', err.message);
      res.status(500).json({ error: 'Giriş şu anda tamamlanamadı. Lütfen tekrar deneyin.' });
    }
  });
  app.get('/api/auth/me', requireAuth, async (req, res) => {
    try {
      const result = await pool.query('SELECT id, full_name, phone FROM users WHERE id=$1', [req.auth.sub]);
      if (!result.rows[0]) return res.status(401).json({ error: 'Kullanıcı bulunamadı.' });
      const user = result.rows[0];
      res.json({ user: { id: user.id, fullName: user.full_name, phone: user.phone } });
    } catch { res.status(500).json({ error: 'Kullanıcı bilgileri alınamadı.' }); }
  });
  app.listen(PORT, '0.0.0.0', () => console.log('Çalışmak auth API listening on ' + PORT));
}
init().catch(err => { console.error('startup failed', err); process.exit(1); });
