// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');

const db = require('./db');
const { requireAuth } = require('./middleware/auth');

const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';

const app = express();
app.use(cors({ origin: 'http://localhost:5173' })); // под фронт Vite
app.use(express.json());
app.use(morgan('dev'));

/* ---------- helper db functions ---------- */
const findUserByEmail = (email) =>
  db.prepare('SELECT id, email, password_hash as passwordHash, name FROM users WHERE email = ?').get(email);

const createUser = (email, passwordHash, name) => {
  const stmt = db.prepare('INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)');
  const info = stmt.run(email, passwordHash, name || null);
  return { id: info.lastInsertRowid, email, name };
};

const getUserById = (id) =>
  db.prepare('SELECT id, email, name FROM users WHERE id = ?').get(id);

/* ---------- AUTH ROUTES ---------- */

/**
 * POST /auth/register
 * body: { email, password, name? }
 */
app.post('/auth/register', async (req, res) => {
  try {
    const { email, password, name } = req.body || {};
    if (!email || !password) return res.status(400).json({ message: 'Email and password required' });

    // check existing
    const existing = findUserByEmail(email);
    if (existing) return res.status(409).json({ message: 'Email already registered' });

    // hash
    const saltRounds = 10;
    const passwordHash = await bcrypt.hash(password, saltRounds);

    const user = createUser(email, passwordHash, name);

    const token = jwt.sign({ sub: String(user.id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });

    return res.status(201).json({ token, user: { id: String(user.id), email: user.email, name: user.name } });
  } catch (err) {
    console.error('Register error', err);
    return res.status(500).json({ message: 'Server error' });
  }
});

/**
 * POST /auth/login
 * body: { email, password }
 */
app.post('/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ message: 'Email and password required' });

    const user = findUserByEmail(email);
    if (!user) return res.status(401).json({ message: 'Invalid credentials' });

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(401).json({ message: 'Invalid credentials' });

    const token = jwt.sign({ sub: String(user.id) }, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
    return res.json({ token, user: { id: String(user.id), email: user.email, name: user.name } });
  } catch (err) {
    console.error('Login error', err);
    return res.status(500).json({ message: 'Server error' });
  }
});

/**
 * GET /auth/me
 * headers: Authorization: Bearer <token>
 */
app.get('/auth/me', requireAuth, (req, res) => {
  const u = getUserById(req.user.id);
  if (!u) return res.status(404).json({ message: 'User not found' });
  res.json({ id: String(u.id), email: u.email, name: u.name });
});

/* ---------- Protected API: transactions (demo) ---------- */

/**
 * GET /api/transactions
 * returns transactions for current user
 */
app.get('/api/transactions', requireAuth, (req, res) => {
  const stmt = db.prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY date DESC, created_at DESC');
  const rows = stmt.all(req.user.id);
  res.json(rows);
});

/**
 * POST /api/transactions
 * body: { type, amount, currency?, category_id?, date?, note? }
 * user_id is set from token
 */
app.post('/api/transactions', requireAuth, (req, res) => {
  const { type, amount, currency, category_id, date, note } = req.body || {};
  if (!type || !amount) return res.status(400).json({ message: 'type and amount required' });

  const id = uuidv4();
  const stmt = db.prepare(`
    INSERT INTO transactions (id, user_id, type, amount, currency, category_id, date, note)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(id, req.user.id, type, amount, currency || 'RUB', category_id || null, date || new Date().toISOString(), note || null);

  const inserted = db.prepare('SELECT * FROM transactions WHERE id = ?').get(id);
  res.status(201).json(inserted);
});

/* ---------- simple ownership check for DELETE (demo) ---------- */
app.delete('/api/transactions/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  const record = db.prepare('SELECT * FROM transactions WHERE id = ?').get(id);
  if (!record) return res.status(404).json({ message: 'Not found' });
  if (String(record.user_id) !== String(req.user.id)) return res.status(403).json({ message: 'Forbidden' });

  db.prepare('DELETE FROM transactions WHERE id = ?').run(id);
  res.status(204).send();
});

/* ---------- start server ---------- */
app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
});
