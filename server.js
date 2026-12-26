require('dotenv').config();
const express = require('express');
const cookieSession = require('cookie-session');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(__dirname, 'data');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const BACKUP_DIR = path.join(DATA_DIR, 'backups');
const SESSION_SECRET = process.env.SESSION_SECRET || 'change-this-secret-in-env';
const VERSION = '2.0.0';

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(BACKUP_DIR, { recursive: true });

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '8mb' }));
app.use(cookieSession({
  name: 'mk.sid',
  keys: [SESSION_SECRET],
  maxAge: 7 * 24 * 60 * 60 * 1000,
  sameSite: 'lax',
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production'
}));

function todayISO() {
  const d = new Date();
  return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
}
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return fallback; }
}
function readUsers() {
  const data = readJson(USERS_FILE, { users: [] });
  return Array.isArray(data.users) ? data.users : [];
}
function writeUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify({ users }, null, 2));
}
function readStateFile() {
  return readJson(STATE_FILE, null);
}
function writeState(state, username) {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const backup = path.join(BACKUP_DIR, 'state-' + todayISO() + '.json');
      if (!fs.existsSync(backup)) fs.copyFileSync(STATE_FILE, backup);
    }
  } catch (e) { console.warn('Backup copy failed:', e.message); }
  const payload = { state, updatedAt: new Date().toISOString(), updatedBy: username || 'unknown' };
  const tmp = STATE_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(payload, null, 2));
  fs.renameSync(tmp, STATE_FILE);
}
function requireAuth(req, res, next) {
  if (!req.session || !req.session.user) return res.status(401).json({ error: 'Not signed in' });
  next();
}
function validState(state) {
  return state && typeof state === 'object' && state.settings && typeof state.settings === 'object'
    && Array.isArray(state.settings.variants) && Array.isArray(state.settings.items);
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 12, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many login attempts. Try again later.' } });

app.get('/api/health', (req, res) => res.json({ ok: true, app: 'MK Enterprise Stock Manager', version: VERSION }));
app.get('/api/session', (req, res) => {
  const user = req.session && req.session.user;
  res.json({ authenticated: !!user, username: user ? user.username : null });
});
app.post('/api/login', loginLimiter, (req, res) => {
  const username = String((req.body && req.body.username) || '').trim();
  const password = String((req.body && req.body.password) || '');
  const users = readUsers();
  if (!users.length) return res.status(503).json({ error: 'Server is not set up. Run: npm run setup -- <username> <password>' });
  const user = users.find(u => u.username === username);
  if (!user || !bcrypt.compareSync(password, user.hash)) return res.status(401).json({ error: 'Invalid username or password' });
  req.session.user = { username: user.username };
  res.json({ ok: true, username: user.username });
});
app.post('/api/logout', (req, res) => { req.session = null; res.json({ ok: true }); });

app.get('/api/state', requireAuth, (req, res) => {
  const data = readStateFile();
  res.json({ state: data && data.state ? data.state : null, updatedAt: data ? data.updatedAt : null });
});
function saveStateHandler(req, res) {
  const state = req.body && req.body.state;
  if (!validState(state)) return res.status(400).json({ error: 'Invalid data format' });
  try {
    writeState(state, req.session.user.username);
    res.json({ ok: true, updatedAt: new Date().toISOString() });
  } catch (e) {
    console.error('Save failed:', e);
    res.status(500).json({ error: 'Could not save data' });
  }
}
app.put('/api/state', requireAuth, saveStateHandler);
app.post('/api/state', requireAuth, saveStateHandler);

app.post('/api/change-password', requireAuth, (req, res) => {
  const currentPassword = String((req.body && req.body.currentPassword) || '');
  const newPassword = String((req.body && req.body.newPassword) || '');
  if (newPassword.length < 8) return res.status(400).json({ error: 'New password must be at least 8 characters' });
  const users = readUsers();
  const idx = users.findIndex(u => u.username === req.session.user.username);
  if (idx < 0) return res.status(404).json({ error: 'User not found' });
  if (!bcrypt.compareSync(currentPassword, users[idx].hash)) return res.status(400).json({ error: 'Current password is incorrect' });
  users[idx].hash = bcrypt.hashSync(newPassword, 12);
  users[idx].updatedAt = new Date().toISOString();
  writeUsers(users);
  res.json({ ok: true });
});

app.get('/api/backup', requireAuth, (req, res) => {
  if (!fs.existsSync(STATE_FILE)) return res.status(404).json({ error: 'No data yet' });
  res.download(STATE_FILE, 'mk-enterprise-server-backup-' + todayISO() + '.json');
});

app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html', maxAge: '1h' }));
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Server error' });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log('M K Enterprise Stock Manager server v' + VERSION);
  console.log('Open: http://localhost:' + PORT);
  if (SESSION_SECRET === 'change-this-secret-in-env') console.warn('WARNING: set SESSION_SECRET in .env before using this on a network.');
  if (!readUsers().length) console.warn('No user yet. Run: npm run setup -- <username> <password>');
});
