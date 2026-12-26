#!/usr/bin/env node
require('dotenv').config();
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

const username = (process.argv[2] || process.env.APP_USERNAME || '').trim();
const password = process.argv[3] || process.env.APP_PASSWORD || '';
if (!username || !password) {
  console.error('Usage: npm run setup -- <username> <password>');
  console.error('Or set APP_USERNAME and APP_PASSWORD in .env');
  process.exit(1);
}
if (password.length < 8) {
  console.error('Password must be at least 8 characters long.');
  process.exit(1);
}
const dataDir = path.join(__dirname, '..', 'data');
fs.mkdirSync(dataDir, { recursive: true });
const usersFile = path.join(dataDir, 'users.json');
let data = { users: [] };
try { if (fs.existsSync(usersFile)) data = JSON.parse(fs.readFileSync(usersFile, 'utf8')); } catch (e) { data = { users: [] }; }
if (!Array.isArray(data.users)) data.users = [];
data.users = data.users.filter(u => u.username !== username);
data.users.push({ username, hash: bcrypt.hashSync(password, 12), createdAt: new Date().toISOString() });
fs.writeFileSync(usersFile, JSON.stringify(data, null, 2));
console.log('User created:', username);
console.log('Users file:', usersFile);
