// เงินทุกช่องเก็บเป็น "สตางค์" (จำนวนเต็ม) กันทศนิยมเพี้ยน
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
fs.mkdirSync(DATA, { recursive: true });
const db = new Database(path.join(DATA, 'shop.sqlite'));
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT UNIQUE NOT NULL, pin_hash TEXT NOT NULL, username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  balance INTEGER NOT NULL DEFAULT 0 CHECK (balance >= 0),
  credit INTEGER NOT NULL DEFAULT 0 CHECK (credit >= 0),
  total_deposit INTEGER NOT NULL DEFAULT 0,
  total_withdraw INTEGER NOT NULL DEFAULT 0,
  referral_code TEXT UNIQUE NOT NULL,
  referred_by INTEGER, partner_id INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS deposits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL, amount INTEGER NOT NULL,
  link TEXT NOT NULL, voucher TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
-- ซองที่ถูกปฏิเสธส่งใหม่ได้ ซองที่รอตรวจหรืออนุมัติแล้วส่งซ้ำไม่ได้
CREATE UNIQUE INDEX IF NOT EXISTS uniq_voucher ON deposits(voucher) WHERE status != 'rejected';
CREATE TABLE IF NOT EXISTS items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'เกม',
  image_url TEXT NOT NULL DEFAULT '', price INTEGER NOT NULL,
  description TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL, code TEXT NOT NULL,
  sold_to INTEGER, sold_at TEXT, price_paid INTEGER,
  UNIQUE (item_id, code)
);
CREATE TABLE IF NOT EXISTS credit_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL, amount INTEGER NOT NULL,
  max_uses INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS redemptions (
  code_id INTEGER NOT NULL, user_id INTEGER NOT NULL, UNIQUE (code_id, user_id)
);
CREATE TABLE IF NOT EXISTS withdraws (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL, amount INTEGER NOT NULL, account TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS commissions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  to_user INTEGER NOT NULL, from_user INTEGER NOT NULL, amount INTEGER NOT NULL,
  kind TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const defaults = {
  site_name: 'VRTEX', tagline: 'ร้านขายรหัสเกม ได้รหัสทันทีหลังซื้อ',
  logo_url: '', bg_url: '', primary_color: '#b91c1c', accent_color: '#f59e0b', bg_color: '#0f0808',
  wallet_phone: '', wallet_name: '', contact: '',
  min_deposit: '10', min_withdraw: '20', referral_rate: '5', partner_rate: '5'
};
const ins = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries(defaults)) ins.run(k, v);

if (!db.prepare("SELECT 1 FROM users WHERE role = 'admin'").get()) {
  const { ADMIN_PHONE: phone, ADMIN_PASSWORD: pass } = process.env;
  if (!/^0\d{8,9}$/.test(phone || '') || !pass || pass.length < 10 || pass.startsWith('ตั้งรหัส')) {
    console.error('กรุณาตั้ง ADMIN_PHONE และ ADMIN_PASSWORD (อย่างน้อย 10 ตัว) ในไฟล์ .env ก่อนรันครั้งแรก');
    process.exit(1);
  }
  db.prepare("INSERT INTO users (phone, pin_hash, username, role, referral_code) VALUES (?, ?, 'admin', 'admin', ?)")
    .run(phone, bcrypt.hashSync(pass, 12), 'AD' + crypto.randomBytes(4).toString('hex').toUpperCase());
}

const secretFile = path.join(DATA, 'jwt.secret');
if (!fs.existsSync(secretFile)) fs.writeFileSync(secretFile, crypto.randomBytes(48).toString('hex'), { mode: 0o600 });

module.exports = { db, secret: fs.readFileSync(secretFile, 'utf8') };
