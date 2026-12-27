const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
if (fs.existsSync(path.join(__dirname, '.env'))) process.loadEnvFile(path.join(__dirname, '.env'));
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { db, secret } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
app.disable('x-powered-by');
app.set('trust proxy', 'loopback'); // รับ IP จริงจาก Caddy/Cloudflare Tunnel ในเครื่องเดียวกัน
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'"
  });
  next();
});
app.use(express.json({ limit: '200kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

class Fail extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }
const q = (sql) => db.prepare(sql);
const settings = () => Object.fromEntries(q('SELECT key, value FROM settings').all().map(r => [r.key, r.value]));
const baht = (s) => s / 100;
const satang = (v) => {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0 || n > 1000000) throw new Fail('จำนวนเงินไม่ถูกต้อง');
  return Math.round(n * 100);
};
const text = (v, max = 200) => String(v ?? '').trim().slice(0, max);
const rand = (n = 4) => crypto.randomBytes(n).toString('hex').toUpperCase();
const userById = (id) => q('SELECT * FROM users WHERE id = ?').get(id);
// ปลดล็อกเมื่อมียอดฝากสุทธิ (ฝากแล้วถอนคืนหมดจะถูกล็อกใหม่)
const unlocked = (u) => !!u && (u.role === 'admin' || u.total_deposit > u.total_withdraw);
const safe = (u) => ({
  id: u.id, phone: u.phone, username: u.username, role: u.role,
  balance: baht(u.balance), credit: baht(u.credit), total_deposit: baht(u.total_deposit),
  referral_code: u.referral_code, unlocked: unlocked(u)
});

// จำกัดจำนวนครั้ง กันเดา PIN และสแปม
const hits = new Map();
function limit(key, max, minutes) {
  const now = Date.now();
  let h = hits.get(key);
  if (!h || h.until < now) hits.set(key, h = { n: 0, until: now + minutes * 60000 });
  if (++h.n > max) throw new Fail(`ลองหลายครั้งเกินไป กรุณารอ ${minutes} นาที`, 429);
}
setInterval(() => { for (const [k, h] of hits) if (h.until < Date.now()) hits.delete(k); }, 600000).unref();

function currentUser(req) {
  try { return userById(jwt.verify(req.cookies.token, secret).id); } catch { return null; }
}
const need = (...roles) => (req, res, next) => {
  req.user = currentUser(req);
  if (!req.user) return next(new Fail('กรุณาเข้าสู่ระบบ', 401));
  if (roles.length && !roles.includes(req.user.role)) return next(new Fail('ไม่มีสิทธิ์', 403));
  next();
};
const cookieOpt = { httpOnly: true, sameSite: 'strict', secure: process.env.HTTPS === '1' };
const signIn = (res, u) => res.cookie('token', jwt.sign({ id: u.id }, secret, { expiresIn: '7d' }), { ...cookieOpt, maxAge: 7 * 864e5 });

// ---------- สมาชิก ----------
app.post('/api/register', (req, res) => {
  limit('reg:' + req.ip, 20, 60);
  const phone = text(req.body.phone, 10), pin = text(req.body.pin, 10);
  if (!/^0\d{8,9}$/.test(phone)) throw new Fail('เบอร์โทรไม่ถูกต้อง');
  if (!/^\d{4,6}$/.test(pin)) throw new Fail('PIN ต้องเป็นตัวเลข 4-6 หลัก');
  if (q('SELECT 1 FROM users WHERE phone = ?').get(phone)) throw new Fail('เบอร์นี้ถูกใช้แล้ว');
  const ref = q('SELECT id, role, partner_id FROM users WHERE referral_code = ?').get(text(req.body.ref, 20).toUpperCase());
  const partner = ref ? (ref.role === 'partner' ? ref.id : ref.partner_id) : null;
  const info = q('INSERT INTO users (phone, pin_hash, username, referral_code, referred_by, partner_id) VALUES (?,?,?,?,?,?)')
    .run(phone, bcrypt.hashSync(pin, 10), 'v' + rand(3).toLowerCase(), 'VR' + rand(), ref?.id ?? null, partner);
  signIn(res, { id: info.lastInsertRowid });
  res.json({ ok: true });
});
app.post('/api/login', (req, res) => {
  const phone = text(req.body.phone, 10);
  limit('ip:' + req.ip, 40, 15);
  limit('login:' + phone, 6, 15);
  const u = q('SELECT * FROM users WHERE phone = ?').get(phone);
  if (!u || !bcrypt.compareSync(String(req.body.pin ?? ''), u.pin_hash)) throw new Fail('เบอร์โทรหรือ PIN ไม่ถูกต้อง');
  hits.delete('login:' + phone);
  signIn(res, u);
  res.json({ ok: true });
});
app.post('/api/logout', (req, res) => { res.clearCookie('token', cookieOpt); res.json({ ok: true }); });
app.get('/api/boot', (req, res) => {
  const u = currentUser(req);
  res.json({ settings: settings(), user: u ? safe(u) : null });
});

// ---------- ร้านค้า ----------
app.get('/api/items', need(), (req, res) => {
  if (!unlocked(req.user)) throw new Fail('ต้องฝากเงินก่อนจึงจะดูรายการรหัสเกมได้', 403);
  const items = q(`SELECT id, title, category, image_url, price, description,
    (SELECT COUNT(*) FROM codes WHERE item_id = items.id AND sold_to IS NULL) stock
    FROM items WHERE active = 1 ORDER BY id DESC`).all();
  res.json(items.map(i => ({ ...i, price: baht(i.price) })));
});
app.get('/api/my-codes', need(), (req, res) => {
  res.json(q(`SELECT i.title, c.code, c.sold_at FROM codes c JOIN items i ON i.id = c.item_id
    WHERE c.sold_to = ? ORDER BY c.sold_at DESC, c.id DESC`).all(req.user.id));
});
app.post('/api/buy', need(), (req, res) => {
  const code = db.transaction(() => {
    const u = userById(req.user.id);
    if (!unlocked(u)) throw new Fail('ต้องฝากเงินก่อน', 403);
    const item = q('SELECT * FROM items WHERE id = ? AND active = 1').get(Number(req.body.item_id));
    if (!item) throw new Fail('ไม่พบสินค้า', 404);
    if (u.balance + u.credit < item.price) throw new Fail('ยอดเงินไม่พอ');
    const row = q('SELECT * FROM codes WHERE item_id = ? AND sold_to IS NULL ORDER BY id LIMIT 1').get(item.id);
    if (!row) throw new Fail('สินค้าหมด');
    const useCredit = Math.min(u.credit, item.price);
    const cash = item.price - useCredit;
    q('UPDATE users SET credit = credit - ?, balance = balance - ? WHERE id = ?').run(useCredit, cash, u.id);
    q('UPDATE codes SET sold_to = ?, sold_at = CURRENT_TIMESTAMP, price_paid = ? WHERE id = ?').run(u.id, item.price, row.id);
    // ค่าคอมคิดจากเงินจริงที่ใช้ซื้อเท่านั้น (ซื้อแล้วคืนเงินไม่ได้ จึงปั๊มค่าคอมไม่ได้)
    const s = settings();
    const pay = (to, rate, kind) => {
      const amount = Math.floor(cash * Math.min(Math.max(Number(rate) || 0, 0), 50) / 100);
      if (!to || to === u.id || amount <= 0) return;
      q('UPDATE users SET balance = balance + ? WHERE id = ?').run(amount, to);
      q('INSERT INTO commissions (to_user, from_user, amount, kind) VALUES (?,?,?,?)').run(to, u.id, amount, kind);
    };
    pay(u.partner_id, s.partner_rate, 'partner');
    if (u.referred_by !== u.partner_id) pay(u.referred_by, s.referral_rate, 'referral');
    return row.code;
  }).immediate();
  res.json({ ok: true, code });
});

// ---------- ฝาก / ถอน / โค้ดฟรี ----------
app.post('/api/deposit', need(), (req, res) => {
  limit('dep:' + req.user.id, 10, 10);
  let url;
  try { url = new URL(text(req.body.link, 300)); } catch { throw new Fail('ลิงก์ซองไม่ถูกต้อง'); }
  const voucher = url.searchParams.get('v') || '';
  if (url.protocol !== 'https:' || url.hostname !== 'gift.truemoney.com' || !/^[A-Za-z0-9]{10,64}$/.test(voucher))
    throw new Fail('ต้องเป็นลิงก์ https://gift.truemoney.com/campaign/?v=...');
  const amount = satang(req.body.amount);
  const min = Number(settings().min_deposit) || 0;
  if (amount < min * 100) throw new Fail(`ฝากขั้นต่ำ ${min} บาท`);
  if (q("SELECT 1 FROM deposits WHERE voucher = ? AND status != 'rejected'").get(voucher)) throw new Fail('ซองนี้ถูกส่งแล้ว');
  q('INSERT INTO deposits (user_id, amount, link, voucher) VALUES (?,?,?,?)')
    .run(req.user.id, amount, 'https://gift.truemoney.com/campaign/?v=' + voucher, voucher);
  res.json({ ok: true });
});
app.post('/api/withdraw', need(), (req, res) => {
  const amount = satang(req.body.amount);
  const account = text(req.body.account, 120);
  const min = Number(settings().min_withdraw) || 0;
  if (amount < min * 100) throw new Fail(`ถอนขั้นต่ำ ${min} บาท`);
  if (account.length < 8) throw new Fail('กรอกธนาคาร เลขบัญชี และชื่อบัญชี');
  db.transaction(() => {
    const r = q('UPDATE users SET balance = balance - ?, total_withdraw = total_withdraw + ? WHERE id = ? AND balance >= ?')
      .run(amount, amount, req.user.id, amount);
    if (!r.changes) throw new Fail('ยอดเงินที่ถอนได้ไม่พอ');
    q('INSERT INTO withdraws (user_id, amount, account) VALUES (?,?,?)').run(req.user.id, amount, account);
  }).immediate();
  res.json({ ok: true });
});
app.get('/api/history', need(), (req, res) => {
  const money = (rows) => rows.map(r => ({ ...r, amount: baht(r.amount) }));
  res.json({
    deposits: money(q('SELECT amount, status, created_at FROM deposits WHERE user_id = ? ORDER BY id DESC LIMIT 30').all(req.user.id)),
    withdraws: money(q('SELECT amount, status, created_at FROM withdraws WHERE user_id = ? ORDER BY id DESC LIMIT 30').all(req.user.id))
  });
});
app.post('/api/redeem', need(), (req, res) => {
  limit('redeem:' + req.user.id, 10, 10);
  const amount = db.transaction(() => {
    const u = userById(req.user.id);
    if (!unlocked(u)) throw new Fail('ต้องฝากเงินก่อนจึงจะใช้โค้ดเครดิตฟรีได้', 403);
    const c = q('SELECT * FROM credit_codes WHERE code = ? AND active = 1').get(text(req.body.code, 40).toUpperCase());
    if (!c || c.used >= c.max_uses) throw new Fail('โค้ดไม่ถูกต้องหรือถูกใช้ครบแล้ว');
    if (q('SELECT 1 FROM redemptions WHERE code_id = ? AND user_id = ?').get(c.id, u.id)) throw new Fail('คุณใช้โค้ดนี้แล้ว');
    q('INSERT INTO redemptions VALUES (?,?)').run(c.id, u.id);
    q('UPDATE credit_codes SET used = used + 1 WHERE id = ?').run(c.id);
    q('UPDATE users SET credit = credit + ? WHERE id = ?').run(c.amount, u.id);
    return c.amount;
  }).immediate();
  res.json({ ok: true, amount: baht(amount) });
});
app.get('/api/referral', need(), (req, res) => {
  res.json({
    code: req.user.referral_code,
    count: q('SELECT COUNT(*) c FROM users WHERE referred_by = ?').get(req.user.id).c,
    earned: baht(q('SELECT COALESCE(SUM(amount),0) s FROM commissions WHERE to_user = ?').get(req.user.id).s)
  });
});

// ---------- พาร์ทเนอร์: เห็นเฉพาะยอดฝากและรายได้ ----------
app.get('/api/partner', need('partner'), (req, res) => {
  const id = req.user.id;
  const deposits = q(`SELECT u.username, d.amount, d.created_at FROM deposits d JOIN users u ON u.id = d.user_id
    WHERE u.partner_id = ? AND d.status = 'approved' ORDER BY d.id DESC LIMIT 200`).all(id);
  const sum = (sql) => baht(q(sql).get(id).s);
  res.json({
    total_deposit: sum("SELECT COALESCE(SUM(d.amount),0) s FROM deposits d JOIN users u ON u.id = d.user_id WHERE u.partner_id = ? AND d.status = 'approved'"),
    total_earned: sum('SELECT COALESCE(SUM(amount),0) s FROM commissions WHERE to_user = ?'),
    balance: baht(req.user.balance),
    code: req.user.referral_code,
    deposits: deposits.map(d => ({ ...d, amount: baht(d.amount) }))
  });
});

// ---------- แอดมิน ----------
const admin = express.Router();
admin.use(need('admin'));
admin.get('/data', (req, res) => {
  const money = (rows, ...keys) => rows.map(r => { for (const k of keys) r[k] = baht(r[k]); return r; });
  res.json({
    settings: settings(),
    deposits: money(q(`SELECT d.id, u.username, u.phone, d.amount, d.link, d.status, d.created_at FROM deposits d
      JOIN users u ON u.id = d.user_id ORDER BY (d.status='pending') DESC, d.id DESC LIMIT 100`).all(), 'amount'),
    withdraws: money(q(`SELECT w.id, u.username, u.phone, w.amount, w.account, w.status, w.created_at FROM withdraws w
      JOIN users u ON u.id = w.user_id ORDER BY (w.status='pending') DESC, w.id DESC LIMIT 100`).all(), 'amount'),
    items: money(q(`SELECT *, (SELECT COUNT(*) FROM codes WHERE item_id = items.id AND sold_to IS NULL) stock
      FROM items ORDER BY id DESC`).all(), 'price'),
    creditCodes: money(q('SELECT * FROM credit_codes ORDER BY id DESC').all(), 'amount'),
    users: money(q(`SELECT id, phone, username, role, balance, credit, total_deposit, total_withdraw
      FROM users ORDER BY id DESC LIMIT 500`).all(), 'balance', 'credit', 'total_deposit', 'total_withdraw')
  });
});
admin.post('/settings', (req, res) => {
  const up = q('UPDATE settings SET value = ? WHERE key = ?');
  for (const k of Object.keys(settings())) if (req.body[k] !== undefined) {
    const v = text(req.body[k], 500);
    if (k.endsWith('_color') && !/^#[0-9a-fA-F]{6}$/.test(v)) throw new Fail('สีต้องเป็นรูปแบบ #rrggbb');
    if (k.endsWith('_url') && v && !v.startsWith('https://')) throw new Fail('ลิงก์รูปต้องขึ้นต้นด้วย https://');
    if (k.startsWith('min_') && !(Number(v) >= 0)) throw new Fail('ขั้นต่ำต้องเป็นตัวเลข');
    if (k.endsWith('_rate') && !(Number(v) >= 0 && Number(v) <= 50)) throw new Fail('เปอร์เซ็นต์ต้องอยู่ระหว่าง 0-50');
    up.run(v, k);
  }
  res.json({ ok: true });
});
admin.post('/deposits/:id', (req, res) => {
  db.transaction(() => {
    const d = q("SELECT * FROM deposits WHERE id = ? AND status = 'pending'").get(req.params.id);
    if (!d) throw new Fail('รายการนี้ตรวจไปแล้ว');
    if (req.body.action === 'reject') return q("UPDATE deposits SET status = 'rejected' WHERE id = ?").run(d.id);
    if (req.body.action !== 'approve') throw new Fail('คำสั่งไม่ถูกต้อง');
    // ใช้ยอดที่แอดมินเห็นจริงในซอง ไม่เชื่อตัวเลขที่ลูกค้ากรอก
    const amount = satang(req.body.amount);
    q("UPDATE deposits SET status = 'approved', amount = ? WHERE id = ?").run(amount, d.id);
    q('UPDATE users SET balance = balance + ?, total_deposit = total_deposit + ? WHERE id = ?').run(amount, amount, d.user_id);
  }).immediate();
  res.json({ ok: true });
});
admin.post('/withdraws/:id', (req, res) => {
  db.transaction(() => {
    const w = q("SELECT * FROM withdraws WHERE id = ? AND status = 'pending'").get(req.params.id);
    if (!w) throw new Fail('รายการนี้ดำเนินการแล้ว');
    if (req.body.action === 'done') return q("UPDATE withdraws SET status = 'completed' WHERE id = ?").run(w.id);
    if (req.body.action !== 'reject') throw new Fail('คำสั่งไม่ถูกต้อง');
    q("UPDATE withdraws SET status = 'rejected' WHERE id = ?").run(w.id);
    q('UPDATE users SET balance = balance + ?, total_withdraw = total_withdraw - ? WHERE id = ?').run(w.amount, w.amount, w.user_id);
  }).immediate();
  res.json({ ok: true });
});
admin.post('/items', (req, res) => {
  const title = text(req.body.title, 120), image = text(req.body.image_url, 500);
  if (!title) throw new Fail('ใส่ชื่อสินค้า');
  if (image && !image.startsWith('https://')) throw new Fail('ลิงก์รูปต้องขึ้นต้นด้วย https://');
  q('INSERT INTO items (title, category, image_url, price, description) VALUES (?,?,?,?,?)')
    .run(title, text(req.body.category, 40) || 'เกม', image, satang(req.body.price), text(req.body.description, 500));
  res.json({ ok: true });
});
admin.post('/items/:id', (req, res) => {
  const item = q('SELECT * FROM items WHERE id = ?').get(req.params.id);
  if (!item) throw new Fail('ไม่พบสินค้า', 404);
  if (req.body.price !== undefined) q('UPDATE items SET price = ? WHERE id = ?').run(satang(req.body.price), item.id);
  if (req.body.active !== undefined) q('UPDATE items SET active = ? WHERE id = ?').run(req.body.active ? 1 : 0, item.id);
  if (req.body.codes !== undefined) {
    const add = q('INSERT OR IGNORE INTO codes (item_id, code) VALUES (?,?)');
    db.transaction(() => String(req.body.codes).split(/\r?\n/).map(s => s.trim()).filter(Boolean).forEach(c => add.run(item.id, c)))();
  }
  res.json({ ok: true });
});
admin.post('/credit-codes', (req, res) => {
  const code = text(req.body.code, 40).toUpperCase() || 'FREE' + rand(4);
  const max = Math.floor(Number(req.body.max_uses));
  if (!(max >= 1)) throw new Fail('จำนวนสิทธิ์ต้องอย่างน้อย 1');
  if (q('SELECT 1 FROM credit_codes WHERE code = ?').get(code)) throw new Fail('โค้ดนี้มีแล้ว');
  q('INSERT INTO credit_codes (code, amount, max_uses) VALUES (?,?,?)').run(code, satang(req.body.amount), max);
  res.json({ ok: true, code });
});
admin.post('/partners', (req, res) => {
  const phone = text(req.body.phone, 10), pin = text(req.body.pin, 10);
  if (!/^0\d{8,9}$/.test(phone) || !/^\d{6}$/.test(pin)) throw new Fail('เบอร์ไม่ถูกต้อง หรือ PIN พาร์ทเนอร์ไม่ครบ 6 หลัก');
  if (q('SELECT 1 FROM users WHERE phone = ?').get(phone)) throw new Fail('เบอร์นี้มีแล้ว');
  q("INSERT INTO users (phone, pin_hash, username, role, referral_code) VALUES (?,?,?,'partner',?)")
    .run(phone, bcrypt.hashSync(pin, 10), text(req.body.username, 40) || 'partner' + phone.slice(-4), 'PT' + rand());
  res.json({ ok: true });
});
admin.post('/users/:id/pin', (req, res) => {
  const u = userById(req.params.id);
  const pin = text(req.body.pin, 10);
  if (!u || u.role === 'admin' || !/^\d{6}$/.test(pin)) throw new Fail('PIN ใหม่ต้องเป็นตัวเลข 6 หลัก');
  q('UPDATE users SET pin_hash = ? WHERE id = ?').run(bcrypt.hashSync(pin, 10), u.id);
  res.json({ ok: true });
});
app.use('/api/admin', admin);

app.use('/api', (req, res) => res.status(404).json({ error: 'ไม่พบ' }));
app.use((err, req, res, next) => {
  if (!(err instanceof Fail)) console.error(err);
  res.status(err.status || 500).json({ error: err instanceof Fail ? err.message : 'เกิดข้อผิดพลาด' });
});
app.listen(PORT, () => console.log(`เปิดเว็บที่ http://localhost:${PORT}`));
