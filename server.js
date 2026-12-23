const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const multer = require('multer');
const { Server } = require('socket.io');

const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const UP = path.join(DATA, 'uploads');
fs.mkdirSync(UP, { recursive: true });
const ADMIN_USER = process.env.ADMIN_USER || 'zeus_nistam';
const ADMIN_PASS = process.env.ADMIN_PASS || 'e12345.';
const EMOJI = ['👍', '❤️', '😂', '😮', '😢', '🙏'];
const ICE = [{ urls: 'stun:stun.l.google.com:19302' }];
if (process.env.TURN_URL) {
  ICE.push({ urls: process.env.TURN_URL, username: process.env.TURN_USER || '', credential: process.env.TURN_PASS || '' });
}

const db = new Database(path.join(DATA, 'app.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, name TEXT, pass TEXT,
  bio TEXT DEFAULT '', color TEXT DEFAULT '#3390ec', theme TEXT DEFAULT 'light',
  avatar TEXT DEFAULT '', banned INTEGER DEFAULT 0, created INTEGER, last_seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, user_id INTEGER, admin INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS chats(id INTEGER PRIMARY KEY, type TEXT, title TEXT DEFAULT '', owner_id INTEGER, created INTEGER);
CREATE TABLE IF NOT EXISTS members(chat_id INTEGER, user_id INTEGER, last_read INTEGER DEFAULT 0, PRIMARY KEY(chat_id, user_id));
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY, chat_id INTEGER, sender_id INTEGER, kind TEXT, body TEXT DEFAULT '',
  file TEXT, duration INTEGER DEFAULT 0, reply_to INTEGER, edited INTEGER DEFAULT 0, created INTEGER);
CREATE TABLE IF NOT EXISTS hidden(message_id INTEGER, user_id INTEGER, PRIMARY KEY(message_id, user_id));
CREATE TABLE IF NOT EXISTS reactions(message_id INTEGER, user_id INTEGER, emoji TEXT, PRIMARY KEY(message_id, user_id));
CREATE INDEX IF NOT EXISTS i_msg_chat ON messages(chat_id, id);
`);
const q = (s) => db.prepare(s);
const now = () => Date.now();

const storage = multer.diskStorage({
  destination: UP,
  filename: (_, f, cb) => cb(null, crypto.randomBytes(12).toString('hex') + path.extname(f.originalname).toLowerCase().slice(0, 10)),
});
const upload = multer({ storage, limits: { fileSize: 25 * 1024 * 1024 } });
const dropFile = (name) => { if (name) fs.unlink(path.join(UP, path.basename(name)), () => {}); };

const pub = (u) => ({ id: u.id, username: u.username, name: u.name, bio: u.bio, color: u.color, theme: u.theme, avatar: u.avatar, last_seen: u.last_seen });
const tokenOf = (req) => (req.headers.authorization || '').replace(/^Bearer /, '') || req.query.t || '';
const sessionOf = (t) => q('SELECT tk.user_id uid, tk.admin, u.banned FROM tokens tk LEFT JOIN users u ON u.id = tk.user_id WHERE tk.token = ?').get(t || '');
const isMember = (cid, uid) => !!q('SELECT 1 FROM members WHERE chat_id = ? AND user_id = ?').get(cid, uid);
const isOnline = (uid) => (io.sockets.adapter.rooms.get('user:' + uid)?.size || 0) > 0;
const validReply = (cid, v) => {
  const id = +v;
  return id && q('SELECT id FROM messages WHERE id = ? AND chat_id = ?').get(id, cid) ? id : null;
};
const notifyChat = (cid) => io.to('chat:' + cid).emit('chat:update', { id: cid });

function issue(uid) {
  const token = crypto.randomBytes(32).toString('hex');
  q('INSERT INTO tokens(token, user_id) VALUES (?, ?)').run(token, uid);
  return { token, user: pub(q('SELECT * FROM users WHERE id = ?').get(uid)) };
}
function auth(req, res, next) {
  const s = sessionOf(tokenOf(req));
  if (!s || s.admin || !s.uid) return res.status(401).json({ error: 'لطفا وارد شوید' });
  if (s.banned) return res.status(403).json({ error: 'حساب شما مسدود شده است' });
  req.uid = s.uid;
  next();
}
function adminAuth(req, res, next) {
  const s = sessionOf(tokenOf(req));
  if (!s || !s.admin) return res.status(401).json({ error: 'دسترسی ندارید' });
  next();
}

function memberList(cid) {
  return q(`SELECT u.id, u.username, u.name, u.color, u.avatar, u.last_seen, m.last_read
    FROM members m JOIN users u ON u.id = m.user_id WHERE m.chat_id = ?`).all(cid)
    .map((m) => ({ ...m, online: isOnline(m.id) }));
}
function chatsOf(uid) {
  return q(`SELECT c.* FROM chats c JOIN members m ON m.chat_id = c.id WHERE m.user_id = ?`).all(uid).map((c) => {
    const members = memberList(c.id);
    const other = c.type === 'direct' ? members.find((m) => m.id !== uid) : null;
    const me = members.find((m) => m.id === uid);
    const last = q(`SELECT m.id, m.kind, m.body, m.sender_id FROM messages m WHERE m.chat_id = ?
      AND NOT EXISTS (SELECT 1 FROM hidden h WHERE h.message_id = m.id AND h.user_id = ?) ORDER BY m.id DESC LIMIT 1`).get(c.id, uid) || null;
    const unread = q(`SELECT COUNT(*) n FROM messages m WHERE m.chat_id = ? AND m.id > ? AND m.sender_id <> ?
      AND NOT EXISTS (SELECT 1 FROM hidden h WHERE h.message_id = m.id AND h.user_id = ?)`).get(c.id, me.last_read, uid, uid).n;
    return { id: c.id, type: c.type, title: other ? other.name : c.title, owner_id: c.owner_id, other, members, last, unread };
  }).sort((a, b) => (b.last?.id || 0) - (a.last?.id || 0));
}
function msgRow(id) {
  const m = q(`SELECT m.*, u.name sender, u.color, r.kind reply_kind, r.body reply_body, rs.name reply_sender
    FROM messages m JOIN users u ON u.id = m.sender_id
    LEFT JOIN messages r ON r.id = m.reply_to
    LEFT JOIN users rs ON rs.id = r.sender_id WHERE m.id = ?`).get(id);
  if (!m) return null;
  m.reactions = q('SELECT emoji, COUNT(*) n, GROUP_CONCAT(user_id) uids FROM reactions WHERE message_id = ? GROUP BY emoji').all(id)
    .map((r) => ({ emoji: r.emoji, n: r.n, uids: String(r.uids).split(',').map(Number) }));
  return m;
}
function saveMsg(cid, uid, kind, body, o = {}) {
  const id = q('INSERT INTO messages(chat_id, sender_id, kind, body, file, duration, reply_to, created) VALUES (?,?,?,?,?,?,?,?)')
    .run(cid, uid, kind, body, o.file || null, o.duration || 0, o.replyTo || null, now()).lastInsertRowid;
  const m = msgRow(id);
  io.to('chat:' + cid).emit('msg:new', m);
  return m;
}
function dropMessage(id) {
  const m = q('SELECT file FROM messages WHERE id = ?').get(id);
  q('DELETE FROM reactions WHERE message_id = ?').run(id);
  q('DELETE FROM hidden WHERE message_id = ?').run(id);
  q('UPDATE messages SET reply_to = NULL WHERE reply_to = ?').run(id);
  q('DELETE FROM messages WHERE id = ?').run(id);
  if (m?.file) dropFile(m.file);
}
function deleteChat(cid) {
  q('SELECT id, file FROM messages WHERE chat_id = ?').all(cid).forEach((m) => dropMessage(m.id));
  q('DELETE FROM members WHERE chat_id = ?').run(cid);
  q('DELETE FROM chats WHERE id = ?').run(cid);
}
function deleteUser(id) {
  const u = q('SELECT avatar FROM users WHERE id = ?').get(id);
  q('SELECT id, file FROM messages WHERE sender_id = ?').all(id).forEach((m) => dropMessage(m.id));
  q('DELETE FROM reactions WHERE user_id = ?').run(id);
  q('DELETE FROM hidden WHERE user_id = ?').run(id);
  q('DELETE FROM members WHERE user_id = ?').run(id);
  q('DELETE FROM tokens WHERE user_id = ?').run(id);
  q('DELETE FROM users WHERE id = ?').run(id);
  if (u?.avatar) dropFile(u.avatar);
}
function presence(uid, online) {
  const last = q('SELECT last_seen FROM users WHERE id = ?').get(uid)?.last_seen || 0;
  q('SELECT chat_id FROM members WHERE user_id = ?').all(uid).forEach((r) =>
    io.to('chat:' + r.chat_id).emit('presence', { uid, online, last_seen: last }));
}
function joinChat(uid, cid) {
  io.in('user:' + uid).socketsJoin('chat:' + cid);
}

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UP, {
  setHeaders(res, p) {
    if (!/\.(png|jpe?g|gif|webp|ogg|webm|m4a|mp3|wav|mp4)$/i.test(p)) res.setHeader('Content-Disposition', 'attachment');
    res.setHeader('X-Content-Type-Options', 'nosniff');
  },
}));
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 30 * 1024 * 1024 });

// ---------- Auth ----------
app.post('/api/register', (req, res) => {
  const { username = '', name = '', password = '' } = req.body || {};
  if (!/^[a-z0-9_]{4,32}$/i.test(username)) return res.status(400).json({ error: 'یوزرنیم فقط انگلیسی، عدد و _ (۴ تا ۳۲ کاراکتر)' });
  if (String(password).length < 6) return res.status(400).json({ error: 'رمز حداقل ۶ کاراکتر باشد' });
  if (q('SELECT 1 FROM users WHERE username = ?').get(username)) return res.status(409).json({ error: 'این یوزرنیم گرفته شده' });
  const id = q('INSERT INTO users(username, name, pass, created, last_seen) VALUES (?,?,?,?,?)')
    .run(username, String(name).trim().slice(0, 64) || username, bcrypt.hashSync(password, 10), now(), now()).lastInsertRowid;
  res.json(issue(id));
});
app.post('/api/login', (req, res) => {
  const u = q('SELECT * FROM users WHERE username = ?').get(String((req.body || {}).username || ''));
  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.pass)) return res.status(401).json({ error: 'یوزرنیم یا رمز اشتباه است' });
  if (u.banned) return res.status(403).json({ error: 'حساب شما مسدود شده است' });
  res.json(issue(u.id));
});
app.get('/api/me', auth, (req, res) => res.json(pub(q('SELECT * FROM users WHERE id = ?').get(req.uid))));
app.patch('/api/me', auth, (req, res) => {
  const u = q('SELECT * FROM users WHERE id = ?').get(req.uid);
  const b = req.body || {};
  if (b.password !== undefined && b.password !== '' && String(b.password).length < 6) return res.status(400).json({ error: 'رمز حداقل ۶ کاراکتر باشد' });
  q('UPDATE users SET name=?, bio=?, color=?, theme=? WHERE id=?').run(
    String(b.name ?? u.name).trim().slice(0, 64) || u.name,
    String(b.bio ?? u.bio).slice(0, 200),
    /^#[0-9a-f]{6}$/i.test(b.color) ? b.color : u.color,
    b.theme === 'dark' || b.theme === 'light' ? b.theme : u.theme,
    req.uid
  );
  if (b.password) q('UPDATE users SET pass=? WHERE id=?').run(bcrypt.hashSync(String(b.password), 10), req.uid);
  res.json(pub(q('SELECT * FROM users WHERE id = ?').get(req.uid)));
});
app.post('/api/avatar', auth, upload.single('file'), (req, res) => {
  const f = req.file;
  if (!f || !/^image\/(png|jpe?g|gif|webp)$/.test(f.mimetype)) { if (f) dropFile(f.filename); return res.status(400).json({ error: 'فقط تصویر png/jpg/gif/webp' }); }
  const old = q('SELECT avatar FROM users WHERE id = ?').get(req.uid)?.avatar;
  if (old) dropFile(old);
  q('UPDATE users SET avatar = ? WHERE id = ?').run(f.filename, req.uid);
  res.json(pub(q('SELECT * FROM users WHERE id = ?').get(req.uid)));
});
app.get('/api/ice', auth, (req, res) => res.json(ICE));
app.get('/api/users/search', auth, (req, res) => {
  const s = String(req.query.q || '').replace(/[^a-z0-9_]/gi, '').slice(0, 32);
  if (!s) return res.json([]);
  res.json(q('SELECT id, username, name, avatar FROM users WHERE username LIKE ? AND banned = 0 LIMIT 10').all(s + '%'));
});

// ---------- Chats ----------
app.get('/api/chats', auth, (req, res) => res.json(chatsOf(req.uid)));
app.post('/api/chats', auth, (req, res) => {
  const { type, username, title, usernames } = req.body || {};
  const isDirect = type === 'direct';
  let ids;
  if (isDirect) {
    const o = q('SELECT id FROM users WHERE username = ? AND banned = 0').get(String(username || ''));
    if (!o) return res.status(404).json({ error: 'کاربری با این یوزرنیم پیدا نشد' });
    if (o.id === req.uid) return res.status(400).json({ error: 'با خودتان نمی‌توانید چت کنید' });
    const ex = q(`SELECT c.id FROM chats c WHERE c.type = 'direct'
      AND EXISTS (SELECT 1 FROM members WHERE chat_id = c.id AND user_id = ?)
      AND EXISTS (SELECT 1 FROM members WHERE chat_id = c.id AND user_id = ?)`).get(req.uid, o.id);
    if (ex) return res.json({ id: ex.id });
    ids = [req.uid, o.id];
  } else {
    const name = String(title || '').trim().slice(0, 64);
    if (!name) return res.status(400).json({ error: 'نام گروه را وارد کنید' });
    const found = (Array.isArray(usernames) ? usernames : [])
      .map((n) => q('SELECT id FROM users WHERE username = ? AND banned = 0').get(String(n).trim())).filter(Boolean).map((x) => x.id);
    ids = [...new Set([req.uid, ...found])];
  }
  const cid = q('INSERT INTO chats(type, title, owner_id, created) VALUES (?,?,?,?)')
    .run(isDirect ? 'direct' : 'group', isDirect ? '' : String(title).trim().slice(0, 64), req.uid, now()).lastInsertRowid;
  ids.forEach((id) => {
    q('INSERT INTO members(chat_id, user_id, last_read) VALUES (?,?,0)').run(cid, id);
    joinChat(id, cid);
    io.to('user:' + id).emit('chat:new');
  });
  res.json({ id: cid });
});
app.patch('/api/chats/:id', auth, (req, res) => {
  const cid = +req.params.id;
  const c = q('SELECT * FROM chats WHERE id = ?').get(cid);
  if (!c || c.type !== 'group' || c.owner_id !== req.uid) return res.status(403).json({ error: 'فقط سازنده گروه می‌تواند نام را تغییر دهد' });
  const t = String((req.body || {}).title || '').trim().slice(0, 64);
  if (!t) return res.status(400).json({ error: 'نام نامعتبر است' });
  q('UPDATE chats SET title = ? WHERE id = ?').run(t, cid);
  notifyChat(cid);
  res.json({ ok: true });
});
app.post('/api/chats/:id/members', auth, (req, res) => {
  const cid = +req.params.id;
  const c = q('SELECT * FROM chats WHERE id = ?').get(cid);
  if (!c || c.type !== 'group' || !isMember(cid, req.uid)) return res.status(403).json({ error: 'دسترسی ندارید' });
  const list = (Array.isArray(req.body.usernames) ? req.body.usernames : []).map((n) => String(n).trim()).filter(Boolean);
  const lastId = q('SELECT COALESCE(MAX(id), 0) n FROM messages WHERE chat_id = ?').get(cid).n;
  for (const n of list) {
    const u = q('SELECT id FROM users WHERE username = ? AND banned = 0').get(n);
    if (u && !isMember(cid, u.id)) {
      q('INSERT INTO members(chat_id, user_id, last_read) VALUES (?,?,?)').run(cid, u.id, lastId);
      joinChat(u.id, cid);
      io.to('user:' + u.id).emit('chat:new');
    }
  }
  notifyChat(cid);
  res.json({ ok: true });
});
app.post('/api/chats/:id/leave', auth, (req, res) => {
  const cid = +req.params.id;
  const c = q('SELECT * FROM chats WHERE id = ?').get(cid);
  if (!c || c.type !== 'group' || !isMember(cid, req.uid)) return res.status(403).json({ error: 'دسترسی ندارید' });
  q('DELETE FROM members WHERE chat_id = ? AND user_id = ?').run(cid, req.uid);
  io.in('user:' + req.uid).socketsLeave('chat:' + cid);
  const left = q('SELECT user_id FROM members WHERE chat_id = ? ORDER BY user_id').all(cid).map((r) => r.user_id);
  if (!left.length) deleteChat(cid);
  else {
    if (c.owner_id === req.uid) q('UPDATE chats SET owner_id = ? WHERE id = ?').run(left[0], cid);
    notifyChat(cid);
  }
  res.json({ ok: true });
});
app.get('/api/chats/:id/messages', auth, (req, res) => {
  const cid = +req.params.id;
  if (!isMember(cid, req.uid)) return res.status(403).json({ error: 'دسترسی ندارید' });
  const before = +req.query.before || Number.MAX_SAFE_INTEGER;
  const ids = q(`SELECT m.id FROM messages m WHERE m.chat_id = ? AND m.id < ?
    AND NOT EXISTS (SELECT 1 FROM hidden h WHERE h.message_id = m.id AND h.user_id = ?)
    ORDER BY m.id DESC LIMIT 60`).all(cid, before, req.uid);
  res.json(ids.map((r) => msgRow(r.id)).reverse());
});
app.post('/api/chats/:id/media', auth, upload.single('file'), (req, res) => {
  const cid = +req.params.id;
  const f = req.file;
  const fail = (msg) => { if (f) dropFile(f.filename); return res.status(400).json({ error: msg }); };
  if (!f) return fail('فایل نامعتبر است');
  if (!isMember(cid, req.uid)) return fail('دسترسی ندارید');
  let kind = req.body.kind;
  if (kind === 'voice') { if (!/^audio\//.test(f.mimetype)) return fail('فایل صوتی نامعتبر است'); }
  else if (kind === 'image') { if (!/^image\/(png|jpe?g|gif|webp)$/.test(f.mimetype)) return fail('فقط تصویر png/jpg/gif/webp'); }
  else kind = 'file';
  const body = kind === 'file' ? f.originalname.slice(0, 200) : '';
  res.json(saveMsg(cid, req.uid, kind, body, {
    file: f.filename, duration: +req.body.duration || 0, replyTo: validReply(cid, req.body.replyTo),
  }));
});

// ---------- Messages: edit, delete, react ----------
app.patch('/api/messages/:id', auth, (req, res) => {
  const id = +req.params.id;
  const m = q('SELECT * FROM messages WHERE id = ?').get(id);
  if (!m || m.sender_id !== req.uid || m.kind !== 'text') return res.status(403).json({ error: 'امکان ویرایش نیست' });
  const body = String((req.body || {}).body || '').trim().slice(0, 4000);
  if (!body) return res.status(400).json({ error: 'متن خالی است' });
  q('UPDATE messages SET body = ?, edited = 1 WHERE id = ?').run(body, id);
  io.to('chat:' + m.chat_id).emit('msg:edited', { chat_id: m.chat_id, id, body });
  res.json({ ok: true });
});
app.delete('/api/messages/:id', auth, (req, res) => {
  const id = +req.params.id;
  const m = q('SELECT * FROM messages WHERE id = ?').get(id);
  if (!m || !isMember(m.chat_id, req.uid)) return res.status(403).json({ error: 'دسترسی ندارید' });
  if (req.query.all) {
    const c = q('SELECT owner_id, type FROM chats WHERE id = ?').get(m.chat_id);
    const allowed = m.sender_id === req.uid || (c.type === 'group' && c.owner_id === req.uid);
    if (!allowed) return res.status(403).json({ error: 'فقط فرستنده می‌تواند برای همه حذف کند' });
    dropMessage(id);
    io.to('chat:' + m.chat_id).emit('msg:deleted', { chat_id: m.chat_id, id });
  } else {
    q('INSERT OR IGNORE INTO hidden(message_id, user_id) VALUES (?,?)').run(id, req.uid);
  }
  res.json({ ok: true });
});
app.post('/api/messages/:id/react', auth, (req, res) => {
  const id = +req.params.id;
  const m = q('SELECT chat_id FROM messages WHERE id = ?').get(id);
  const emoji = String((req.body || {}).emoji || '');
  if (!m || !isMember(m.chat_id, req.uid) || !EMOJI.includes(emoji)) return res.status(400).json({ error: 'نامعتبر' });
  const cur = q('SELECT emoji FROM reactions WHERE message_id = ? AND user_id = ?').get(id, req.uid);
  if (cur && cur.emoji === emoji) q('DELETE FROM reactions WHERE message_id = ? AND user_id = ?').run(id, req.uid);
  else q('INSERT OR REPLACE INTO reactions(message_id, user_id, emoji) VALUES (?,?,?)').run(id, req.uid, emoji);
  io.to('chat:' + m.chat_id).emit('msg:reactions', { chat_id: m.chat_id, id, reactions: msgRow(id).reactions });
  res.json({ ok: true });
});

// ---------- Admin ----------
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username !== ADMIN_USER || password !== ADMIN_PASS) return res.status(401).json({ error: 'اطلاعات نادرست است' });
  const token = crypto.randomBytes(32).toString('hex');
  q('INSERT INTO tokens(token, user_id, admin) VALUES (?, NULL, 1)').run(token);
  res.json({ token });
});
app.get('/api/admin/stats', adminAuth, (req, res) => res.json({
  users: q('SELECT COUNT(*) n FROM users').get().n,
  chats: q('SELECT COUNT(*) n FROM chats').get().n,
  messages: q('SELECT COUNT(*) n FROM messages').get().n,
  online: io.engine.clientsCount,
}));
app.get('/api/admin/users', adminAuth, (req, res) => res.json(q('SELECT id, username, name, created, banned, last_seen FROM users ORDER BY id DESC').all()));
app.post('/api/admin/users/:id/ban', adminAuth, (req, res) => {
  const id = +req.params.id, banned = req.body.banned ? 1 : 0;
  q('UPDATE users SET banned = ? WHERE id = ?').run(banned, id);
  if (banned) io.in('user:' + id).disconnectSockets(true);
  res.json({ ok: true });
});
app.delete('/api/admin/users/:id', adminAuth, (req, res) => {
  const id = +req.params.id;
  io.in('user:' + id).disconnectSockets(true);
  deleteUser(id);
  res.json({ ok: true });
});
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

// ---------- Realtime ----------
io.use((s, next) => {
  const r = sessionOf(s.handshake.auth?.token);
  if (!r || r.admin || !r.uid || r.banned) return next(new Error('unauthorized'));
  s.uid = r.uid;
  s.name = q('SELECT name FROM users WHERE id = ?').get(r.uid).name;
  next();
});
io.on('connection', (s) => {
  s.join('user:' + s.uid);
  q('SELECT chat_id FROM members WHERE user_id = ?').all(s.uid).forEach((r) => s.join('chat:' + r.chat_id));
  if (io.sockets.adapter.rooms.get('user:' + s.uid).size === 1) presence(s.uid, true);

  s.on('msg:send', ({ chatId, body, replyTo } = {}) => {
    const cid = +chatId;
    const text = String(body || '').trim().slice(0, 4000);
    if (!text || !isMember(cid, s.uid)) return;
    saveMsg(cid, s.uid, 'text', text, { replyTo: validReply(cid, replyTo) });
  });
  s.on('typing', ({ chatId, on } = {}) => {
    const cid = +chatId;
    if (!isMember(cid, s.uid)) return;
    s.to('chat:' + cid).emit('typing', { chat_id: cid, uid: s.uid, name: s.name, on: !!on });
  });
  s.on('chat:read', ({ chatId, id } = {}) => {
    const cid = +chatId, mid = +id;
    if (!isMember(cid, s.uid) || !mid) return;
    q('UPDATE members SET last_read = MAX(last_read, ?) WHERE chat_id = ? AND user_id = ?').run(mid, cid, s.uid);
    io.to('chat:' + cid).emit('chat:read', { chat_id: cid, uid: s.uid, id: mid });
  });
  s.on('call:signal', ({ to, data } = {}) => {
    io.to('user:' + (+to)).emit('call:signal', { from: s.uid, data });
  });
  s.on('disconnect', () => {
    if (!(io.sockets.adapter.rooms.get('user:' + s.uid)?.size)) {
      q('UPDATE users SET last_seen = ? WHERE id = ?').run(now(), s.uid);
      presence(s.uid, false);
    }
  });
});

server.listen(process.env.PORT || 3000, '0.0.0.0', () => console.log('Server running'));
