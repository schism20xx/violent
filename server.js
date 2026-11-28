'use strict';
/* Фиолетовый форум v2.0 — Node.js 22.5+, без cookies (сессия в заголовке Authorization).
   БД: PostgreSQL, если задан DATABASE_URL (нужен пакет pg), иначе SQLite-файл. */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { promisify } = require('node:util');
const scrypt = promisify(crypto.scrypt);

const E = process.env;
const PORT = +E.PORT || 3000;
const DATA_DIR = E.DATA_DIR || path.join(__dirname, 'data');
const ADMIN_PATH = '/' + (E.ADMIN_PATH || 'purple-door-4417').replace(/^\/+|\/+$/g, '');
const ADMIN_PASSWORD = E.ADMIN_PASSWORD || 'violet123';
const RULES_URL = (E.RULES_URL || '').replace(/^https:\/\/github\.com\/([^/]+\/[^/]+)\/blob\//, 'https://raw.githubusercontent.com/$1/');
const HOPS = Math.max(1, +E.TRUST_PROXY_HOPS || 1);
const PAGE = 20, SESSION_MS = 30 * 864e5, ADMIN_MS = 2 * 36e5;
const RESERVED = /^(admin|administrator|moderator|mod|root|system|админ|администратор|модератор|система)$/i;

const now = () => Date.now();
const sha = (s, n = 64) => crypto.createHash('sha256').update(s).digest('hex').slice(0, n);
const same = (a, b) => crypto.timingSafeEqual(Buffer.from(sha(a)), Buffer.from(sha(b)));
const sleep = ms => new Promise(r => setTimeout(r, ms));
class HttpError extends Error { constructor(code, msg, headers) { super(msg); this.code = code; this.headers = headers; } }
const tooMany = s => new HttpError(429, `Слишком много попыток. Подожди ${s} с.`, { 'Retry-After': s });

/* ---------- база данных ---------- */
let db, DUMMY;
const one = async (s, p) => (await db.all(s, p))[0];

async function openDb() {
  if (E.DATABASE_URL) {
    const { Pool, types } = require('pg');
    types.setTypeParser(20, v => parseInt(v, 10)); // bigint -> number
    const u = new URL(E.DATABASE_URL);
    u.searchParams.delete('sslmode');
    const ssl = E.PGSSL ? E.PGSSL === 'on' : u.hostname.includes('.');
    const pool = new Pool({ connectionString: u.href, ssl: ssl ? { rejectUnauthorized: false } : false, max: 5 });
    pool.on('error', e => console.error('[pg]', e.message));
    const all = (s, p = []) => { let i = 0; return pool.query(s.replace(/\?/g, () => '$' + ++i), p).then(r => r.rows); };
    return { kind: 'postgres', all, exec: s => pool.query(s) };
  }
  if (E.RENDER) console.warn('[!] DATABASE_URL не задан: файловая система Render стирается при перезапуске, данные пропадут.');
  const { DatabaseSync } = require('node:sqlite');
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const d = new DatabaseSync(path.join(DATA_DIR, 'forum.db'));
  d.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=3000');
  return { kind: 'sqlite', all: async (s, p = []) => d.prepare(s).all(...p), exec: async s => d.exec(s) };
}

async function initSchema() {
  const ID = db.kind === 'postgres' ? 'BIGSERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users(id ${ID}, name TEXT NOT NULL, lname TEXT NOT NULL UNIQUE, pass TEXT NOT NULL, avatar TEXT,
      created BIGINT NOT NULL, rules_hash TEXT, banned INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires BIGINT NOT NULL);
    CREATE TABLE IF NOT EXISTS posts(id ${ID}, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL, body TEXT NOT NULL,
      image TEXT, created BIGINT NOT NULL, bumped BIGINT NOT NULL, pinned INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS comments(id ${ID}, post_id BIGINT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, body TEXT NOT NULL, image TEXT, created BIGINT NOT NULL);
    CREATE INDEX IF NOT EXISTS comments_post ON comments(post_id);
    CREATE INDEX IF NOT EXISTS posts_order ON posts(pinned, bumped);`);
}

/* ---------- защита: лимиты и защита от перебора ---------- */
const buckets = new Map(), fails = new Map(), adminTokens = new Map();

function limit(key, max, ms) { // не более max действий за ms; возвращает секунды ожидания или 0
  const t = now(); let b = buckets.get(key);
  if (!b || b.reset < t) { b = { n: 0, reset: t + ms }; buckets.set(key, b); }
  if (b.n >= max) return Math.ceil((b.reset - t) / 1000);
  b.n++;
  return 0;
}
const lockLeft = k => { const f = fails.get(k); return f && f.until > now() ? Math.ceil((f.until - now()) / 1000) : 0; };
function addFail(k, max, lockMs) { // после max неудач — блокировка, каждая следующая вдвое дольше
  const t = now(); let f = fails.get(k);
  if (!f || (f.reset < t && f.until < t)) f = { n: 0, s: 0, until: 0, reset: t + 9e5 };
  if (++f.n >= max) { f.until = t + lockMs * 2 ** Math.min(f.s++, 6); f.n = 0; f.reset = f.until + 9e5; }
  fails.set(k, f);
}
setInterval(() => {
  const t = now();
  for (const [k, b] of buckets) if (b.reset < t) buckets.delete(k);
  for (const [k, f] of fails) if (f.reset < t && f.until < t) fails.delete(k);
  for (const [k, e] of adminTokens) if (e < t) adminTokens.delete(k);
  if (db) db.all('DELETE FROM sessions WHERE expires<?', [t]).catch(() => {});
}, 6e5).unref();

const clientIp = req => {
  const x = (req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  return x[x.length - HOPS] || req.socket.remoteAddress || '?';
};

/* ---------- пароли, сессии ---------- */
const hashPw = async pw => { const s = crypto.randomBytes(16); return s.toString('hex') + ':' + (await scrypt(pw, s, 64)).toString('hex'); };
const checkPw = async (pw, stored) => {
  const [s, h] = stored.split(':');
  return crypto.timingSafeEqual(await scrypt(pw, Buffer.from(s, 'hex'), 64), Buffer.from(h, 'hex'));
};
const bearer = req => (/^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization || '') || [])[1];

async function newSession(uid) {
  const token = crypto.randomBytes(32).toString('hex');
  await db.all('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)', [sha(token), uid, now() + SESSION_MS]);
  return token;
}
async function needUser(req) {
  const t = bearer(req);
  const u = t && await one('SELECT u.id,u.name,u.avatar,u.banned FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?', [sha(t), now()]);
  if (!u || u.banned) throw new HttpError(401, 'Нужно войти');
  return u;
}

/* ---------- проверка входных данных ---------- */
function text(v, min, max, what) {
  v = typeof v === 'string' ? v.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/g, '').trim() : '';
  if (v.length < min || v.length > max) throw new HttpError(400, `${what}: от ${min} до ${max} символов`);
  return v;
}
function imageUrl(v) { // картинки — только ссылкой, только https
  if (v == null || v === '') return null;
  let u;
  try { u = new URL(String(v).trim()); } catch { /* ниже */ }
  if (!u || String(v).length > 600 || u.protocol !== 'https:' || u.username || u.password || /^[\d.]+$|^\[|^localhost$|\.(local|internal)$/i.test(u.hostname))
    throw new HttpError(400, 'Ссылка на картинку должна начинаться с https:// и вести на сайт в интернете');
  return u.href;
}
function avatar(v) { // data-URL ужатой картинки; проверяем формат и «магические» байты
  if (v == null || v === '') return null;
  const m = typeof v === 'string' && v.length <= 8000 && /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(v);
  if (m) {
    const b = Buffer.from(m[2], 'base64');
    const ok = m[1] === 'jpeg' ? b[0] === 0xff && b[1] === 0xd8
      : m[1] === 'png' ? b.toString('latin1', 1, 4) === 'PNG'
      : b.toString('latin1', 0, 4) === 'RIFF' && b.toString('latin1', 8, 12) === 'WEBP';
    if (ok) return v;
  }
  throw new HttpError(400, 'Аватар: некорректный файл или слишком большой');
}

/* ---------- правила (rules.txt) ---------- */
let rules = { at: 0, text: '', hash: '' };
async function getRules() {
  if (rules.text && now() - rules.at < 3e5) return rules;
  let t = '';
  if (RULES_URL) try { const r = await fetch(RULES_URL, { signal: AbortSignal.timeout(5000) }); if (r.ok) t = (await r.text()).slice(0, 1e5); } catch { /* берём локальный файл */ }
  if (!t.trim()) try { t = fs.readFileSync(path.join(__dirname, 'rules.txt'), 'utf8'); } catch { /* нет файла */ }
  t = t.replace(/\r\n?/g, '\n').trim() || rules.text;
  rules = { at: now(), text: t, hash: sha(t, 16) };
  return rules;
}

/* ---------- HTTP ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };
function loadDir(dir, prefix) {
  const out = {};
  for (const f of fs.readdirSync(dir)) {
    const buf = fs.readFileSync(path.join(dir, f));
    out[prefix + f] = { buf, type: MIME[path.extname(f)] || 'application/octet-stream', etag: '"' + sha(buf, 16) + '"' };
  }
  return out;
}
const files = loadDir(path.join(__dirname, 'public'), '/');
const adminFiles = loadDir(path.join(__dirname, 'private'), ADMIN_PATH + '/'); // отдаются только по секретному пути

function serve(req, res, f) {
  if (req.headers['if-none-match'] === f.etag) { res.writeHead(304, { ETag: f.etag }); return res.end(); }
  res.writeHead(200, { 'Content-Type': f.type, 'Content-Length': f.buf.length, ETag: f.etag, 'Cache-Control': 'no-cache' });
  res.end(req.method === 'HEAD' ? undefined : f.buf);
}
function send(res, code, data, headers = {}) {
  const body = JSON.stringify(data);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store', ...headers });
  res.end(body);
}
function readJson(req, max = 32768) {
  return new Promise((ok, no) => {
    if (+req.headers['content-length'] > max) return no(new HttpError(413, 'Слишком большой запрос'));
    const parts = []; let n = 0;
    req.on('data', c => { n += c.length; if (n > max) { no(new HttpError(413, 'Слишком большой запрос')); req.destroy(); } else parts.push(c); });
    req.on('end', () => {
      try { const v = parts.length ? JSON.parse(Buffer.concat(parts).toString('utf8')) : {}; ok(v && typeof v === 'object' ? v : {}); }
      catch { no(new HttpError(400, 'Некорректный запрос')); }
    });
    req.on('error', no);
  });
}

const SEC = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: https:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

async function handleApi(req, res, p, url) {
  const m = req.method, ip = clientIp(req); let g;
  const w = limit('ip:' + ip, 300, 6e4); if (w) throw tooMany(w);
  if (p.startsWith('/api/admin/')) return handleAdmin(req, res, p, ip);

  if (m === 'GET' && p === '/api/rules') { const r = await getRules(); return send(res, 200, { text: r.text, hash: r.hash }); }

  if (m === 'POST' && p === '/api/register') {
    const b = await readJson(req), r = await getRules();
    if (!r.text) throw new HttpError(503, 'Правила не загружены, регистрация временно закрыта');
    if (b.rulesHash !== r.hash) throw new HttpError(409, 'Правила изменились. Перечитай их и прими заново.');
    const name = text(b.name, 3, 20, 'Ник');
    if (!/^[\p{L}\p{N}_.-]+$/u.test(name) || (/[a-z]/i.test(name) && /[а-яё]/i.test(name)) || RESERVED.test(name))
      throw new HttpError(400, 'Ник: буквы, цифры и _ . - (русские и латинские буквы вперемешку нельзя)');
    if (typeof b.password !== 'string' || b.password.length < 8 || b.password.length > 128) throw new HttpError(400, 'Пароль: от 8 до 128 символов');
    const av = avatar(b.avatar), lname = name.toLowerCase(), taken = new HttpError(409, 'Этот ник уже занят');
    if (await one('SELECT id FROM users WHERE lname=?', [lname])) throw taken;
    const w2 = limit('reg:' + ip, 5, 36e5); if (w2) throw tooMany(w2); // не более 5 новых аккаунтов в час с одного IP
    let u;
    try { u = await one('INSERT INTO users(name,lname,pass,avatar,created,rules_hash) VALUES(?,?,?,?,?,?) RETURNING id', [name, lname, await hashPw(b.password), av, now(), r.hash]); }
    catch (e) { throw e.code === '23505' || /UNIQUE/.test(e.message) ? taken : e; }
    return send(res, 200, { token: await newSession(u.id), user: { name, avatar: av } });
  }

  if (m === 'POST' && p === '/api/login') {
    const b = await readJson(req), lname = String(b.name || '').trim().toLowerCase().slice(0, 40), pw = String(b.password || '').slice(0, 128);
    const left = Math.max(lockLeft('lg:' + ip), lockLeft('lg:u:' + lname)); if (left) throw tooMany(left);
    const u = await one('SELECT id,name,avatar,pass,banned FROM users WHERE lname=?', [lname]);
    const ok = await checkPw(pw, u ? u.pass : DUMMY); // хеш считаем всегда — время ответа не выдаёт, есть ли такой ник
    if (!u || !ok) { addFail('lg:' + ip, 10, 6e5); addFail('lg:u:' + lname, 10, 6e5); throw new HttpError(401, 'Неверный ник или пароль'); }
    if (u.banned) throw new HttpError(403, 'Аккаунт заблокирован');
    fails.delete('lg:u:' + lname);
    return send(res, 200, { token: await newSession(u.id), user: { name: u.name, avatar: u.avatar } });
  }

  if (m === 'POST' && p === '/api/logout') {
    const t = bearer(req); if (t) await db.all('DELETE FROM sessions WHERE token=?', [sha(t)]);
    return send(res, 200, { ok: true });
  }
  if (m === 'GET' && p === '/api/me') { const u = await needUser(req); return send(res, 200, { user: { name: u.name, avatar: u.avatar } }); }

  if (m === 'GET' && p === '/api/posts') {
    const page = Math.max(1, parseInt(url.searchParams.get('page'), 10) || 1);
    const total = (await one('SELECT COUNT(*) AS n FROM posts')).n;
    const posts = await db.all(`SELECT p.id,p.title,p.created,p.bumped,p.pinned,p.locked,u.name AS author,
      (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) AS replies
      FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.pinned DESC,p.bumped DESC,p.id DESC LIMIT ? OFFSET ?`, [PAGE, (page - 1) * PAGE]);
    return send(res, 200, { posts, page, pages: Math.max(1, Math.ceil(total / PAGE)) });
  }

  if (m === 'POST' && p === '/api/posts') {
    const u = await needUser(req), b = await readJson(req);
    const title = text(b.title, 3, 120, 'Заголовок'), body = text(b.body, 1, 10000, 'Текст'), image = imageUrl(b.image);
    const w3 = limit('post:' + u.id, 1, 3e4); if (w3) throw tooMany(w3);
    const t = now();
    const r = await one('INSERT INTO posts(user_id,title,body,image,created,bumped) VALUES(?,?,?,?,?,?) RETURNING id', [u.id, title, body, image, t, t]);
    return send(res, 200, { id: r.id });
  }

  if ((g = /^\/api\/posts\/(\d{1,12})$/.exec(p)) && m === 'GET') {
    const id = +g[1];
    const post = await one('SELECT id,user_id,title,body,image,created,pinned,locked FROM posts WHERE id=?', [id]);
    if (!post) throw new HttpError(404, 'Тема не найдена');
    const comments = await db.all('SELECT id,user_id,body,image,created FROM comments WHERE post_id=? ORDER BY id LIMIT 500', [id]);
    const rows = await db.all('SELECT id,name,avatar,created FROM users WHERE id IN (SELECT user_id FROM comments WHERE post_id=? UNION SELECT user_id FROM posts WHERE id=?)', [id, id]);
    return send(res, 200, { post, comments, users: Object.fromEntries(rows.map(r => [r.id, r])) });
  }

  if ((g = /^\/api\/posts\/(\d{1,12})\/comments$/.exec(p)) && m === 'POST') {
    const u = await needUser(req), b = await readJson(req), id = +g[1];
    const body = text(b.body, 1, 3000, 'Комментарий'), image = imageUrl(b.image);
    const post = await one('SELECT locked FROM posts WHERE id=?', [id]);
    if (!post) throw new HttpError(404, 'Тема не найдена');
    if (post.locked) throw new HttpError(403, 'Тема закрыта');
    const w4 = limit('cm:' + u.id, 1, 8e3); if (w4) throw tooMany(w4);
    const t = now();
    await db.all('INSERT INTO comments(post_id,user_id,body,image,created) VALUES(?,?,?,?,?)', [id, u.id, body, image, t]);
    await db.all('UPDATE posts SET bumped=? WHERE id=?', [t, id]);
    return send(res, 200, { ok: true });
  }

  throw new HttpError(404, 'Не найдено');
}

/* ---------- админка ---------- */
async function handleAdmin(req, res, p, ip) {
  if (req.method === 'POST' && p === '/api/admin/login') {
    const left = Math.max(lockLeft('adm:' + ip), lockLeft('adm:*')); if (left) throw tooMany(left);
    const b = await readJson(req);
    if (typeof b.password !== 'string' || !same(b.password, ADMIN_PASSWORD)) {
      addFail('adm:' + ip, 5, 9e5);   // 5 ошибок с одного IP — блок на 15 мин, дальше всё дольше
      addFail('adm:*', 30, 6e5);      // общий предохранитель от перебора с разных адресов
      await sleep(700);
      console.warn('[admin] неудачный вход', ip);
      throw new HttpError(401, 'Неверный пароль');
    }
    fails.delete('adm:' + ip);
    const t = crypto.randomBytes(32).toString('hex'); adminTokens.set(sha(t), now() + ADMIN_MS);
    console.log('[admin] вход', ip);
    return send(res, 200, { token: t });
  }
  const t = bearer(req), exp = t && adminTokens.get(sha(t));
  if (!exp || exp < now()) throw new HttpError(401, 'Нужен вход');

  if (req.method === 'GET' && p === '/api/admin/overview') {
    const stats = await one('SELECT (SELECT COUNT(*) FROM users) AS users,(SELECT COUNT(*) FROM users WHERE banned=1) AS banned,(SELECT COUNT(*) FROM posts) AS posts,(SELECT COUNT(*) FROM comments) AS comments');
    return send(res, 200, {
      stats,
      users: await db.all('SELECT id,name,created,banned FROM users ORDER BY id DESC LIMIT 200'),
      posts: await db.all('SELECT p.id,p.title,p.pinned,p.locked,p.created,u.name AS author FROM posts p JOIN users u ON u.id=p.user_id ORDER BY p.id DESC LIMIT 100'),
      comments: await db.all('SELECT c.id,c.post_id,SUBSTR(c.body,1,160) AS body,c.created,u.name AS author FROM comments c JOIN users u ON u.id=c.user_id ORDER BY c.id DESC LIMIT 100'),
    });
  }
  if (req.method === 'POST' && p === '/api/admin/do') {
    const b = await readJson(req), id = Number(b.id);
    const A = {
      ban: ['UPDATE users SET banned=1 WHERE id=?', 'DELETE FROM sessions WHERE user_id=?'], unban: ['UPDATE users SET banned=0 WHERE id=?'],
      deluser: ['DELETE FROM users WHERE id=?'], delpost: ['DELETE FROM posts WHERE id=?'], delcomment: ['DELETE FROM comments WHERE id=?'],
      pin: ['UPDATE posts SET pinned=1 WHERE id=?'], unpin: ['UPDATE posts SET pinned=0 WHERE id=?'],
      lock: ['UPDATE posts SET locked=1 WHERE id=?'], unlock: ['UPDATE posts SET locked=0 WHERE id=?'],
    };
    if (!Number.isSafeInteger(id) || id < 1 || !Object.hasOwn(A, b.act)) throw new HttpError(400, 'Некорректное действие');
    for (const q of A[b.act]) await db.all(q, [id]);
    console.log('[admin]', b.act, id, ip);
    return send(res, 200, { ok: true });
  }
  throw new HttpError(404, 'Не найдено');
}

const server = http.createServer(async (req, res) => {
  for (const k in SEC) res.setHeader(k, SEC[k]);
  try {
    let p;
    try { p = new URL('http://localhost' + req.url).pathname; } catch { throw new HttpError(400, 'Некорректный адрес'); }
    if (p === '/healthz') { await db.all('SELECT 1'); res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (p.startsWith('/api/')) return await handleApi(req, res, p, new URL('http://localhost' + req.url));
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Метод не поддерживается');
    if (p === ADMIN_PATH) { res.writeHead(302, { Location: ADMIN_PATH + '/' }); return res.end(); }
    const f = p === ADMIN_PATH + '/' ? adminFiles[ADMIN_PATH + '/admin.html'] : adminFiles[p] || files[p === '/' ? '/index.html' : p];
    if (!f) throw new HttpError(404, 'Не найдено');
    return serve(req, res, f);
  } catch (e) {
    if (res.headersSent) return res.end();
    if (e instanceof HttpError) return send(res, e.code, { error: e.message }, e.headers);
    console.error(e);
    send(res, 500, { error: 'Ошибка сервера' });
  }
});
server.keepAliveTimeout = 65e3; server.headersTimeout = 66e3; server.requestTimeout = 3e4;

(async () => {
  db = await openDb();
  await initSchema();
  DUMMY = await hashPw('dummy');
  server.listen(PORT, () => console.log(`Форум запущен: порт ${PORT}, БД: ${db.kind}, админка: ${ADMIN_PATH}/`));
})().catch(e => { console.error(e); process.exit(1); });

process.on('SIGTERM', () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 5000).unref(); });
