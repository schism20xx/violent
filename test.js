'use strict';
// Запуск: npm test  (поднимает сервер на временной SQLite-базе и проверяет API)
const { spawn } = require('node:child_process');
const assert = require('node:assert/strict');
const os = require('node:os'), fs = require('node:fs'), path = require('node:path');

const PORT = 3100 + Math.floor(Math.random() * 800);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'forum-'));
const srv = spawn(process.execPath, ['server.js'], {
  cwd: __dirname,
  env: { ...process.env, PORT, DATA_DIR: dir, ADMIN_PATH: 'door', ADMIN_PASSWORD: 'pw-test', DATABASE_URL: '', RENDER: '', NODE_NO_WARNINGS: '1' },
});
const JPEG = 'data:image/jpeg;base64,' + Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 0x4a, 0x46, 0x49, 0x46, 0, 1, 1, 0, 0, 1]).toString('base64');

async function call(method, p, body, { token, ip = '10.0.0.1' } = {}) {
  const r = await fetch(`http://localhost:${PORT}${p}`, {
    method, redirect: 'manual',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': ip, ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const t = await r.text();
  let j; try { j = JSON.parse(t); } catch { j = t; }
  return { s: r.status, j, h: r.headers };
}

async function run() {
  let r = await call('GET', '/healthz'); assert.equal(r.s, 200);
  r = await call('GET', '/'); assert.equal(r.s, 200); assert.match(r.j, /Фиолетовый форум/);
  assert.match(r.h.get('content-security-policy'), /script-src 'self'/);
  assert.equal(r.h.get('set-cookie'), null, 'сервер не должен ставить cookies');
  assert.equal((await call('GET', '/admin.html')).s, 404, 'админка не отдаётся по обычному адресу');
  assert.equal((await call('GET', '/door')).s, 302);
  assert.equal((await call('GET', '/door/')).s, 200);
  assert.equal((await call('GET', '/door/admin.js')).s, 200);

  const rules = (await call('GET', '/api/rules')).j; assert.ok(rules.text && rules.hash);
  const reg = (name, extra = {}, ip) => call('POST', '/api/register', { name, password: 'secret-pass', rulesHash: rules.hash, ...extra }, { ip });
  assert.equal((await reg('Alice', { rulesHash: 'wrong' }, '10.0.1.1')).s, 409, 'без принятия актуальных правил нельзя');
  assert.equal((await reg('ab', {}, '10.0.1.1')).s, 400);
  assert.equal((await reg('Admin', {}, '10.0.1.1')).s, 400, 'зарезервированный ник');
  assert.equal((await reg('Alicе', {}, '10.0.1.1')).s, 400, 'смесь кириллицы и латиницы');
  assert.equal((await reg('Alice', { avatar: 'data:image/jpeg;base64,AAAA' }, '10.0.1.1')).s, 400, 'битый аватар');
  assert.equal((await reg('Alice', { password: 'short' }, '10.0.1.1')).s, 400);
  const alice = await reg('Alice', { avatar: JPEG }, '10.0.1.1'); assert.equal(alice.s, 200);
  assert.equal((await reg('alice', {}, '10.0.1.2')).s, 409, 'ник уникален без учёта регистра');
  const bob = await reg('Боб', {}, '10.0.1.3'); assert.equal(bob.s, 200);
  const A = { token: alice.j.token }, B = { token: bob.j.token };

  assert.equal((await call('POST', '/api/login', { name: 'ALICE', password: 'secret-pass' }, { ip: '10.0.2.1' })).s, 200);
  assert.equal((await call('POST', '/api/login', { name: 'alice', password: 'nope' }, { ip: '10.0.2.1' })).s, 401);
  assert.equal((await call('GET', '/api/me', null, A)).j.user.name, 'Alice');

  assert.equal((await call('POST', '/api/posts', { title: 'Привет', body: 'мир' })).s, 401);
  assert.equal((await call('POST', '/api/posts', { title: 'Привет', body: 'мир', image: 'http://x.com/a.png' }, A)).s, 400, 'только https');
  assert.equal((await call('POST', '/api/posts', { title: 'Привет', body: 'мир', image: 'https://192.168.0.1/a.png' }, A)).s, 400);
  const post = await call('POST', '/api/posts', { title: '<img src=x onerror=alert(1)>', body: 'Первый пост', image: 'https://example.com/a.png' }, A);
  assert.equal(post.s, 200);
  assert.equal((await call('POST', '/api/posts', { title: 'Ещё', body: 'быстро' }, A)).s, 429, 'лимит на частоту тем');
  const id = post.j.id;
  assert.equal((await call('POST', `/api/posts/${id}/comments`, { body: 'Коммент', image: 'https://example.com/b.png' }, B)).s, 200);
  const th = (await call('GET', `/api/posts/${id}`)).j;
  assert.equal(th.comments.length, 1); assert.equal(th.comments[0].image, 'https://example.com/b.png');
  assert.equal(th.users[th.post.user_id].avatar, JPEG);
  const list = (await call('GET', '/api/posts')).j; assert.equal(list.posts[0].replies, 1);

  // админка: защита от перебора
  const ADM = (pw, ip) => call('POST', '/api/admin/login', { password: pw }, { ip });
  for (let i = 0; i < 5; i++) assert.equal((await ADM('bad' + i, '10.9.9.9')).s, 401);
  assert.equal((await ADM('pw-test', '10.9.9.9')).s, 429, 'после 5 ошибок верный пароль тоже блокируется');
  assert.equal((await call('GET', '/api/admin/overview', null, { ip: '10.8.8.8' })).s, 401);
  const adm = await ADM('pw-test', '10.8.8.8'); assert.equal(adm.s, 200);
  const T = { token: adm.j.token, ip: '10.8.8.8' };
  const ov = (await call('GET', '/api/admin/overview', null, T)).j;
  assert.equal(ov.stats.users, 2); assert.equal(ov.comments.length, 1);

  await call('POST', '/api/admin/do', { act: 'lock', id }, T);
  assert.equal((await call('POST', `/api/posts/${id}/comments`, { body: 'ещё' }, A)).s, 403, 'закрытая тема');
  await call('POST', '/api/admin/do', { act: 'ban', id: ov.users.find(u => u.name === 'Боб').id }, T);
  assert.equal((await call('GET', '/api/me', null, B)).s, 401, 'бан обрывает сессию');
  assert.equal((await call('POST', '/api/login', { name: 'боб', password: 'secret-pass' }, { ip: '10.0.3.1' })).s, 403);
  assert.equal((await call('POST', '/api/admin/do', { act: 'drop table', id: 1 }, T)).s, 400);
  await call('POST', '/api/admin/do', { act: 'delpost', id }, T);
  assert.equal((await call('GET', `/api/posts/${id}`)).s, 404);
  console.log('Все проверки пройдены.');
}

let started = false;
srv.stdout.on('data', d => { process.stdout.write(d); if (!started && /Форум запущен/.test(d)) { started = true; run().then(() => end(0), e => { console.error(e); end(1); }); } });
srv.stderr.on('data', d => process.stderr.write(d));
function end(code) { srv.kill(); fs.rmSync(dir, { recursive: true, force: true }); process.exit(code); }
setTimeout(() => { console.error('таймаут'); end(1); }, 30000).unref();
