'use strict';
/* Админ-панель. Токен хранится только в sessionStorage и живёт 2 часа. */
const view = document.getElementById('view'), nav = document.getElementById('nav');
let token = null;
try { token = sessionStorage.getItem('adm'); } catch { /* нет хранилища */ }
const h = (tag, attrs, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.flat().filter(c => c != null && c !== false));
  return e;
};
const when = t => new Date(t).toLocaleString('ru-RU', { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' });
const box = (title, ...c) => h('section', { class: 'box' }, h('h2', {}, title), h('div', { class: 'in' }, ...c));

async function call(p, body) {
  const r = await fetch('/api/admin/' + p, {
    method: body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && token) { out(); }
    throw new Error(d.error || 'Ошибка ' + r.status);
  }
  return d;
}
function out() { token = null; try { sessionStorage.removeItem('adm'); } catch { /* ничего */ } nav.replaceChildren(); login(); }

function login(msg) {
  const err = h('p', { class: 'err' }, msg || '');
  const pw = h('input', { type: 'password', required: true, maxlength: 200, autocomplete: 'current-password' });
  const btn = h('button', { type: 'submit' }, 'Войти');
  view.replaceChildren(box('Вход для администратора', h('form', {
    onsubmit: async e => {
      e.preventDefault(); err.textContent = ''; btn.disabled = true;
      try {
        token = (await call('login', { password: pw.value })).token;
        try { sessionStorage.setItem('adm', token); } catch { /* ничего */ }
        panel();
      } catch (x) { err.textContent = x.message; btn.disabled = false; pw.value = ''; }
    },
  }, h('label', { class: 'row' }, h('span', {}, 'Пароль'), pw), err, btn)));
}

async function act(act, id, ask) {
  if (ask && !confirm(ask)) return;
  try { await call('do', { act, id }); await panel(); } catch (e) { alert(e.message); }
}
const btn = (label, a, id, ask) => h('button', { type: 'button', onclick: () => act(a, id, ask) }, label);
const table = (head, rows) => h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, head.map(t => h('th', {}, t)))), h('tbody', {}, rows)));

async function panel() {
  let d;
  try { d = await call('overview'); } catch { return; }
  nav.replaceChildren(h('a', { href: '/', target: '_blank' }, 'Открыть форум'), h('a', { href: '#', onclick: e => { e.preventDefault(); out(); } }, 'Выйти'));
  const s = d.stats;
  view.replaceChildren(
    box('Сводка', h('div', { class: 'stats' }, [['Пользователей', s.users], ['Заблокировано', s.banned], ['Тем', s.posts], ['Комментариев', s.comments]].map(([k, v]) => h('div', {}, k + ': ', h('b', {}, String(v)))))),
    box('Пользователи (последние 200)', table(['ID', 'Ник', 'Регистрация', 'Статус', 'Действия'], d.users.map(u => h('tr', {},
      h('td', {}, String(u.id)), h('td', {}, u.name), h('td', {}, when(u.created)), h('td', {}, u.banned ? 'заблокирован' : 'активен'),
      h('td', { class: 'acts' }, u.banned ? btn('Разбан', 'unban', u.id) : btn('Бан', 'ban', u.id, 'Заблокировать ' + u.name + '?'),
        btn('Удалить', 'deluser', u.id, 'Удалить ' + u.name + ' вместе со всеми его темами и комментариями?')))))),
    box('Темы (последние 100)', table(['ID', 'Заголовок', 'Автор', 'Флаги', 'Действия'], d.posts.map(p => h('tr', {},
      h('td', {}, String(p.id)), h('td', {}, h('a', { href: '/#/t/' + p.id, target: '_blank' }, p.title)), h('td', {}, p.author),
      h('td', {}, [p.pinned ? 'закреплена' : '', p.locked ? 'закрыта' : ''].filter(Boolean).join(', ') || '-'),
      h('td', { class: 'acts' }, p.pinned ? btn('Открепить', 'unpin', p.id) : btn('Закрепить', 'pin', p.id),
        p.locked ? btn('Открыть', 'unlock', p.id) : btn('Закрыть', 'lock', p.id),
        btn('Удалить', 'delpost', p.id, 'Удалить тему вместе с комментариями?')))))),
    box('Комментарии (последние 100)', table(['ID', 'Тема', 'Автор', 'Текст', 'Действия'], d.comments.map(c => h('tr', {},
      h('td', {}, String(c.id)), h('td', {}, h('a', { href: '/#/t/' + c.post_id, target: '_blank' }, '#' + c.post_id)), h('td', {}, c.author),
      h('td', { class: 'ttl' }, c.body), h('td', { class: 'acts' }, btn('Удалить', 'delcomment', c.id, 'Удалить комментарий?')))))));
}

token ? panel().then(() => { if (!token) login(); }) : login();
