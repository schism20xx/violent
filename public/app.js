'use strict';
/* Клиент форума. Без cookies: токен входа лежит в localStorage и уходит заголовком Authorization.
   Весь пользовательский текст добавляется как текстовые узлы (никакого innerHTML) — XSS исключён. */
const $ = s => document.querySelector(s);
const store = {
  get: k => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* хранилище закрыто */ } },
  del: k => { try { localStorage.removeItem(k); } catch { /* ничего */ } },
};
const S = { token: store.get('token'), user: null };
try { S.user = S.token ? JSON.parse(store.get('user')) : null; } catch { /* битые данные */ }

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
const day = t => new Date(t).toLocaleDateString('ru-RU');
const view = $('#view');
const mount = (...n) => { view.replaceChildren(...n); window.scrollTo(0, 0); };
const box = (title, ...c) => h('section', { class: 'box' }, h('h2', {}, title), h('div', { class: 'in' }, ...c));
const row = (label, input) => h('label', { class: 'row' }, h('span', {}, label), input);

/* ---------- вход / API ---------- */
function setAuth(d) {
  S.token = d.token; S.user = d.user;
  store.set('token', d.token); store.set('user', JSON.stringify(d.user));
  head();
}
function clearAuth() { S.token = S.user = null; store.del('token'); store.del('user'); }
function logout() {
  if (S.token) api('/logout', { body: {} }).catch(() => {});
  clearAuth(); head();
  if ((location.hash || '#/') === '#/') route();
}
async function api(p, o = {}) {
  const r = await fetch('/api' + p, {
    method: o.body ? 'POST' : 'GET',
    headers: { 'Content-Type': 'application/json', ...(S.token ? { Authorization: 'Bearer ' + S.token } : {}) },
    body: o.body ? JSON.stringify(o.body) : undefined,
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 401 && S.token && p !== '/login') { clearAuth(); head(); }
    throw new Error(d.error || 'Ошибка ' + r.status);
  }
  return d;
}

/* ---------- мелкие элементы ---------- */
function ava(u, size = 64) {
  const a = h('div', { class: 'ava' });
  a.style.width = a.style.height = size + 'px';
  if (u.avatar) a.append(h('img', { src: u.avatar, alt: '', width: size, height: size }));
  else {
    let n = 0;
    for (const c of u.name) n = (n * 31 + c.codePointAt(0)) % 360;
    a.style.background = `hsl(${n} 35% 24%)`; a.style.fontSize = size / 2 + 'px';
    a.textContent = [...u.name][0].toUpperCase();
  }
  return a;
}
const pic = url => h('a', { class: 'pic', href: url, target: '_blank', rel: 'noopener noreferrer nofollow' },
  h('img', { src: url, alt: 'картинка по ссылке', loading: 'lazy', referrerpolicy: 'no-referrer',
    onerror: e => e.target.replaceWith(h('span', { class: 'dim' }, '[картинка недоступна]')) }));

function shrink(file) { // аватар: квадрат 64x64, JPEG ~2-3 КБ
  return new Promise((ok, no) => {
    if (!file.type.startsWith('image/')) return no(new Error('Выберите файл-картинку'));
    const fr = new FileReader();
    fr.onerror = () => no(new Error('Не удалось прочитать файл'));
    fr.onload = () => {
      const im = new Image();
      im.onerror = () => no(new Error('Не удалось открыть картинку'));
      im.onload = () => {
        const c = document.createElement('canvas'); c.width = c.height = 64;
        const x = c.getContext('2d'), s = Math.min(im.naturalWidth, im.naturalHeight);
        x.fillStyle = '#281745'; x.fillRect(0, 0, 64, 64);
        x.imageSmoothingQuality = 'high';
        x.drawImage(im, (im.naturalWidth - s) / 2, (im.naturalHeight - s) / 2, s, s, 0, 0, 64, 64);
        ok(c.toDataURL('image/jpeg', 0.72));
      };
      im.src = fr.result;
    };
    fr.readAsDataURL(file);
  });
}

function head() {
  $('#nav').replaceChildren(...(S.user
    ? [h('a', { href: '#/' }, 'Темы'), h('a', { href: '#/new' }, 'Новая тема'),
       h('span', { class: 'me' }, ava(S.user, 20), S.user.name), h('a', { href: '#/', onclick: logout }, 'Выйти')]
    : [h('a', { href: '#/' }, 'Темы'), h('a', { href: '#/login' }, 'Вход'), h('a', { href: '#/register' }, 'Регистрация')]));
}

function compose({ title, max, label, send }) { // общая форма для темы и комментария
  const err = h('p', { class: 'err' });
  const t = title ? h('input', { type: 'text', required: true, minlength: 3, maxlength: 120 }) : null;
  const b = h('textarea', { required: true, maxlength: max });
  const im = h('input', { type: 'url', maxlength: 600, placeholder: 'https://example.com/picture.jpg' });
  const btn = h('button', { type: 'submit' }, label);
  return h('form', {
    onsubmit: async e => {
      e.preventDefault(); err.textContent = ''; btn.disabled = true;
      try { await send({ title: t && t.value, body: b.value, image: im.value.trim() || null }); }
      catch (x) { err.textContent = x.message; btn.disabled = false; }
    },
  }, t && row('Заголовок', t), row('Текст', b), row('Ссылка на картинку (необязательно, только https)', im), err, btn);
}

/* ---------- страницы ---------- */
async function list(page) {
  const d = await api('/posts?page=' + page);
  mount(box('Темы',
    S.user
      ? h('p', {}, h('a', { class: 'btn', href: '#/new' }, 'Новая тема'))
      : h('p', { class: 'dim' }, 'Чтобы писать, нужно ', h('a', { href: '#/login' }, 'войти'), ' или ', h('a', { href: '#/register' }, 'зарегистрироваться'), '.'),
    d.posts.length
      ? h('table', {},
          h('thead', {}, h('tr', {}, h('th', {}, 'Тема'), h('th', { class: 'c' }, 'Автор'), h('th', { class: 'c n' }, 'Ответов'), h('th', { class: 'c w' }, 'Последнее'))),
          h('tbody', {}, d.posts.map(p => h('tr', {},
            h('td', { class: 'ttl' }, p.pinned ? h('span', { class: 'tag' }, '[Закреплено] ') : null, p.locked ? h('span', { class: 'tag' }, '[Закрыто] ') : null, h('a', { href: '#/t/' + p.id }, p.title)),
            h('td', { class: 'c' }, p.author), h('td', { class: 'c n' }, String(p.replies)), h('td', { class: 'c w' }, when(p.bumped))))))
      : h('p', { class: 'dim' }, 'Тем пока нет.'),
    h('div', { class: 'pager' },
      page > 1 ? h('a', { href: '#/p/' + (page - 1) }, '« Назад') : null,
      h('span', { class: 'dim' }, ` Страница ${d.page} из ${d.pages} `),
      page < d.pages ? h('a', { href: '#/p/' + (page + 1) }, 'Вперёд »') : null)));
}

async function thread(id) {
  const d = await api('/posts/' + id), U = d.users;
  const msg = x => {
    const u = U[x.user_id];
    return h('article', { class: 'msg' },
      h('aside', {}, ava(u), h('b', {}, u.name), h('small', { class: 'dim' }, 'с нами с ' + day(u.created))),
      h('div', { class: 'txt' }, h('div', { class: 'meta dim' }, when(x.created)), h('div', { class: 'body' }, x.body), x.image ? pic(x.image) : null));
  };
  const reply = !S.user
    ? h('p', {}, h('a', { href: '#/login' }, 'Войдите'), ', чтобы оставить комментарий.')
    : d.post.locked ? h('p', { class: 'dim' }, 'Тема закрыта, комментарии отключены.')
    : compose({ max: 3000, label: 'Отправить', send: async v => { await api('/posts/' + id + '/comments', { body: v }); await thread(id); window.scrollTo(0, document.body.scrollHeight); } });
  mount(
    h('p', {}, h('a', { href: '#/' }, '« Все темы')),
    box((d.post.pinned ? '[Закреплено] ' : '') + (d.post.locked ? '[Закрыто] ' : '') + d.post.title, msg(d.post)),
    box('Комментарии: ' + d.comments.length, ...(d.comments.length ? d.comments.map(c => msg(c)) : [h('p', { class: 'dim' }, 'Пока никто не ответил.')])),
    box('Ответить', reply));
}

function newPost() {
  if (!S.user) { location.hash = '#/login'; return; }
  mount(box('Новая тема', compose({ title: true, max: 10000, label: 'Создать тему', send: async v => { const d = await api('/posts', { body: v }); location.hash = '#/t/' + d.id; } })));
}

function loginView() {
  if (S.user) { location.hash = '#/'; return; }
  const err = h('p', { class: 'err' });
  const nick = h('input', { type: 'text', required: true, maxlength: 40, autocomplete: 'username' });
  const pw = h('input', { type: 'password', required: true, maxlength: 128, autocomplete: 'current-password' });
  const btn = h('button', { type: 'submit' }, 'Войти');
  mount(box('Вход', h('form', {
    onsubmit: async e => {
      e.preventDefault(); err.textContent = ''; btn.disabled = true;
      try { setAuth(await api('/login', { body: { name: nick.value, password: pw.value } })); location.hash = '#/'; }
      catch (x) { err.textContent = x.message; btn.disabled = false; }
    },
  }, row('Ник', nick), row('Пароль', pw), err, btn, h('p', { class: 'dim' }, 'Нет аккаунта? ', h('a', { href: '#/register' }, 'Регистрация')))));
}

async function registerView() {
  if (S.user) { location.hash = '#/'; return; }
  const r = await api('/rules');
  let av = null;
  const err = h('p', { class: 'err' });
  const slot = h('div', { class: 'slot' });
  const showAv = () => slot.replaceChildren(av ? ava({ avatar: av, name: '?' }, 64) : h('div', { class: 'ava' }, '?'));
  showAv();
  const pick = h('input', { type: 'file', accept: 'image/*' });
  pick.addEventListener('change', async () => {
    err.textContent = '';
    if (!pick.files[0]) return;
    try { av = await shrink(pick.files[0]); } catch (x) { err.textContent = x.message; }
    showAv();
  });
  const nick = h('input', { type: 'text', required: true, minlength: 3, maxlength: 20, autocomplete: 'username' });
  const pw = h('input', { type: 'password', required: true, minlength: 8, maxlength: 128, autocomplete: 'new-password' });
  const pw2 = h('input', { type: 'password', required: true, maxlength: 128, autocomplete: 'new-password' });
  const btn = h('button', { type: 'submit' }, 'Зарегистрироваться');
  const fields = h('fieldset', { disabled: true },
    row('Ник (3-20 символов: буквы, цифры, _ . -)', nick), row('Пароль (от 8 символов)', pw), row('Пароль ещё раз', pw2),
    h('div', { class: 'row' }, h('span', {}, 'Аватар (необязательно, будет сжат до 64x64)'), slot, pick, h('button', { type: 'button', onclick: () => { av = null; pick.value = ''; showAv(); } }, 'Убрать')),
    err, btn);
  const rulesBox = h('pre', { class: 'rules' }, r.text || 'Правила сейчас недоступны, регистрация закрыта.');
  const ok = h('input', { type: 'checkbox', disabled: true });
  ok.addEventListener('change', () => { fields.disabled = !ok.checked; });
  const unlock = () => { if (r.text && rulesBox.scrollTop + rulesBox.clientHeight >= rulesBox.scrollHeight - 4) ok.disabled = false; };
  rulesBox.addEventListener('scroll', unlock);
  mount(
    box('Шаг 1. Правила форума', rulesBox, h('label', { class: 'chk' }, ok, h('span', {}, 'Я прочитал(а) правила до конца и принимаю их'))),
    box('Шаг 2. Регистрация', h('form', {
      onsubmit: async e => {
        e.preventDefault(); err.textContent = '';
        if (pw.value !== pw2.value) { err.textContent = 'Пароли не совпадают'; return; }
        btn.disabled = true;
        try { setAuth(await api('/register', { body: { name: nick.value, password: pw.value, avatar: av, rulesHash: r.hash } })); location.hash = '#/'; }
        catch (x) { err.textContent = x.message; btn.disabled = false; }
      },
    }, fields)));
  setTimeout(unlock, 0); // короткий текст без прокрутки — сразу можно принять
}

async function rulesView() { const r = await api('/rules'); mount(box('Правила форума', h('div', { class: 'rules' }, r.text || 'Правила пока не опубликованы.'))); }

/* ---------- маршрутизация ---------- */
const routes = [
  [/^#\/?$/, () => list(1)], [/^#\/p\/(\d+)$/, m => list(+m[1])], [/^#\/t\/(\d+)$/, m => thread(+m[1])],
  [/^#\/new$/, newPost], [/^#\/login$/, loginView], [/^#\/register$/, registerView], [/^#\/rules$/, rulesView],
];
async function route() {
  head();
  const hash = location.hash || '#/';
  for (const [re, fn] of routes) {
    const m = re.exec(hash);
    if (!m) continue;
    try { await fn(m); } catch (e) { mount(box('Ошибка', h('p', { class: 'err' }, e.message), h('a', { href: '#/' }, 'На главную'))); }
    return;
  }
  mount(box('404', h('p', {}, 'Такой страницы нет. '), h('a', { href: '#/' }, 'На главную')));
}
addEventListener('hashchange', route);

if (store.get('ack')) $('#cb').hidden = true;
$('#cb-ok').addEventListener('click', () => { store.set('ack', '1'); $('#cb').hidden = true; });
if (S.token) api('/me').then(d => { S.user = d.user; head(); }).catch(() => {});
route();
