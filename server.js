// ============================================================
//  server.js — TRACKBAR backend
// ============================================================
require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const db = require('./db');
const tg = require('./telegram');
const ExcelJS = require('exceljs');

const app = express();
const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === 'production';
const SESSION_TTL = 30 * 24 * 60 * 60 * 1000; // 30 дней
// Версия согласия/Политики — поднимайте при изменении текста Политики конфиденциальности
const CONSENT_VERSION = '2025-05-30';

app.set('trust proxy', 1); // чтобы secure-cookie работали за reverse-proxy (nginx/Caddy)

// ---------- Базовая защита ----------
// helmet ставит безопасные заголовки. CSP отключаем: фронтенд — один
// файл со встроенными стилями/скриптами и inline-обработчиками,
// строгая CSP их сломает. Ужесточение CSP — задача на потом (см. README).
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());

// Ограничитель на попытки входа/регистрации (защита от брутфорса)
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'too_many_requests' },
});

// ---------- Утилиты ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const now = () => Date.now();
const randId = (prefix) => prefix + crypto.randomBytes(6).toString('hex');

function genTrackId() {
  const ALPH = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // без похожих символов
  let s = '';
  const bytes = crypto.randomBytes(6);
  for (let i = 0; i < 6; i++) s += ALPH[bytes[i] % ALPH.length];
  return s;
}

function bizOwner(r) {
  return r ? { id: r.id, name: r.name, email: r.email, createdAt: r.created_at } : null;
}
function bizPublic(r) {
  return r ? { id: r.id, name: r.name } : null; // клиенту email не отдаём
}
function trackObj(r, { includeContact } = {}) {
  if (!r) return null;
  const o = {
    id: r.id,
    businessId: r.business_id,
    templateId: r.template_id,
    customerName: r.customer_name,
    steps: JSON.parse(r.steps),
    templateName: r.template_name,
    currentStep: r.current_step,
    events: JSON.parse(r.events),
    createdAt: r.created_at,
    completedAt: r.completed_at,
  };
  if (includeContact) o.customerContact = r.customer_contact;
  return o;
}

// ---------- Комментарии ----------
function commentObj(r, { isOwner, ct, customer } = {}) {
  // mine = можно ли редактировать/удалять этому запрашивающему
  const mineBiz = isOwner && r.author === 'business';
  const mineAuthed = !isOwner && r.author === 'customer' && !!r.customer_id && !!customer && r.customer_id === customer.id;
  const mineToken = !isOwner && r.author === 'customer' && !r.customer_id && !!r.author_token && r.author_token === ct;
  return {
    id: r.id,
    author: r.author,        // 'business' | 'customer'
    text: r.text,
    createdAt: r.created_at,
    updatedAt: r.updated_at, // токены/идентификаторы наружу НЕ отдаём
    mine: !!(mineBiz || mineAuthed || mineToken),
  };
}
function trackComments(trackId) {
  return db.prepare('SELECT * FROM comments WHERE track_id=? ORDER BY created_at ASC').all(trackId);
}
// Право на правку/удаление комментария
function canModifyComment(req, c, ct) {
  if (c.author === 'business') {
    const biz = sessionBusiness(req);
    if (!biz) return false;
    const track = db.prepare('SELECT * FROM tracks WHERE id=?').get(c.track_id);
    return !!track && track.business_id === biz.id;
  }
  // комментарий клиента
  if (c.customer_id) {
    const cust = sessionCustomer(req); // авторизованный клиент — только он сам
    return !!cust && cust.id === c.customer_id;
  }
  // анонимный клиент — по токену из localStorage
  return !!ct && !!c.author_token && c.author_token === ct;
}

// ---------- Сессии ----------
function createSession(businessId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare(
    'INSERT INTO sessions (token_hash, business_id, created_at, expires_at) VALUES (?,?,?,?)'
  ).run(sha256(token), businessId, now(), now() + SESSION_TTL);
  return token;
}
function setSessionCookie(res, token) {
  res.cookie('tb_session', token, {
    httpOnly: true,            // не читается из JS → защита от кражи через XSS
    sameSite: 'lax',
    secure: PROD,              // только по HTTPS в проде
    maxAge: SESSION_TTL,
    path: '/',
  });
}
function clearSessionCookie(res) {
  res.clearCookie('tb_session', { path: '/' });
}
function sessionBusiness(req) {
  const token = req.cookies && req.cookies.tb_session;
  if (!token) return null;
  const row = db.prepare('SELECT * FROM sessions WHERE token_hash=?').get(sha256(token));
  if (!row) return null;
  if (row.expires_at < now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha256(token));
    return null;
  }
  return db.prepare('SELECT * FROM businesses WHERE id=?').get(row.business_id) || null;
}
function requireAuth(req, res, next) {
  const biz = sessionBusiness(req);
  if (!biz) return res.status(401).json({ error: 'unauthorized' });
  req.business = biz;
  next();
}

// ---------- Сессии клиента (Telegram) ----------
function createCustomerSession(customerId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO customer_sessions (token_hash, customer_id, created_at, expires_at) VALUES (?,?,?,?)')
    .run(sha256(token), customerId, now(), now() + SESSION_TTL);
  return token;
}
function setCustomerCookie(res, token) {
  res.cookie('tb_customer', token, { httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: SESSION_TTL, path: '/' });
}
function clearCustomerCookie(res) { res.clearCookie('tb_customer', { path: '/' }); }
function sessionCustomer(req) {
  const token = req.cookies && req.cookies.tb_customer;
  if (!token) return null;
  const row = db.prepare('SELECT * FROM customer_sessions WHERE token_hash=?').get(sha256(token));
  if (!row) return null;
  if (row.expires_at < now()) {
    db.prepare('DELETE FROM customer_sessions WHERE token_hash=?').run(sha256(token));
    return null;
  }
  return db.prepare('SELECT * FROM customers WHERE id=?').get(row.customer_id) || null;
}
function requireCustomer(req, res, next) {
  const c = sessionCustomer(req);
  if (!c) return res.status(401).json({ error: 'unauthorized' });
  req.customer = c;
  next();
}
function customerObj(r) {
  return r ? { id: r.id, firstName: r.first_name, username: r.username, phone: r.phone || null } : null;
}
function upsertCustomer({ telegramId, firstName, username }) {
  // Минимизация: фото и фамилию не храним — для уведомлений и привязки заказа не нужны
  const tgId = String(telegramId);
  const row = db.prepare('SELECT * FROM customers WHERE telegram_id=?').get(tgId);
  if (row) {
    db.prepare('UPDATE customers SET first_name=?, username=?, photo_url=? WHERE id=?')
      .run(firstName || row.first_name, username || row.username, null, row.id);
    return db.prepare('SELECT * FROM customers WHERE id=?').get(row.id);
  }
  const id = randId('cus_');
  db.prepare('INSERT INTO customers (id, telegram_id, first_name, username, photo_url, phone, created_at) VALUES (?,?,?,?,?,?,?)')
    .run(id, tgId, firstName || null, username || null, null, null, now());
  return db.prepare('SELECT * FROM customers WHERE id=?').get(id);
}
function recordCustomerConsent(customerId) {
  db.prepare('UPDATE customers SET consent_at=?, consent_version=? WHERE id=? AND consent_at IS NULL')
    .run(now(), CONSENT_VERSION, customerId);
}

// ============================================================
//  AUTH
// ============================================================
app.post('/api/auth/register', authLimiter, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const consent = !!(req.body && req.body.consent);
    if (!name || !email || password.length < 6) {
      return res.status(400).json({ error: 'invalid', message: 'Проверьте поля' });
    }
    if (!consent) return res.status(400).json({ error: 'consent_required', message: 'Нужно согласие на обработку ПДн' });
    const exists = db.prepare('SELECT 1 FROM businesses WHERE email=?').get(email);
    if (exists) return res.status(409).json({ error: 'exists' });

    const id = randId('biz_');
    const hash = await bcrypt.hash(password, 12); // пароль НЕ хранится в открытом виде
    db.prepare(
      'INSERT INTO businesses (id, name, email, password_hash, created_at) VALUES (?,?,?,?,?)'
    ).run(id, name, email, hash, now());
    db.prepare('UPDATE businesses SET consent_at=?, consent_version=? WHERE id=?').run(now(), CONSENT_VERSION, id);

    const token = createSession(id);
    setSessionCookie(res, token);
    const row = db.prepare('SELECT * FROM businesses WHERE id=?').get(id);
    res.json({ business: bizOwner(row) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const row = db.prepare('SELECT * FROM businesses WHERE email=?').get(email);
    // bcrypt.compare сам по себе защищает от таймингов; сверяем всегда.
    const ok = row ? await bcrypt.compare(password, row.password_hash) : false;
    if (!ok) return res.status(401).json({ error: 'invalid' });

    const token = createSession(row.id);
    setSessionCookie(res, token);
    res.json({ business: bizOwner(row) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'server' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  const token = req.cookies && req.cookies.tb_session;
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash=?').run(sha256(token));
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/session', (req, res) => {
  const biz = sessionBusiness(req);
  res.json({ business: bizOwner(biz) });
});

// ============================================================
//  BUSINESSES (публичный — только безопасные поля)
// ============================================================
app.get('/api/businesses/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM businesses WHERE id=?').get(req.params.id);
  res.json({ business: bizPublic(row) });
});

// ============================================================
//  TEMPLATES (только владелец)
// ============================================================
app.get('/api/templates', requireAuth, (req, res) => {
  const rows = db
    .prepare('SELECT * FROM templates WHERE business_id=? ORDER BY created_at DESC')
    .all(req.business.id);
  res.json({
    templates: rows.map((r) => ({
      id: r.id, businessId: r.business_id, name: r.name,
      steps: JSON.parse(r.steps), createdAt: r.created_at,
    })),
  });
});

app.post('/api/templates', requireAuth, (req, res) => {
  const name = String(req.body.name || '').trim();
  const steps = Array.isArray(req.body.steps) ? req.body.steps.map(String) : [];
  if (!name || steps.length < 2) return res.status(400).json({ error: 'invalid' });
  const id = randId('tpl_');
  db.prepare(
    'INSERT INTO templates (id, business_id, name, steps, created_at) VALUES (?,?,?,?,?)'
  ).run(id, req.business.id, name, JSON.stringify(steps), now());
  res.json({ template: { id, businessId: req.business.id, name, steps, createdAt: now() } });
});

app.get('/api/templates/:id', requireAuth, (req, res) => {
  const r = db.prepare('SELECT * FROM templates WHERE id=? AND business_id=?').get(req.params.id, req.business.id);
  if (!r) return res.json({ template: null });
  res.json({ template: { id: r.id, businessId: r.business_id, name: r.name, steps: JSON.parse(r.steps), createdAt: r.created_at } });
});

app.delete('/api/templates/:id', requireAuth, (req, res) => {
  db.prepare('DELETE FROM templates WHERE id=? AND business_id=?').run(req.params.id, req.business.id);
  res.json({ ok: true });
});

// ============================================================
//  TRACKS
// ============================================================
// Создать трек (владелец)
app.post('/api/tracks', requireAuth, (req, res) => {
  const { templateId, customerName, customerContact } = req.body || {};
  const tpl = db.prepare('SELECT * FROM templates WHERE id=? AND business_id=?').get(templateId, req.business.id);
  if (!tpl) return res.status(404).json({ error: 'template_not_found' });

  const steps = JSON.parse(tpl.steps).map((s) => ({ label: s, completedAt: null }));
  let id;
  do { id = genTrackId(); } while (db.prepare('SELECT 1 FROM tracks WHERE id=?').get(id));

  const events = [{ time: now(), text: `Заказ создан для клиента: ${customerName || ''}` }];
  db.prepare(
    `INSERT INTO tracks (id, business_id, template_id, template_name, customer_name, customer_contact, steps, current_step, events, created_at, completed_at)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`
  ).run(id, req.business.id, tpl.id, tpl.name, String(customerName || ''), String(customerContact || ''),
        JSON.stringify(steps), 0, JSON.stringify(events), now(), null);

  const row = db.prepare('SELECT * FROM tracks WHERE id=?').get(id);
  res.json({ track: trackObj(row, { includeContact: true }) });
});

// Список треков владельца
app.get('/api/tracks', requireAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM tracks WHERE business_id=? ORDER BY created_at DESC').all(req.business.id);
  res.json({ tracks: rows.map((r) => trackObj(r, { includeContact: true })) });
});

// Получить один трек.
//  - владелец видит полную инфу (включая контакт клиента)
//  - все остальные (клиент по ссылке) — без контакта
app.get('/api/tracks/:id', (req, res) => {
  const id = String(req.params.id || '').toUpperCase();
  const row = db.prepare('SELECT * FROM tracks WHERE id=?').get(id);
  if (!row) return res.json({ track: null });
  const biz = sessionBusiness(req);
  const isOwner = biz && biz.id === row.business_id;
  const ct = req.query.ct || null; // токен анонимного клиента
  const customer = sessionCustomer(req); // авторизованный клиент (Telegram)
  const comments = trackComments(row.id).map((c) => commentObj(c, { isOwner, ct, customer }));
  res.json({ track: { ...trackObj(row, { includeContact: isOwner }), comments } });
});

// ---- Комментарии к заказу ----
// Добавить: владелец заказа → комментарий "business"; иначе → "customer" (с токеном ct)
app.post('/api/tracks/:id/comments', (req, res) => {
  const id = String(req.params.id || '').toUpperCase();
  const row = db.prepare('SELECT * FROM tracks WHERE id=?').get(id);
  if (!row) return res.status(404).json({ error: 'not_found' });
  const text = String((req.body && req.body.text) || '').trim();
  if (!text) return res.status(400).json({ error: 'empty' });
  if (text.length > 2000) return res.status(400).json({ error: 'too_long' });

  const biz = sessionBusiness(req);
  const isOwner = biz && biz.id === row.business_id;
  let author = 'customer';
  let token = null;
  let customerId = null;
  let customer = null;
  if (isOwner) {
    author = 'business';
  } else {
    customer = sessionCustomer(req);
    if (customer) {
      customerId = customer.id;        // авторизованный клиент (Telegram)
    } else {
      token = String((req.body && req.body.ct) || '').slice(0, 128); // анонимный — по токену
      if (!token) return res.status(400).json({ error: 'no_token' });
    }
  }
  const cid = randId('cmt_');
  db.prepare(
    'INSERT INTO comments (id, track_id, author, author_token, customer_id, text, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)'
  ).run(cid, row.id, author, token, customerId, text, now(), null);
  const c = db.prepare('SELECT * FROM comments WHERE id=?').get(cid);
  if (author === 'business') notifyTrack(row, `💬 Новый комментарий по заказу #${row.id}:\n${text}`);
  res.json({ comment: commentObj(c, { isOwner, ct: token, customer }) });
});

// Редактировать
app.patch('/api/tracks/:id/comments/:cid', (req, res) => {
  const tid = String(req.params.id || '').toUpperCase();
  const c = db.prepare('SELECT * FROM comments WHERE id=? AND track_id=?').get(req.params.cid, tid);
  if (!c) return res.status(404).json({ error: 'not_found' });
  const text = String((req.body && req.body.text) || '').trim();
  if (!text) return res.status(400).json({ error: 'empty' });
  if (text.length > 2000) return res.status(400).json({ error: 'too_long' });
  const ct = (req.body && req.body.ct) || req.query.ct;
  if (!canModifyComment(req, c, ct)) return res.status(403).json({ error: 'forbidden' });
  db.prepare('UPDATE comments SET text=?, updated_at=? WHERE id=?').run(text, now(), c.id);
  res.json({ ok: true });
});

// Удалить
app.delete('/api/tracks/:id/comments/:cid', (req, res) => {
  const tid = String(req.params.id || '').toUpperCase();
  const c = db.prepare('SELECT * FROM comments WHERE id=? AND track_id=?').get(req.params.cid, tid);
  if (!c) return res.status(404).json({ error: 'not_found' });
  const ct = (req.body && req.body.ct) || req.query.ct;
  if (!canModifyComment(req, c, ct)) return res.status(403).json({ error: 'forbidden' });
  db.prepare('DELETE FROM comments WHERE id=?').run(c.id);
  res.json({ ok: true });
});

// Вспомогательное: загрузить трек, проверив владельца
function ownTrack(req, res) {
  const id = String(req.params.id || '').toUpperCase();
  const row = db.prepare('SELECT * FROM tracks WHERE id=?').get(id);
  if (!row) { res.status(404).json({ error: 'not_found' }); return null; }
  if (row.business_id !== req.business.id) { res.status(403).json({ error: 'forbidden' }); return null; }
  return row;
}
function saveTrack(t) {
  db.prepare(
    'UPDATE tracks SET steps=?, current_step=?, events=?, completed_at=? WHERE id=?'
  ).run(JSON.stringify(t.steps), t.currentStep, JSON.stringify(t.events), t.completedAt, t.id);
}
// Пуш клиенту в Telegram, если заказ к чату привязан
function notifyTrack(row, text) {
  if (row && row.notify_chat_id) tg.sendMessage(row.notify_chat_id, text);
}

app.post('/api/tracks/:id/advance', requireAuth, (req, res) => {
  const row = ownTrack(req, res); if (!row) return;
  const t = trackObj(row, { includeContact: true });
  if (t.currentStep < t.steps.length) {
    t.steps[t.currentStep].completedAt = now();
    t.events.push({ time: now(), text: `Этап «${t.steps[t.currentStep].label}» завершён` });
    t.currentStep++;
    if (t.currentStep >= t.steps.length) {
      t.completedAt = now();
      t.events.push({ time: now(), text: 'Заказ полностью завершён ✓' });
    }
    saveTrack(t);
    const doneLabel = t.steps[t.currentStep - 1] ? t.steps[t.currentStep - 1].label : '';
    if (t.completedAt) notifyTrack(row, `✅ Ваш заказ #${row.id} готов!`);
    else notifyTrack(row, `🔔 Заказ #${row.id}: этап «${doneLabel}» завершён.`);
  }
  res.json({ track: t });
});

app.post('/api/tracks/:id/rewind', requireAuth, (req, res) => {
  const row = ownTrack(req, res); if (!row) return;
  const t = trackObj(row, { includeContact: true });
  if (t.currentStep > 0) {
    t.currentStep--;
    t.steps[t.currentStep].completedAt = null;
    t.completedAt = null;
    t.events.push({ time: now(), text: `Возврат к этапу «${t.steps[t.currentStep].label}»` });
    saveTrack(t);
  }
  res.json({ track: t });
});

app.post('/api/tracks/:id/events', requireAuth, (req, res) => {
  const row = ownTrack(req, res); if (!row) return;
  const t = trackObj(row, { includeContact: true });
  const text = String(req.body.text || '');
  t.events.push({ time: now(), text });
  saveTrack(t);
  notifyTrack(row, `🔔 Заказ #${row.id}: ${text}`);
  res.json({ track: t });
});

// ============================================================
//  ЭКСПОРТ / ИМПОРТ / УДАЛЕНИЕ (только свои данные)
// ============================================================
// ---------- Аналитика и выгрузка ----------
function commentCount(trackId) {
  return trackComments(trackId).length;
}
function computeStats(bizId) {
  const tracks = db.prepare('SELECT * FROM tracks WHERE business_id=?').all(bizId);
  const DAY = 86400000;
  let completed = 0, active = 0, sumDays = 0, completedTimed = 0, tgSub = 0, commentsTotal = 0;
  const byTemplate = {}, byStage = {};

  // последние 14 дней (по дню создания)
  const start = new Date(); start.setHours(0, 0, 0, 0);
  const days = [];
  for (let i = 13; i >= 0; i--) {
    const ts = start.getTime() - i * DAY;
    days.push({ ts, date: new Date(ts).toISOString().slice(0, 10), count: 0 });
  }

  for (const r of tracks) {
    const steps = JSON.parse(r.steps);
    const done = !!r.completed_at;
    if (done) {
      completed++;
      if (r.created_at && r.completed_at) { sumDays += (r.completed_at - r.created_at) / DAY; completedTimed++; }
    } else {
      active++;
      const label = (steps[r.current_step] && steps[r.current_step].label) || '—';
      byStage[label] = (byStage[label] || 0) + 1;
    }
    const tname = r.template_name || '—';
    byTemplate[tname] = (byTemplate[tname] || 0) + 1;
    if (r.notify_chat_id) tgSub++;
    commentsTotal += commentCount(r.id);
    for (const d of days) {
      if (r.created_at >= d.ts && r.created_at < d.ts + DAY) { d.count++; break; }
    }
  }
  const total = tracks.length;
  return {
    total, active, completed,
    completionRate: total ? Math.round((completed / total) * 100) : 0,
    avgCompletionDays: completedTimed ? +(sumDays / completedTimed).toFixed(1) : null,
    telegramSubscribed: tgSub,
    commentsTotal,
    createdSeries: days.map((d) => ({ date: d.date, count: d.count })),
    byTemplate: Object.entries(byTemplate).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
    byStage: Object.entries(byStage).map(([label, count]) => ({ label, count })).sort((a, b) => b.count - a.count),
  };
}

app.get('/api/stats', requireAuth, (req, res) => {
  res.json({ stats: computeStats(req.business.id) });
});

app.get('/api/export.xlsx', requireAuth, async (req, res) => {
  const tracks = db.prepare('SELECT * FROM tracks WHERE business_id=? ORDER BY created_at DESC').all(req.business.id);
  const wb = new ExcelJS.Workbook();
  const ws = wb.addWorksheet('Заказы');
  ws.columns = [
    { header: 'ID', key: 'id', width: 12 },
    { header: 'Шаблон', key: 'tpl', width: 22 },
    { header: 'Клиент', key: 'name', width: 20 },
    { header: 'Контакт', key: 'contact', width: 20 },
    { header: 'Статус', key: 'status', width: 12 },
    { header: 'Текущий этап', key: 'stage', width: 24 },
    { header: 'Прогресс, %', key: 'progress', width: 12 },
    { header: 'Создан', key: 'created', width: 20 },
    { header: 'Завершён', key: 'completed', width: 20 },
    { header: 'Дней в работе', key: 'days', width: 14 },
    { header: 'Комментариев', key: 'comments', width: 14 },
  ];
  ws.getRow(1).font = { bold: true };
  const fmt = (ts) => (ts ? new Date(ts).toLocaleString('ru-RU') : '');
  for (const r of tracks) {
    const steps = JSON.parse(r.steps);
    const done = !!r.completed_at;
    const stage = done ? 'Завершён' : ((steps[r.current_step] && steps[r.current_step].label) || '—');
    const progress = steps.length ? Math.round((r.current_step / steps.length) * 100) : 0;
    const days = done && r.created_at && r.completed_at ? +((r.completed_at - r.created_at) / 86400000).toFixed(1) : '';
    ws.addRow({
      id: r.id, tpl: r.template_name || '', name: r.customer_name || '', contact: r.customer_contact || '',
      status: done ? 'Завершён' : 'В работе', stage, progress,
      created: fmt(r.created_at), completed: fmt(r.completed_at), days, comments: commentCount(r.id),
    });
  }
  const buf = await wb.xlsx.writeBuffer();
  const fname = `trackbar-orders-${new Date().toISOString().slice(0, 10)}.xlsx`;
  res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
  res.setHeader('Content-Disposition', `attachment; filename="${fname}"`);
  res.send(Buffer.from(buf));
});

app.get('/api/export', requireAuth, (req, res) => {
  const templates = db.prepare('SELECT * FROM templates WHERE business_id=?').all(req.business.id)
    .map((r) => ({ id: r.id, name: r.name, steps: JSON.parse(r.steps), createdAt: r.created_at }));
  const tracks = db.prepare('SELECT * FROM tracks WHERE business_id=?').all(req.business.id)
    .map((r) => trackObj(r, { includeContact: true }));
  res.json({ data: { business: bizOwner(req.business), templates, tracks } });
});

app.post('/api/import', requireAuth, (req, res) => {
  const data = (req.body && req.body.data) || req.body || {};
  const bizId = req.business.id;
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM comments WHERE track_id IN (SELECT id FROM tracks WHERE business_id=?)').run(bizId);
    db.prepare('DELETE FROM templates WHERE business_id=?').run(bizId);
    db.prepare('DELETE FROM tracks WHERE business_id=?').run(bizId);
    for (const t of data.templates || []) {
      db.prepare('INSERT INTO templates (id, business_id, name, steps, created_at) VALUES (?,?,?,?,?)')
        .run(t.id || randId('tpl_'), bizId, String(t.name || ''), JSON.stringify(t.steps || []), t.createdAt || now());
    }
    for (const t of data.tracks || []) {
      db.prepare(
        `INSERT INTO tracks (id, business_id, template_id, template_name, customer_name, customer_contact, steps, current_step, events, created_at, completed_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)`
      ).run(t.id || genTrackId(), bizId, t.templateId || null, t.templateName || null,
            t.customerName || '', t.customerContact || '', JSON.stringify(t.steps || []),
            t.currentStep || 0, JSON.stringify(t.events || []), t.createdAt || now(), t.completedAt || null);
    }
  });
  tx();
  res.json({ ok: true });
});

app.delete('/api/account', requireAuth, (req, res) => {
  const bizId = req.business.id;
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM comments WHERE track_id IN (SELECT id FROM tracks WHERE business_id=?)').run(bizId);
    db.prepare('DELETE FROM tracks WHERE business_id=?').run(bizId);
    db.prepare('DELETE FROM templates WHERE business_id=?').run(bizId);
    db.prepare('DELETE FROM sessions WHERE business_id=?').run(bizId);
    db.prepare('DELETE FROM businesses WHERE id=?').run(bizId);
  });
  tx();
  clearSessionCookie(res);
  res.json({ ok: true });
});

// ============================================================
//  ПУБЛИЧНЫЙ КОНФИГ ДЛЯ ФРОНТЕНДА
// ============================================================
app.get('/api/config', (req, res) => {
  res.json({ telegramBot: tg.BOT_USERNAME || null, telegramLoginEnabled: tg.enabled() });
});

// ============================================================
//  КЛИЕНТ (авторизация через Telegram Login Widget)
// ============================================================
app.post('/api/customer/telegram-login', authLimiter, (req, res) => {
  const auth = (req.body && req.body.auth) || {}; // данные виджета (для проверки подписи — без посторонних полей)
  const consent = !!(req.body && req.body.consent);
  if (!consent) return res.status(400).json({ error: 'consent_required' });
  const v = tg.verifyLoginWidget(auth);
  if (!v.ok) return res.status(401).json({ error: 'invalid', reason: v.reason });
  const cust = upsertCustomer({
    telegramId: auth.id, firstName: auth.first_name, username: auth.username,
  });
  recordCustomerConsent(cust.id);
  const token = createCustomerSession(cust.id);
  setCustomerCookie(res, token);
  res.json({ customer: customerObj(db.prepare('SELECT * FROM customers WHERE id=?').get(cust.id)) });
});

app.get('/api/customer/session', (req, res) => {
  res.json({ customer: customerObj(sessionCustomer(req)) });
});

app.post('/api/customer/logout', (req, res) => {
  const token = req.cookies && req.cookies.tb_customer;
  if (token) db.prepare('DELETE FROM customer_sessions WHERE token_hash=?').run(sha256(token));
  clearCustomerCookie(res);
  res.json({ ok: true });
});

// Удаление всех данных клиента по его запросу (право на удаление, ст. 14 152-ФЗ)
app.delete('/api/customer/account', requireCustomer, (req, res) => {
  const cid = req.customer.id;
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM comments WHERE customer_id=?').run(cid);
    db.prepare('UPDATE tracks SET customer_id=?, notify_chat_id=? WHERE customer_id=?').run(null, null, cid);
    db.prepare('DELETE FROM customer_sessions WHERE customer_id=?').run(cid);
    db.prepare('DELETE FROM customers WHERE id=?').run(cid);
  });
  tx();
  clearCustomerCookie(res);
  res.json({ ok: true });
});

// Список заказов клиента (привязанных через бота по deep-link /start)
app.get('/api/customer/tracks', requireCustomer, (req, res) => {
  const rows = db.prepare('SELECT * FROM tracks WHERE customer_id=? ORDER BY created_at DESC').all(req.customer.id);
  const tracks = rows.map((r) => {
    const biz = db.prepare('SELECT * FROM businesses WHERE id=?').get(r.business_id);
    const t = trackObj(r, { includeContact: false });
    return { id: t.id, businessName: biz ? biz.name : '', currentStep: t.currentStep, steps: t.steps, completedAt: t.completedAt, createdAt: t.createdAt };
  });
  res.json({ tracks });
});

// ============================================================
//  TELEGRAM WEBHOOK
// ============================================================
app.post('/api/telegram/webhook/:secret', (req, res) => {
  // секрет в пути обязателен; заголовок от Telegram (если задан) тоже сверяем
  if (!tg.WEBHOOK_SECRET || req.params.secret !== tg.WEBHOOK_SECRET) return res.sendStatus(403);
  const hdr = req.get('X-Telegram-Bot-Api-Secret-Token');
  if (hdr && hdr !== tg.WEBHOOK_SECRET) return res.sendStatus(403);
  res.sendStatus(200); // быстро подтверждаем приём, обрабатываем после
  try { handleTelegramUpdate(req.body || {}); }
  catch (e) { console.error('[telegram] update error', e); }
});

function handleTelegramUpdate(update) {
  const msg = update.message;
  if (!msg) return;
  const chatId = msg.chat && msg.chat.id;
  const from = msg.from || {};

  // Клиент поделился номером телефона
  if (msg.contact && msg.contact.phone_number) {
    const cust = upsertCustomer({ telegramId: from.id, firstName: from.first_name, username: from.username });
    recordCustomerConsent(cust.id);
    db.prepare('UPDATE customers SET phone=? WHERE id=?').run(String(msg.contact.phone_number), cust.id);
    tg.sendMessage(chatId, 'Спасибо! Номер сохранён ✅');
    return;
  }

  const text = String(msg.text || '');
  if (text.startsWith('/start')) {
    const payload = text.split(' ').slice(1).join(' ').trim().toUpperCase(); // токен = ID заказа
    const cust = upsertCustomer({ telegramId: from.id, firstName: from.first_name, username: from.username });
    recordCustomerConsent(cust.id);
    if (payload) {
      const row = db.prepare('SELECT * FROM tracks WHERE id=?').get(payload);
      if (row) {
        db.prepare('UPDATE tracks SET customer_id=?, notify_chat_id=? WHERE id=?').run(cust.id, String(chatId), row.id);
        tg.sendMessage(chatId, `Вы подписаны на заказ #${row.id}. Будем присылать сюда обновления статуса.\nПодписываясь, вы соглашаетесь на обработку персональных данных.`);
        return;
      }
    }
    tg.sendMessage(chatId, 'Привет! Откройте ссылку на ваш заказ, чтобы получать уведомления о статусе.');
    return;
  }

  // Любой другой текст от клиента — это его комментарий к заказу (появится на сайте)
  const body = text.trim();
  if (body && !body.startsWith('/')) {
    const cust = upsertCustomer({ telegramId: from.id, firstName: from.first_name, username: from.username });
    recordCustomerConsent(cust.id);
    // привязываем к последнему заказу, на который подписан этот чат
    const row = db.prepare('SELECT * FROM tracks WHERE notify_chat_id=? ORDER BY created_at DESC LIMIT 1').get(String(chatId));
    if (!row) {
      tg.sendMessage(chatId, 'Сначала откройте ссылку на ваш заказ и нажмите «Старт» — тогда я пойму, к какому заказу относится сообщение.');
      return;
    }
    const cid = randId('cmt_');
    db.prepare(
      'INSERT INTO comments (id, track_id, author, author_token, customer_id, text, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)'
    ).run(cid, row.id, 'customer', null, cust.id, body.slice(0, 2000), now(), null);
    tg.sendMessage(chatId, `Сообщение добавлено к заказу #${row.id} ✅`);
  }
}

// ============================================================
//  Статика (фронтенд)
// ============================================================
app.use(express.static(path.join(__dirname, 'public')));
// SPA-фолбэк: любой не-API маршрут отдаёт index.html.
// Через middleware (а не app.get('*')) — совместимо и с Express 4, и с 5.
app.use((req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'not_found' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`TRACKBAR server → http://localhost:${PORT}  (${PROD ? 'production' : 'development'})`);
  // Авто-регистрация Telegram-вебхука, если известен публичный адрес.
  // На Render переменная RENDER_EXTERNAL_URL проставляется автоматически.
  const publicUrl = process.env.PUBLIC_URL || process.env.RENDER_EXTERNAL_URL;
  if (tg.enabled() && publicUrl) {
    tg.setWebhook(publicUrl)
      .then((r) => console.log('[telegram] setWebhook:', JSON.stringify(r)))
      .catch((e) => console.error('[telegram] setWebhook error:', e.message));
  }
});
