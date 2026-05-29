// ============================================================
//  db.js — зашифрованная база данных (SQLite + SQLCipher)
// ============================================================
//  Файл базы (data/trackbar.db) лежит на диске В ЗАШИФРОВАННОМ
//  виде. Ключ берётся из переменной окружения DB_ENCRYPTION_KEY
//  и в саму базу не записывается. Без ключа файл нечитаем —
//  это и есть "шифрование базы данных" (encryption-at-rest).
// ============================================================

const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3-multiple-ciphers');

const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'trackbar.db');
const DB_KEY = process.env.DB_ENCRYPTION_KEY;

// Без ключа не стартуем — иначе база окажется незашифрованной.
if (!DB_KEY || DB_KEY.length < 16) {
  console.error('\nОШИБКА: переменная DB_ENCRYPTION_KEY не задана (или слишком короткая).');
  console.error('Сгенерируйте ключ:  npm run genkey   и положите его в .env\n');
  process.exit(1);
}

fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });

const db = new Database(DB_PATH);

// Включаем шифрование файла базы (SQLCipher-совместимое).
// Эти pragma должны идти ПЕРВЫМИ, до любых запросов.
db.pragma("cipher='sqlcipher'");
db.pragma(`key='${DB_KEY.replace(/'/g, "''")}'`);
db.pragma('journal_mode = WAL'); // WAL-файлы тоже шифруются

// Проверяем, что ключ подходит. Если база уже существует и ключ
// неверный — здесь будет ошибка "file is not a database".
try {
  db.prepare('SELECT count(*) FROM sqlite_master').get();
} catch (e) {
  console.error('\nНе удалось открыть зашифрованную базу. Скорее всего неверный DB_ENCRYPTION_KEY.\n');
  throw e;
}

// ---------- Схема ----------
db.exec(`
  CREATE TABLE IF NOT EXISTS businesses (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    consent_at      INTEGER,            -- факт согласия на обработку ПДн
    consent_version TEXT
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    business_id TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_biz ON sessions(business_id);

  CREATE TABLE IF NOT EXISTS templates (
    id          TEXT PRIMARY KEY,
    business_id TEXT NOT NULL,
    name        TEXT NOT NULL,
    steps       TEXT NOT NULL,      -- JSON: ["Этап 1", "Этап 2", ...]
    created_at  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_templates_biz ON templates(business_id);

  CREATE TABLE IF NOT EXISTS tracks (
    id               TEXT PRIMARY KEY,   -- короткий ID для ссылок
    business_id      TEXT NOT NULL,
    template_id      TEXT,
    template_name    TEXT,
    customer_name    TEXT,
    customer_contact TEXT,
    steps            TEXT NOT NULL,      -- JSON: [{label, completedAt}]
    current_step     INTEGER NOT NULL,
    events           TEXT NOT NULL,      -- JSON: [{time, text}]
    created_at       INTEGER NOT NULL,
    completed_at     INTEGER,
    customer_id      TEXT,               -- привязанный клиент (Telegram), если есть
    notify_chat_id   TEXT                -- chat_id в Telegram для пушей о статусе
  );
  CREATE INDEX IF NOT EXISTS idx_tracks_biz ON tracks(business_id);
  CREATE INDEX IF NOT EXISTS idx_tracks_customer ON tracks(customer_id);

  CREATE TABLE IF NOT EXISTS comments (
    id           TEXT PRIMARY KEY,
    track_id     TEXT NOT NULL,
    author       TEXT NOT NULL,      -- 'business' | 'customer'
    author_token TEXT,               -- токен анонимного клиента (localStorage)
    customer_id  TEXT,               -- авторизованный клиент (Telegram), если есть
    text         TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER             -- NULL если не редактировался
  );
  CREATE INDEX IF NOT EXISTS idx_comments_track ON comments(track_id);

  -- Клиенты (авторизация через Telegram)
  CREATE TABLE IF NOT EXISTS customers (
    id          TEXT PRIMARY KEY,
    telegram_id TEXT UNIQUE,
    first_name  TEXT,
    username    TEXT,
    photo_url   TEXT,
    phone       TEXT,
    created_at  INTEGER NOT NULL,
    consent_at      INTEGER,            -- факт согласия на обработку ПДн
    consent_version TEXT
  );

  CREATE TABLE IF NOT EXISTS customer_sessions (
    token_hash  TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_csessions_cust ON customer_sessions(customer_id);
`);

// ---------- Лёгкая миграция для уже существующих баз ----------
// (CREATE TABLE IF NOT EXISTS не добавляет колонки в существующую таблицу)
function ensureColumn(table, col, type) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!cols.some((c) => c.name === col)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${type}`);
  }
}
ensureColumn('tracks', 'customer_id', 'TEXT');
ensureColumn('tracks', 'notify_chat_id', 'TEXT');
ensureColumn('comments', 'customer_id', 'TEXT');
ensureColumn('businesses', 'consent_at', 'INTEGER');
ensureColumn('businesses', 'consent_version', 'TEXT');
ensureColumn('customers', 'consent_at', 'INTEGER');
ensureColumn('customers', 'consent_version', 'TEXT');

module.exports = db;
