// ============================================================
//  telegram.js — интеграция с Telegram (бот + Login Widget)
// ============================================================
const crypto = require('crypto');

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN || '';
const BOT_USERNAME = process.env.TELEGRAM_BOT_USERNAME || '';
const WEBHOOK_SECRET = process.env.TELEGRAM_WEBHOOK_SECRET || '';
const AUTH_MAX_AGE = 24 * 60 * 60; // сек: насколько свежими должны быть данные виджета

const enabled = () => !!BOT_TOKEN;

// ------------------------------------------------------------
//  Проверка подписи Telegram Login Widget.
//  Алгоритм (core.telegram.org/widgets/login):
//    secret_key = SHA256(bot_token)
//    hash       = HMAC_SHA256(data_check_string, secret_key)
//  где data_check_string — все полученные поля КРОМЕ hash,
//  отсортированные по ключу, в формате key=value через '\n'.
// ------------------------------------------------------------
function verifyLoginWidget(data) {
  if (!BOT_TOKEN) return { ok: false, reason: 'bot_not_configured' };
  if (!data || typeof data !== 'object' || !data.hash) return { ok: false, reason: 'no_hash' };

  const received = String(data.hash);
  const dataCheckString = Object.keys(data)
    .filter((k) => k !== 'hash' && data[k] !== undefined && data[k] !== null)
    .sort()
    .map((k) => `${k}=${data[k]}`)
    .join('\n');

  const secretKey = crypto.createHash('sha256').update(BOT_TOKEN).digest();
  const computed = crypto.createHmac('sha256', secretKey).update(dataCheckString).digest('hex');

  // Сравнение в постоянное время
  let a, b;
  try {
    a = Buffer.from(computed, 'hex');
    b = Buffer.from(received, 'hex');
  } catch (e) {
    return { ok: false, reason: 'bad_hash' };
  }
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: 'bad_hash' };

  // Защита от переигрывания старых данных
  const authDate = Number(data.auth_date || 0);
  if (!authDate || Date.now() / 1000 - authDate > AUTH_MAX_AGE) return { ok: false, reason: 'stale' };

  return { ok: true };
}

// ------------------------------------------------------------
//  Отправка сообщения боту. В dev (без токена) — просто лог.
//  Никогда не бросает исключение в поток запроса.
// ------------------------------------------------------------
async function sendMessage(chatId, text) {
  if (!BOT_TOKEN || !chatId) {
    console.log('[telegram] (dev, не отправлено) →', chatId, '|', text);
    return false;
  }
  try {
    const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text, parse_mode: 'HTML', disable_web_page_preview: true }),
    });
    return res.ok;
  } catch (e) {
    console.error('[telegram] sendMessage error:', e.message);
    return false;
  }
}

// ------------------------------------------------------------
//  Установка вебхука (вызывается скриптом `npm run tg:webhook`).
// ------------------------------------------------------------
async function setWebhook(publicUrl) {
  if (!BOT_TOKEN) throw new Error('TELEGRAM_BOT_TOKEN не задан');
  if (!publicUrl) throw new Error('Передайте публичный URL: node tg-webhook.js https://домен');
  const url = `${publicUrl.replace(/\/$/, '')}/api/telegram/webhook/${WEBHOOK_SECRET}`;
  const res = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/setWebhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url,
      secret_token: WEBHOOK_SECRET || undefined, // Telegram пришлёт его в заголовке
      allowed_updates: ['message'],
    }),
  });
  return res.json();
}

module.exports = {
  BOT_TOKEN, BOT_USERNAME, WEBHOOK_SECRET, AUTH_MAX_AGE,
  enabled, verifyLoginWidget, sendMessage, setWebhook,
};
