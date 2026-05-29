// Установка Telegram-вебхука.
// Использование:  node tg-webhook.js https://ваш-домен
//   (или:        npm run tg:webhook -- https://ваш-домен)
require('dotenv').config();
const tg = require('./telegram');

const url = process.argv[2];
if (!url) {
  console.error('Укажите публичный URL: node tg-webhook.js https://ваш-домен');
  process.exit(1);
}
tg.setWebhook(url)
  .then((r) => { console.log('Ответ Telegram:', JSON.stringify(r)); process.exit(0); })
  .catch((e) => { console.error('Ошибка:', e.message); process.exit(1); });
