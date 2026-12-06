'use strict';

// Локальний сервер з'єднує сторінку з готовим алгоритмом cipher.js.
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { encrypt, decrypt } = require('./cipher');

const PORT = Number(process.env.FEISTEL_PORT || 3000);
const MAX_SIZE = 5 * 1024 * 1024 + 32; // 5 МіБ плюс IV та доповнення.
const files = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
};

// Файл і ключ обробляються лише в пам'яті локального процесу.
async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > MAX_SIZE) throw new Error('Для демонстрації оберіть файл до 5 МіБ.');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

const server = http.createServer(async (request, response) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'");

  try {
    const allowedHosts = [`127.0.0.1:${PORT}`, `localhost:${PORT}`];
    if (!allowedHosts.includes(request.headers.host)) {
      response.writeHead(403).end('Недозволена адреса запиту.');
      return;
    }
    const origin = request.headers.origin;
    if (origin && !allowedHosts.map(host => `http://${host}`).includes(origin)) {
      response.writeHead(403).end('Недозволене джерело запиту.');
      return;
    }

    if (request.method === 'GET' && request.url === '/api/key') {
      response.writeHead(200, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ key: crypto.randomBytes(32).toString('hex') }));
      return;
    }

    if (request.method === 'POST' && ['/api/encrypt', '/api/decrypt'].includes(request.url)) {
      const hexKey = request.headers['x-cipher-key'];
      if (typeof hexKey !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hexKey)) {
        throw new Error('Ключ повинен містити 64 шістнадцяткові символи.');
      }
      const data = await readBody(request);
      const key = Buffer.from(hexKey, 'hex');
      const result = request.url === '/api/encrypt' ? encrypt(data, key) : decrypt(data, key);
      response.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      response.end(result);
      return;
    }

    if (request.method === 'GET' && Object.hasOwn(files, request.url)) {
      const [filename, type] = files[request.url];
      response.writeHead(200, { 'Content-Type': type });
      response.end(fs.readFileSync(path.join(__dirname, filename)));
      return;
    }
    response.writeHead(404).end('Сторінку не знайдено.');
  } catch (error) {
    response.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify({ error: error.message }));
  }
});

server.on('error', error => {
  console.error(error.code === 'EADDRINUSE'
    ? 'Порт 3000 зайнятий. Зупиніть попередній запуск програми.'
    : `Помилка сервера: ${error.message}`);
  process.exitCode = 1;
});

server.listen(PORT, '127.0.0.1', () => {
  console.log(`Відкрийте сторінку: http://127.0.0.1:${PORT}`);
  console.log('Щоб зупинити програму, натисніть Ctrl+C у цьому терміналі.');
});
