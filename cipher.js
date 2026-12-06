'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');

const BLOCK_SIZE = 16; // 128 біт — повний блок.
const HALF_SIZE = 8;   // 64 біти — половина блоку.
const KEY_SIZE = 32;   // 256 біт — основний ключ.
const ROUNDS = 16;

// Побайтовий XOR двох буферів однакової довжини.
function xorBuffers(first, second) {
  const result = Buffer.alloc(first.length);
  for (let i = 0; i < first.length; i++) {
    result[i] = first[i] ^ second[i];
  }
  return result;
}

// K_i = HMAC-SHA-256(K, ASCII("KEY") || один байт номера раунду).
function createRoundKeys(key) {
  const roundKeys = [];
  for (let i = 1; i <= ROUNDS; i++) {
    const message = Buffer.concat([
      Buffer.from('KEY', 'ascii'),
      Buffer.from([i]),
    ]);
    roundKeys.push(crypto.createHmac('sha256', key).update(message).digest());
  }
  return roundKeys;
}

// F(R, K_i) — перші 8 байтів HMAC-SHA-256(K_i, ASCII("ROUND") || R).
function roundFunction(right, roundKey) {
  const message = Buffer.concat([Buffer.from('ROUND', 'ascii'), right]);
  return crypto.createHmac('sha256', roundKey)
    .update(message).digest().subarray(0, HALF_SIZE);
}

// Для розшифрування передаємо раундові ключі у зворотному порядку.
function processBlock(block, roundKeys) {
  let left = block.subarray(0, HALF_SIZE);
  let right = block.subarray(HALF_SIZE, BLOCK_SIZE);

  for (const roundKey of roundKeys) {
    const newLeft = right;
    const newRight = xorBuffers(left, roundFunction(right, roundKey));
    left = newLeft;
    right = newRight;
  }

  // Після останнього раунду порядок половин — R_16 || L_16.
  return Buffer.concat([right, left]);
}

// PKCS#7: додаємо від 1 до 16 байтів, кожен зі значенням їх кількості.
function addPadding(data) {
  const paddingSize = BLOCK_SIZE - (data.length % BLOCK_SIZE);
  return Buffer.concat([data, Buffer.alloc(paddingSize, paddingSize)]);
}

// Перевіряємо всі байти доповнення перед його видаленням.
function removePadding(data) {
  const paddingSize = data[data.length - 1];
  if (paddingSize < 1 || paddingSize > BLOCK_SIZE) {
    throw new Error('Некоректне доповнення: можливий неправильний ключ або пошкодження файлу.');
  }
  for (let i = data.length - paddingSize; i < data.length; i++) {
    if (data[i] !== paddingSize) {
      throw new Error('Некоректне доповнення: можливий неправильний ключ або пошкодження файлу.');
    }
  }
  return data.subarray(0, data.length - paddingSize);
}

// CBC: C_j = E_K(P_j XOR C_(j-1)), де C_0 = IV.
function encrypt(data, key) {
  const roundKeys = createRoundKeys(key);
  const paddedData = addPadding(data);
  const iv = crypto.randomBytes(BLOCK_SIZE);
  const blocks = [iv]; // Перші 16 байтів вихідного файлу — відкритий IV.
  let previousBlock = iv;

  for (let offset = 0; offset < paddedData.length; offset += BLOCK_SIZE) {
    const block = paddedData.subarray(offset, offset + BLOCK_SIZE);
    const encryptedBlock = processBlock(xorBuffers(block, previousBlock), roundKeys);
    blocks.push(encryptedBlock);
    previousBlock = encryptedBlock;
  }
  return Buffer.concat(blocks);
}

// CBC: P_j = D_K(C_j) XOR C_(j-1).
function decrypt(data, key) {
  // Потрібні щонайменше IV та один зашифрований блок.
  if (data.length < 2 * BLOCK_SIZE || data.length % BLOCK_SIZE !== 0) {
    throw new Error('Неправильний формат: потрібні 16 байтів IV та цілі 16-байтові блоки.');
  }
  const roundKeys = createRoundKeys(key).reverse();
  const blocks = [];
  let previousBlock = data.subarray(0, BLOCK_SIZE);

  for (let offset = BLOCK_SIZE; offset < data.length; offset += BLOCK_SIZE) {
    const block = data.subarray(offset, offset + BLOCK_SIZE);
    const decryptedBlock = xorBuffers(processBlock(block, roundKeys), previousBlock);
    blocks.push(decryptedBlock);
    previousBlock = block;
  }
  return removePadding(Buffer.concat(blocks));
}

// Ключ зберігаємо як 64 шістнадцяткові символи, які представляють 32 байти.
function readKey(filename) {
  const hexKey = fs.readFileSync(filename, 'utf8').trim();
  if (!/^[0-9a-fA-F]{64}$/.test(hexKey)) {
    throw new Error('Файл ключа повинен містити рівно 64 шістнадцяткові символи.');
  }
  return Buffer.from(hexKey, 'hex');
}

function printUsage() {
  console.log('Навчальний шифр Фейстеля: блок 128 біт, ключ 256 біт, 16 раундів.'); 
  console.log('Створити ключ:  node cipher.js key key.txt');
  console.log('Зашифрувати:   node cipher.js encrypt example.txt encrypted.bin key.txt');
  console.log('Розшифрувати:  node cipher.js decrypt encrypted.bin restored.txt key.txt');
}

function main() {
  const args = process.argv.slice(2);
  const action = args[0];

  if (action === 'key' && args.length === 2) {
    const key = crypto.randomBytes(KEY_SIZE);
    fs.writeFileSync(args[1], key.toString('hex') + '\n', { flag: 'wx', mode: 0o600 });
    console.log('Ключ створено:', args[1]);
    return;
  }

  if ((action !== 'encrypt' && action !== 'decrypt') || args.length !== 4) {
    printUsage();
    if (args.length > 0) process.exitCode = 1;
    return;
  }

  const inputFile = args[1];
  const outputFile = args[2];
  const key = readKey(args[3]);
  const data = fs.readFileSync(inputFile);
  const result = action === 'encrypt' ? encrypt(data, key) : decrypt(data, key);

  // Прапорець wx забороняє перезаписувати вже наявний файл.
  fs.writeFileSync(outputFile, result, { flag: 'wx' });
  console.log(action === 'encrypt' ? 'Зашифрування завершено.' : 'Розшифрування завершено.');
  console.log('Результат:', outputFile);
  console.log('Розмір:', data.length, '→', result.length, 'байтів.');
}

module.exports = { encrypt, decrypt };

if (require.main === module) {
  try {
    main();
  } catch (error) {
    if (error.code === 'EEXIST') {
      console.error('Помилка: файл результату вже існує. Оберіть іншу назву.');
    } else if (error.code === 'ENOENT') {
      console.error('Помилка: файл або папку не знайдено. Перевірте вказані шляхи.');
    } else {
      console.error('Помилка:', error.message);
    }
    process.exitCode = 1;
  }
}
