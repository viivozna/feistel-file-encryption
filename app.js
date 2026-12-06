'use strict';

// Сторінка передає байти локальному серверу, який викликає cipher.js.
const byId = id => document.getElementById(id);
const fileInput = byId('file');
const keyInput = byId('key');
const encryptButton = byId('encrypt');
const decryptButton = byId('decrypt');
let selectedFile = null;
let resultFile = null;
let resultUrl = null;
let busy = false;
const MAX_SIZE = 5 * 1024 * 1024 + 32;

function keyIsValid() {
  return /^[0-9a-fA-F]{64}$/.test(keyInput.value.trim());
}

function updateButtons() {
  const ready = selectedFile && keyIsValid() && !busy;
  encryptButton.disabled = !ready;
  decryptButton.disabled = !ready;
  byId('save-key').disabled = !keyIsValid() || busy;
  byId('generate').disabled = busy;
  byId('reuse').disabled = busy;
  fileInput.disabled = busy;
  byId('key-file').disabled = busy;
  keyInput.disabled = busy;
  byId('key-count').textContent = `${keyInput.value.trim().length} / 64`;
}

function setStatus(message, badge = 'Очікування', error = false) {
  byId('status').textContent = message;
  byId('status').className = error ? 'status error' : 'status';
  byId('status-badge').textContent = badge;
  byId('status-badge').className = error ? 'badge error' : badge === 'Готово' ? 'badge success' : 'badge';
}

function clearResult() {
  if (resultUrl) URL.revokeObjectURL(resultUrl);
  resultUrl = null;
  resultFile = null;
  byId('result').hidden = true;
  byId('empty-result').hidden = false;
  byId('download').removeAttribute('href');
  setStatus('Готово до роботи.');
}

function selectFile(file) {
  clearResult();
  selectedFile = file;
  if (file && file.size > MAX_SIZE) {
    selectedFile = null;
    fileInput.value = '';
    setStatus('Для демонстрації оберіть файл до 5 МіБ.', 'Помилка', true);
  }
  byId('file-info').textContent = selectedFile
    ? `${selectedFile.name} · ${selectedFile.size.toLocaleString('uk-UA')} байтів`
    : 'Будь-який тип файлу · до 5 МіБ';
  updateButtons();
}

// Завантаження нового файлу без запису в початковий файл.
function saveFile(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

fileInput.addEventListener('change', () => selectFile(fileInput.files[0] || null));
keyInput.addEventListener('input', () => { clearResult(); updateButtons(); });

byId('generate').addEventListener('click', async () => {
  busy = true;
  updateButtons();
  try {
    const response = await fetch('/api/key');
    if (!response.ok) throw new Error('Не вдалося створити ключ.');
    keyInput.value = (await response.json()).key;
    clearResult();
    setStatus('Ключ створено. Збережіть його для подальшого розшифрування.');
  } catch (error) { setStatus('Перевірте, чи запущено локальний сервер.', 'Помилка', true); }
  finally { busy = false; updateButtons(); }
});

byId('save-key').addEventListener('click', () => {
  if (keyIsValid()) saveFile(new Blob([keyInput.value.trim() + '\n'], { type: 'text/plain' }), 'key.txt');
});

byId('key-file').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  busy = true;
  updateButtons();
  try {
    if (file.size > 1024) throw new Error('Файл ключа має містити лише 64 шістнадцяткові символи.');
    const value = (await file.text()).trim();
    if (!/^[0-9a-fA-F]{64}$/.test(value)) throw new Error('Ключ повинен містити 64 символи: 0–9, a–f.');
    keyInput.value = value;
    clearResult();
    setStatus('Ключ завантажено з файлу.');
  } catch (error) { setStatus(error.message, 'Помилка', true); }
  finally { busy = false; updateButtons(); }
  event.target.value = '';
});

async function processFile(action) {
  if (!selectedFile || !keyIsValid() || busy) return;
  const input = selectedFile;
  clearResult();
  busy = true;
  updateButtons();
  setStatus('Оброблення файлу…', 'Оброблення');

  try {
    const response = await fetch(`/api/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream', 'X-Cipher-Key': keyInput.value.trim() },
      body: input,
    });
    if (!response.ok) throw new Error((await response.json()).error);
    const bytes = new Uint8Array(await response.arrayBuffer());
    const name = action === 'encrypt'
      ? input.name + '.enc'
      : 'restored-' + (
          input.name.endsWith('.enc')
            ? input.name.slice(0, -4) || 'file.bin'
            : input.name
    );
    resultFile = new File([bytes], name);
    resultUrl = URL.createObjectURL(resultFile);
    byId('result-name').textContent = name;
    byId('input-size').textContent = `${input.size.toLocaleString('uk-UA')} Б`;
    byId('output-size').textContent = `${bytes.length.toLocaleString('uk-UA')} Б`;
    byId('hex-preview').textContent = Array.from(bytes.subarray(0, 32), b => b.toString(16).padStart(2, '0')).join(' ') || 'Порожній файл';
    byId('download').href = resultUrl;
    byId('download').download = name;
    byId('empty-result').hidden = true;
    byId('result').hidden = false;
    setStatus(action === 'encrypt' ? 'Файл зашифровано. Збережіть результат і ключ.' : 'Файл розшифровано. Завантажте результат і перевірте його вміст.', 'Готово');
  } catch (error) {
    setStatus(error instanceof TypeError ? 'Перевірте, чи запущено локальний сервер.' : error.message, 'Помилка', true);
  } finally {
    busy = false;
    updateButtons();
  }
}

encryptButton.addEventListener('click', () => processFile('encrypt'));
decryptButton.addEventListener('click', () => processFile('decrypt'));
byId('reuse').addEventListener('click', () => {
  if (!resultFile) return;
  const file = resultFile;
  fileInput.value = '';
  selectFile(file);
  setStatus('Результат обрано як вхідний файл. Тепер можна виконати зворотну операцію.');
});

updateButtons();
