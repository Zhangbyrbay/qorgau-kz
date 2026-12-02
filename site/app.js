// Qorgau KZ — логика сайта.
// Безопасность: все данные выводим только через textContent, никакого innerHTML.

const LEVELS = {
  danger: { title: 'Похоже на мошенничество', cls: 'danger', icon: '!' },
  warn: { title: 'Есть признаки риска', cls: 'warn', icon: '?' },
  unknown: { title: 'Явных признаков не найдено', cls: 'neutral', icon: 'i' },
  official: { title: 'Официальный сайт', cls: 'ok', icon: '✓' },
  unchecked: { title: 'Проверить не удалось', cls: 'neutral', icon: '–' },
};

const SOURCE_STATUS = { ok: 'проверено', off: 'не подключено', error: 'ошибка', limit: 'лимит исчерпан' };

const $ = (id) => document.getElementById(id);
const statusBox = $('status');
const resultBox = $('result');
let busy = false;

// ---------- Вкладки ----------

const tabs = [...document.querySelectorAll('[role="tab"]')];

function selectTab(tab) {
  for (const t of tabs) {
    const selected = t === tab;
    t.setAttribute('aria-selected', String(selected));
    t.tabIndex = selected ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !selected;
  }
  clearResult();
}

tabs.forEach((tab, i) => {
  tab.addEventListener('click', () => selectTab(tab));
  tab.addEventListener('keydown', (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!step) return;
    const next = tabs[(i + step + tabs.length) % tabs.length];
    selectTab(next);
    next.focus();
  });
});

// ---------- Общие функции ----------

function clearResult() {
  statusBox.textContent = '';
  statusBox.className = 'status';
  resultBox.replaceChildren();
}

function showStatus(text, isError = false) {
  statusBox.textContent = text;
  statusBox.className = isError ? 'status error' : 'status';
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function callApi(path, options) {
  if (busy) return null;
  busy = true;
  document.querySelectorAll('button.primary').forEach((b) => { b.disabled = true; });
  clearResult();
  showStatus('Проверяю…');
  try {
    const res = await fetch(path, options);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = typeof data.detail === 'string' ? data.detail : 'Проверьте введённые данные.';
      showStatus(detail, true);
      return null;
    }
    showStatus('');
    return data;
  } catch {
    showStatus('Не удалось связаться с сервером. Проверьте интернет и попробуйте ещё раз.', true);
    return null;
  } finally {
    busy = false;
    document.querySelectorAll('button.primary').forEach((b) => { b.disabled = false; });
    $('image-submit').disabled = !selectedImage;
  }
}

const postJson = (path, body) => callApi(path, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

// ---------- Отрисовка результата ----------

function renderVerdict(data) {
  const look = LEVELS[data.level] ?? LEVELS.unknown;
  const card = el('div', `verdict ${look.cls}`);

  const head = el('div', 'verdict-head');
  head.append(el('span', 'verdict-icon', look.icon));
  const titles = el('div');
  titles.append(el('div', 'verdict-title', look.title));
  if (data.kind === 'link') titles.append(el('div', 'verdict-host', data.host));
  else if (data.category) titles.append(el('div', 'verdict-host', `Тип схемы: ${data.category}`));
  head.append(titles);
  if (data.level !== 'official' && data.level !== 'unchecked') head.append(el('span', 'score', `риск ${data.score}/100`));
  card.append(head);

  if (data.kind === 'link' && data.final_url && data.final_url !== data.url) {
    card.append(el('p', 'redirect', `Ссылка ведёт на: ${data.final_url}`));
  }

  if (data.reasons?.length) {
    const list = el('ul', 'reasons');
    data.reasons.forEach((r) => list.append(el('li', '', r)));
    card.append(list);
  }

  if (data.advice) card.append(el('p', 'advice', data.advice));

  if (data.ai === 'off' || data.ai === 'error') {
    const why = data.ai === 'off' ? 'ИИ-анализ не подключён на сервере' : 'ИИ-анализ сейчас недоступен';
    const extra = data.kind === 'image' ? ' — скриншот проверить не удалось.' : ' — проверили только ссылки в тексте.';
    card.append(el('p', 'note', why + extra));
  }

  if (data.links?.length) {
    const box = el('div', 'sublinks');
    box.append(el('div', 'muted', 'Ссылки из сообщения:'));
    for (const link of data.links) {
      const l = LEVELS[link.level] ?? LEVELS.unknown;
      const row = el('div', `sublink ${l.cls}`);
      row.append(el('span', 'dot'), el('span', 'sublink-host', link.host), el('span', 'muted', l.title));
      box.append(row);
    }
    card.append(box);
  }

  if (data.sources?.length) {
    const src = data.sources.map((s) => `${s.name}: ${SOURCE_STATUS[s.status] ?? s.status}`).join(' · ');
    card.append(el('p', 'sources', src));
  }

  resultBox.replaceChildren(card);
}

// ---------- Ссылка ----------

$('form-link').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('link-input').value.trim();
  if (!url) return;
  const data = await postJson('/v1/check-link', { url });
  if (data) renderVerdict(data);
});

// ---------- Текст ----------

$('text-input').addEventListener('input', () => {
  $('text-count').textContent = String($('text-input').value.length);
});

$('form-text').addEventListener('submit', async (e) => {
  e.preventDefault();
  const text = $('text-input').value.trim();
  if (!text) return;
  const data = await postJson('/v1/analyze-text', { text });
  if (data) renderVerdict(data);
});

// ---------- Скриншот ----------

let selectedImage = null;
const MAX_IMAGE = 4 * 1024 * 1024;

function setImage(file) {
  if (!file || !file.type.startsWith('image/')) return;
  if (file.size > MAX_IMAGE) {
    showStatus('Файл больше 4 МБ — сделайте скриншот поменьше.', true);
    return;
  }
  selectedImage = file;
  const preview = $('image-preview');
  if (preview.src) URL.revokeObjectURL(preview.src);
  preview.src = URL.createObjectURL(file);
  preview.hidden = false;
  $('image-label').textContent = file.name || 'Скриншот из буфера обмена';
  $('image-submit').disabled = false;
  clearResult();
}

$('image-input').addEventListener('change', (e) => setImage(e.target.files[0]));

$('form-image').addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!selectedImage) return;
  const form = new FormData();
  form.append('image', selectedImage, selectedImage.name || 'screenshot.png');
  const data = await callApi('/v1/analyze-image', { method: 'POST', body: form });
  if (data) renderVerdict(data);
});

// ---------- QR-код (расшифровка в браузере, на сервер уходит только ссылка) ----------

async function decodeQr(file) {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(bitmap.width * scale);
  canvas.height = Math.round(bitmap.height * scale);
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
  // eslint-disable-next-line no-undef
  return jsQR(pixels.data, pixels.width, pixels.height, { inversionAttempts: 'attemptBoth' });
}

async function handleQr(file) {
  if (!file || !file.type.startsWith('image/')) return;
  clearResult();
  showStatus('Ищу QR-код на картинке…');
  let code;
  try {
    code = await decodeQr(file);
  } catch {
    showStatus('Не удалось открыть картинку.', true);
    return;
  }
  if (!code?.data) {
    showStatus('QR-код не найден. Попробуйте фото ровнее и крупнее.', true);
    return;
  }
  const content = code.data.trim();
  const looksLikeLink = /^https?:\/\//i.test(content) || /^[a-z0-9-]+(\.[a-z0-9-]+)+(\/\S*)?$/i.test(content);
  if (!looksLikeLink) {
    showStatus('');
    const card = el('div', 'verdict neutral');
    card.append(el('div', 'verdict-title', 'В QR-коде не ссылка, а текст:'), el('p', 'qr-text', content.slice(0, 500)));
    card.append(el('p', 'advice', 'Если в нём реквизиты для перевода — сверьте их с официальным источником.'));
    resultBox.replaceChildren(card);
    return;
  }
  const data = await postJson('/v1/check-link', { url: content });
  if (data) {
    renderVerdict(data);
    resultBox.firstChild?.prepend(el('p', 'qr-text', `В QR-коде: ${content.slice(0, 300)}`));
  }
}

$('qr-input').addEventListener('change', (e) => handleQr(e.target.files[0]));

// ---------- Перетаскивание и вставка из буфера ----------

function enableDrop(zone, onFile) {
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('over');
    onFile(e.dataTransfer.files[0]);
  });
}
enableDrop($('image-drop'), setImage);
enableDrop($('qr-drop'), handleQr);

document.addEventListener('paste', (e) => {
  const file = [...(e.clipboardData?.files ?? [])].find((f) => f.type.startsWith('image/'));
  if (!file) return;
  const active = tabs.find((t) => t.getAttribute('aria-selected') === 'true')?.id;
  if (active === 'tab-qr') handleQr(file);
  else {
    if (active !== 'tab-image') selectTab($('tab-image'));
    setImage(file);
  }
});

// ---------- Что подключено на сервере ----------

fetch('/v1/status').then((r) => r.json()).then((s) => {
  if (!s.ai) {
    const note = $('service-note');
    note.textContent = 'Демо-режим: ИИ-анализ сообщений и скриншотов не подключён. Ссылки и QR-коды проверяются.';
    note.hidden = false;
  }
}).catch(() => {});
