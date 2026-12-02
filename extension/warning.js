import { renderVerdict } from './ui.js';

const params = new URLSearchParams(location.search);
const target = params.get('u') ?? '';
const mode = params.get('mode'); // 'check' — открыто из контекстного меню

// Переходить можно только на http(s): защита от javascript: и прочих схем в параметре.
let safeTarget = null;
try {
  const url = new URL(target);
  if (url.protocol === 'http:' || url.protocol === 'https:') safeTarget = url.href;
} catch {
  safeTarget = null;
}

const verdict = safeTarget ? await chrome.runtime.sendMessage({ type: 'check', url: safeTarget }) : null;
renderVerdict(document.getElementById('verdict'), verdict);

const proceed = document.getElementById('proceed');
if (mode === 'check') {
  document.getElementById('headline').textContent = 'Результат проверки ссылки';
  proceed.textContent = verdict?.level === 'danger' ? 'Я понимаю риск, открыть' : 'Открыть сайт';
}
if (!safeTarget) proceed.hidden = true;

proceed.addEventListener('click', async () => {
  if (!safeTarget || !verdict) return;
  if (verdict.level === 'danger') await chrome.runtime.sendMessage({ type: 'bypass', host: verdict.host });
  location.replace(safeTarget);
});

document.getElementById('back').addEventListener('click', () => {
  if (history.length > 1) history.back();
  else location.replace('about:blank');
});
