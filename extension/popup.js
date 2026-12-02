import { renderVerdict, normalizeInput } from './ui.js';

const check = (url) => chrome.runtime.sendMessage({ type: 'check', url });

const currentBox = document.getElementById('current');
const reportButton = document.getElementById('report');
const reportStatus = document.getElementById('report-status');
let currentUrl = null;

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
if (tab?.url && /^https?:/.test(tab.url)) {
  currentUrl = tab.url;
  renderVerdict(currentBox, await check(tab.url));
} else {
  currentBox.textContent = 'Эта страница не проверяется.';
  reportButton.hidden = true;
}

reportButton.addEventListener('click', async () => {
  if (!currentUrl) return;
  reportButton.disabled = true;
  const res = await chrome.runtime.sendMessage({ type: 'report', url: currentUrl });
  reportStatus.textContent = res?.ok ? ' Спасибо, отправлено на проверку.' : ' Не удалось отправить.';
});

document.getElementById('manual').addEventListener('submit', async (event) => {
  event.preventDefault();
  const text = document.getElementById('link').value;
  if (!text.trim()) return;
  renderVerdict(document.getElementById('result'), await check(normalizeInput(text)));
});
