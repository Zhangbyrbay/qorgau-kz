import { API_BASE, SYNC_MINUTES, SERVER_TIMEOUT_MS, CACHE_TTL_MS } from './config.js';
import { analyzeHost, hostFromUrl, mergeServerVerdict } from './checker.js';

const MENU_ID = 'qorgau-check-link';
const HEX64 = /^[0-9a-f]{64}$/;
const verdictCache = new Map(); // host -> { verdict, expires }
let blockHashes = null;        // Set<sha256 hex>; service worker может перезапуститься — тогда читаем из storage

// ---------- Список опасных доменов ----------

async function getBlockHashes() {
  if (blockHashes) return blockHashes;
  const { blocklist } = await chrome.storage.local.get('blocklist');
  blockHashes = new Set(blocklist?.hashes ?? []);
  return blockHashes;
}

async function syncBlocklist() {
  try {
    const res = await fetch(`${API_BASE}/v1/blocklist`);
    if (!res.ok) return;
    const data = await res.json();
    if (!Array.isArray(data.hashes)) return;
    const hashes = data.hashes.filter((h) => typeof h === 'string' && HEX64.test(h));
    await chrome.storage.local.set({ blocklist: { version: String(data.version ?? ''), hashes } });
    blockHashes = new Set(hashes);
    verdictCache.clear();
  } catch {
    // Нет сети или сервер недоступен — работаем с прошлым списком.
  }
}

// ---------- Проверка ----------

// На сервер уходит только регистрируемый домен и только когда локальная проверка что-то нашла.
// Полные адреса и история браузера не отправляются.
async function askServer(domain) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), SERVER_TIMEOUT_MS);
  try {
    const res = await fetch(`${API_BASE}/v1/check?domain=${encodeURIComponent(domain)}`, {
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (typeof data.score !== 'number' || !Array.isArray(data.reasons)) return null;
    return {
      score: Math.max(0, Math.min(100, data.score)),
      reasons: data.reasons.filter((r) => typeof r === 'string').slice(0, 5),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function checkUrl(url) {
  const host = hostFromUrl(url);
  if (!host) return null;

  const cached = verdictCache.get(host);
  if (cached && cached.expires > Date.now()) return cached.verdict;

  let verdict = await analyzeHost(host, await getBlockHashes());
  if (verdict.level === 'warn') {
    verdict = mergeServerVerdict(verdict, await askServer(verdict.domain));
  }

  verdictCache.set(host, { verdict, expires: Date.now() + CACHE_TTL_MS });
  return verdict;
}

// ---------- Обход предупреждения ----------

async function isBypassed(host) {
  const { bypass = [] } = await chrome.storage.session.get('bypass');
  return bypass.includes(host);
}

async function addBypass(host) {
  const { bypass = [] } = await chrome.storage.session.get('bypass');
  if (!bypass.includes(host)) await chrome.storage.session.set({ bypass: [...bypass, host] });
}

// ---------- Значок на иконке ----------

async function setBadge(tabId, verdict) {
  const look = {
    danger: { text: '!', color: '#d93025' },
    warn: { text: '?', color: '#f29900' },
  }[verdict?.level] ?? { text: '', color: '#000000' };
  await chrome.action.setBadgeText({ tabId, text: look.text });
  if (look.text) await chrome.action.setBadgeBackgroundColor({ tabId, color: look.color });
}

// ---------- Слушатели ----------

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_ID, title: 'Проверить ссылку в Qorgau', contexts: ['link'] });
  chrome.alarms.create('sync-blocklist', { periodInMinutes: SYNC_MINUTES });
  syncBlocklist();
});

chrome.runtime.onStartup.addListener(syncBlocklist);

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'sync-blocklist') syncBlocklist();
});

// Перед переходом на опасный сайт показываем страницу-предупреждение.
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const verdict = await checkUrl(details.url);
  if (verdict?.level !== 'danger' || (await isBypassed(verdict.host))) return;
  const params = new URLSearchParams({ u: details.url });
  await chrome.tabs.update(details.tabId, { url: chrome.runtime.getURL(`warning.html?${params}`) });
});

chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  await setBadge(details.tabId, await checkUrl(details.url));
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
  const params = new URLSearchParams({ u: info.linkUrl, mode: 'check' });
  chrome.tabs.create({ url: chrome.runtime.getURL(`warning.html?${params}`) });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || typeof msg !== 'object' || msg === null) return false;

  const handlers = {
    check: () => checkUrl(String(msg.url ?? '')),
    bypass: () => addBypass(String(msg.host ?? '')),
    report: async () => {
      const host = hostFromUrl(String(msg.url ?? ''));
      if (!host) return { ok: false };
      try {
        const res = await fetch(`${API_BASE}/v1/report`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ domain: host }),
        });
        return { ok: res.ok };
      } catch {
        return { ok: false };
      }
    },
  };

  const handler = handlers[msg.type];
  if (!handler) return false;
  handler().then(sendResponse, () => sendResponse(null));
  return true; // ответ придёт асинхронно
});
