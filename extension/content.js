// Подсвечивает опасные ссылки при наведении курсора: на любых сайтах,
// включая WhatsApp Web, Telegram Web, почту и классифайды.
(() => {
  const cache = new Map(); // hostname -> verdict
  let timer = null;

  document.addEventListener(
    'mouseover',
    (event) => {
      const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!link) return;
      clearTimeout(timer);
      timer = setTimeout(() => inspect(link), 250);
    },
    { passive: true },
  );

  async function inspect(link) {
    let url;
    try {
      url = new URL(link.href);
    } catch {
      return;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
    if (url.hostname === location.hostname) return;

    let verdict = cache.get(url.hostname);
    if (!verdict) {
      try {
        verdict = await chrome.runtime.sendMessage({ type: 'check', url: url.href });
      } catch {
        return; // расширение перезагрузили — страница должна обновиться
      }
      if (!verdict) return;
      cache.set(url.hostname, verdict);
    }
    mark(link, verdict);
  }

  function mark(link, verdict) {
    const reason = verdict.reasons[0] ? ` — ${verdict.reasons[0]}` : '';
    if (verdict.level === 'danger') {
      link.style.outline = '2px solid #d93025';
      link.title = `Qorgau: похоже на мошенничество${reason}`;
    } else if (verdict.level === 'warn') {
      link.style.outline = '2px dashed #f29900';
      link.title = `Qorgau: есть признаки риска${reason}`;
    }
  }
})();
