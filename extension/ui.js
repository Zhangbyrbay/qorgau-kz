// Общая отрисовка вердикта для popup и страницы-предупреждения.
// Только textContent — никакого innerHTML с данными из адреса или с сервера.

export const LEVELS = {
  official: { title: 'Официальный сайт', cls: 'ok' },
  danger: { title: 'Похоже на мошенничество', cls: 'danger' },
  warn: { title: 'Есть признаки риска', cls: 'warn' },
  unknown: { title: 'Признаков риска не найдено', cls: 'neutral' },
};

export function renderVerdict(container, verdict) {
  container.replaceChildren();
  if (!verdict) {
    container.textContent = 'Эту ссылку проверить не удалось.';
    return;
  }

  const look = LEVELS[verdict.level] ?? LEVELS.unknown;
  container.className = `verdict ${look.cls}`;

  const title = document.createElement('div');
  title.className = 'verdict-title';
  title.textContent = look.title;

  const host = document.createElement('div');
  host.className = 'verdict-host';
  host.textContent = verdict.host;

  container.append(title, host);

  if (verdict.reasons.length) {
    const list = document.createElement('ul');
    for (const reason of verdict.reasons) {
      const item = document.createElement('li');
      item.textContent = reason;
      list.append(item);
    }
    container.append(list);
  }

  if (verdict.level === 'unknown') {
    const note = document.createElement('p');
    note.className = 'note';
    note.textContent = 'Это не гарантия безопасности. Не вводите коды из SMS и данные карты на незнакомых сайтах.';
    container.append(note);
  }
}

export function normalizeInput(text) {
  const trimmed = text.trim();
  return /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
}
