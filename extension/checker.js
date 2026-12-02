// Логика проверки домена. Без chrome.* API — её можно тестировать в Node.
//
// Уровни вердикта:
//   official — домен из списка официальных сайтов;
//   danger   — домен в базе мошеннических или набрал >= 70 баллов;
//   warn     — есть признаки риска (40–69 баллов);
//   unknown  — признаков риска не найдено (это НЕ гарантия безопасности).

// Официальные домены. Пример — перед запуском список нужно собрать и проверить вручную.
// Поддомены тоже считаются официальными: kgd.gov.kz подходит под gov.kz.
export const OFFICIAL_DOMAINS = new Set([
  'kaspi.kz', 'halykbank.kz', 'egov.kz', 'gov.kz', 'kazpost.kz', 'bcc.kz',
  'jusan.kz', 'beeline.kz', 'kcell.kz', 'olx.kz', 'krisha.kz', 'kolesa.kz',
  'nationalbank.kz', 'antifraud.kz',
  // Мировые сервисы, которые часто подделывают (и их служебные домены — чтобы не было ложных тревог).
  'microsoft.com', 'microsoftonline.com', 'live.com', 'office.com', 'outlook.com',
  'google.com', 'google.kz', 'gmail.com', 'googleapis.com', 'gstatic.com',
  'googleusercontent.com', 'youtube.com',
  'apple.com', 'icloud.com', 'paypal.com', 'telegram.org', 't.me',
  'whatsapp.com', 'whatsapp.net', 'wa.me', 'instagram.com', 'facebook.com',
  'steampowered.com', 'steamcommunity.com', 'wildberries.ru', 'wildberries.kz',
]);

// Названия брендов, которые мошенники вставляют в чужие домены.
const BRANDS = {
  kaspi: 'Kaspi', halyk: 'Halyk', egov: 'eGov', kazpost: 'Казпочта',
  jusan: 'Jusan', beeline: 'Beeline', kcell: 'Kcell', olx: 'OLX',
  krisha: 'Krisha', kolesa: 'Kolesa', nationalbank: 'Нацбанк',
  microsoft: 'Microsoft', google: 'Google', apple: 'Apple', icloud: 'iCloud',
  paypal: 'PayPal', telegram: 'Telegram', whatsapp: 'WhatsApp',
  instagram: 'Instagram', facebook: 'Facebook', steam: 'Steam',
  wildberries: 'Wildberries',
};

// Названия, которые бывают частью обычных слов (pineapple, steamboat), — только отдельным словом.
const WORD_ONLY_BRANDS = new Set(['olx', 'egov', 'apple', 'steam']);

const RISKY_TLDS = new Set([
  'top', 'xyz', 'icu', 'click', 'online', 'site', 'shop', 'live', 'buzz', 'cfd', 'sbs', 'rest',
]);

// Казахстанские зоны второго уровня: для a.b.com.kz регистрируемый домен — b.com.kz.
const KZ_SECOND_LEVEL = new Set(['gov.kz', 'com.kz', 'org.kz', 'edu.kz', 'net.kz', 'mil.kz']);

export function hostFromUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  return url.hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
}

export function registrableDomain(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  const take = KZ_SECOND_LEVEL.has(lastTwo) ? 3 : 2;
  return parts.slice(-take).join('.');
}

export function isOfficial(host) {
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i += 1) {
    if (OFFICIAL_DOMAINS.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function levenshtein(a, b) {
  const row = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    let prev = row[0];
    row[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const tmp = row[j];
      row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return row[b.length];
}

// Замена похожих символов: kasp1 → kaspi, m1crosoft → microsoft, instagrarn → instagram.
function deLeet(text) {
  const base = text.replace(/0/g, 'o').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's')
    .replace(/rn/g, 'm').replace(/vv/g, 'w');
  return [base.replace(/1/g, 'i'), base.replace(/1/g, 'l')];
}

function levelFor(score) {
  if (score >= 70) return 'danger';
  if (score >= 40) return 'warn';
  return 'unknown';
}

// blockHashes — Set из SHA-256 (hex) регистрируемых доменов, скачанный с сервера.
export async function analyzeHost(host, blockHashes) {
  const domain = registrableDomain(host);

  if (isOfficial(host)) {
    return { host, domain, level: 'official', score: 0, reasons: ['Официальный сайт из списка Qorgau'] };
  }

  if (blockHashes.has(await sha256Hex(domain))) {
    return { host, domain, level: 'danger', score: 100, reasons: ['Домен есть в базе мошеннических сайтов Qorgau'] };
  }

  let score = 0;
  const reasons = [];

  if (host.split('.').some((label) => label.startsWith('xn--'))) {
    score += 40;
    reasons.push('В адресе есть буквы другого алфавита — так подделывают известные сайты');
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    score += 45;
    reasons.push('Вместо названия сайта — голый IP-адрес');
  }

  // Официальный домен вставлен в начало чужого: gov.kz.evil.com, kaspi.kz-pay.com.
  const spoofed = [...OFFICIAL_DOMAINS].find((d) => host.startsWith(`${d}.`) || host.startsWith(`${d}-`));
  if (spoofed) {
    // 75, а не 60: это классический фишинг, переход должен блокироваться сразу.
    score += 75;
    reasons.push(`Адрес начинается с «${spoofed}», но ведёт на другой сайт (${domain})`);
  } else {
    const variants = deLeet(host);
    const label = domain.split('.')[0];
    for (const [token, name] of Object.entries(BRANDS)) {
      // Короткие названия (olx) — только отдельным словом, иначе ловим solx, volxa и т.п.
      const mentions = variants.some((v) =>
        (WORD_ONLY_BRANDS.has(token) || token.length < 5)
          ? v.split(/[.-]/).includes(token)
          : v.includes(token));
      const lookalike = token.length >= 5 && levenshtein(label, token) === 1;
      if (mentions || lookalike) {
        score += 55;
        reasons.push(`Адрес похож на сайт «${name}», но это не его официальный домен`);
        // Бренд виден только после замены цифр (m1crosoft, kasp1) — намеренная подделка.
        const inRaw = (WORD_ONLY_BRANDS.has(token) || token.length < 5)
          ? host.split(/[.-]/).includes(token)
          : host.includes(token);
        if (mentions && !inRaw) {
          score += 20;
          reasons.push('Буквы в названии заменены похожими цифрами или символами');
        }
        break;
      }
    }
  }

  const tld = host.split('.').pop();
  if (RISKY_TLDS.has(tld)) {
    score += 15;
    reasons.push(`Доменная зона .${tld} часто используется для фишинга`);
  }

  const plainHost = host.replace(/(^|\.)xn--/g, '$1'); // дефисы punycode не считаем
  if ((plainHost.match(/-/g) || []).length >= 3 || host.length > 40) {
    score += 10;
    reasons.push('Слишком длинный адрес или много дефисов');
  }

  score = Math.min(score, 100);
  return { host, domain, level: levelFor(score), score, reasons };
}

// Объединяет локальный вердикт с ответом сервера: берём худший из двух.
export function mergeServerVerdict(local, server) {
  if (!server) return local;
  const score = Math.max(local.score, server.score);
  const reasons = [...local.reasons, ...server.reasons.filter((r) => !local.reasons.includes(r))];
  return { ...local, score, reasons, level: levelFor(score) };
}
