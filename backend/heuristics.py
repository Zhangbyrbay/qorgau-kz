"""Локальные эвристики проверки домена.

Это перенос checker.js из расширения на Python, чтобы сайт и расширение
давали одинаковые вердикты. Если меняете правила здесь — поменяйте и в checker.js.

Уровни вердикта:
  official — домен из списка официальных сайтов;
  danger   — 70+ баллов или домен в базе мошеннических;
  warn     — 40–69 баллов, есть признаки риска;
  unknown  — признаков не найдено (это НЕ гарантия безопасности).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

# Официальные домены. Пример — перед запуском список нужно собрать и проверить вручную.
OFFICIAL_DOMAINS = {
    "kaspi.kz", "halykbank.kz", "egov.kz", "gov.kz", "kazpost.kz", "bcc.kz",
    "jusan.kz", "beeline.kz", "kcell.kz", "olx.kz", "krisha.kz", "kolesa.kz",
    "nationalbank.kz", "antifraud.kz",
    # Мировые сервисы, которые часто подделывают (и их служебные домены — чтобы не было ложных тревог).
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com",
    "google.com", "google.kz", "gmail.com", "googleapis.com", "gstatic.com",
    "googleusercontent.com", "youtube.com",
    "apple.com", "icloud.com", "paypal.com", "telegram.org", "t.me",
    "whatsapp.com", "whatsapp.net", "wa.me", "instagram.com", "facebook.com",
    "steampowered.com", "steamcommunity.com", "wildberries.ru", "wildberries.kz",
}

# Названия брендов, которые мошенники вставляют в чужие домены.
BRANDS = {
    "kaspi": "Kaspi", "halyk": "Halyk", "egov": "eGov", "kazpost": "Казпочта",
    "jusan": "Jusan", "beeline": "Beeline", "kcell": "Kcell", "olx": "OLX",
    "krisha": "Krisha", "kolesa": "Kolesa", "nationalbank": "Нацбанк",
    "microsoft": "Microsoft", "google": "Google", "apple": "Apple", "icloud": "iCloud",
    "paypal": "PayPal", "telegram": "Telegram", "whatsapp": "WhatsApp",
    "instagram": "Instagram", "facebook": "Facebook", "steam": "Steam",
    "wildberries": "Wildberries",
}

# Названия, которые бывают частью обычных слов (pineapple, steamboat), — только отдельным словом.
WORD_ONLY_BRANDS = {"olx", "egov", "apple", "steam"}

RISKY_TLDS = {"top", "xyz", "icu", "click", "online", "site", "shop", "live", "buzz", "cfd", "sbs", "rest"}

# Казахстанские зоны второго уровня: для a.b.com.kz регистрируемый домен — b.com.kz.
KZ_SECOND_LEVEL = {"gov.kz", "com.kz", "org.kz", "edu.kz", "net.kz", "mil.kz"}

DANGER_SCORE = 70
WARN_SCORE = 40


@dataclass
class Verdict:
    host: str
    domain: str
    level: str = "unknown"
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    def add(self, score: int, reason: str, *, additive: bool = False) -> None:
        """Добавляет сигнал из внешнего источника.

        additive=False — «факт» (домен в базе): итог = худший из баллов.
        additive=True  — «косвенный признак» (молодой домен): баллы складываются,
                         потому что несколько слабых признаков вместе — уже сильный.
        """
        new = self.score + score if additive else max(self.score, score)
        self.score = min(100, new)
        if reason and reason not in self.reasons:
            self.reasons.append(reason)
        # Официальный сайт понижать нельзя, но если база говорит «опасно» — верим базе.
        if self.level != "official" or score >= DANGER_SCORE:
            self.level = level_for(self.score)

    def as_dict(self) -> dict:
        return {"host": self.host, "domain": self.domain, "level": self.level,
                "score": self.score, "reasons": list(self.reasons)}


def level_for(score: int) -> str:
    if score >= DANGER_SCORE:
        return "danger"
    if score >= WARN_SCORE:
        return "warn"
    return "unknown"


def host_from_url(raw: str) -> str | None:
    """Достаёт имя хоста из ссылки. Без схемы считаем, что это https://."""
    raw = raw.strip()
    if not raw:
        return None
    # «javascript:alert(1)», «data:...», «tel:...» — схема без «//». Это не ссылка на сайт.
    # Исключение — «localhost:8000», где после двоеточия идёт порт.
    if re.match(r"^[a-z][a-z0-9+-]*:(?!//)(?!\d)", raw, re.I):
        return None
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    try:
        host = host.encode("idna").decode("ascii")  # кириллица → xn--
    except UnicodeError:
        return None
    if "." not in host and not is_ip(host):
        return None  # одно слово без точки — не адрес сайта
    return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    if is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    take = 3 if ".".join(parts[-2:]) in KZ_SECOND_LEVEL else 2
    return ".".join(parts[-take:])


def is_official(host: str) -> bool:
    parts = host.split(".")
    return any(".".join(parts[i:]) in OFFICIAL_DOMAINS for i in range(len(parts) - 1))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _levenshtein(a: str, b: str) -> int:
    row = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        prev, row[0] = row[0], i
        for j in range(1, len(b) + 1):
            tmp = row[j]
            row[j] = min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] != b[j - 1]))
            prev = tmp
    return row[len(b)]


def _de_leet(text: str) -> list[str]:
    """Замена похожих символов: kasp1 → kaspi, m1crosoft → microsoft, instagrarn → instagram."""
    base = (text.replace("0", "o").replace("3", "e").replace("4", "a").replace("5", "s")
            .replace("rn", "m").replace("vv", "w"))
    return [base.replace("1", "i"), base.replace("1", "l")]


# Ссылки в тексте: с протоколом или «голые» домены вида kaspi-bonus.top/login.
_LINK_RE = re.compile(
    r"(?:https?://[^\s<>\"'«»]+)"
    r"|(?:\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:/[^\s<>\"'«»]*)?)",
    re.IGNORECASE,
)


def extract_links(text: str, limit: int = 10) -> list[str]:
    """Находит ссылки в тексте сообщения (не больше limit, без дублей)."""
    found: list[str] = []
    for match in _LINK_RE.finditer(text):
        link = match.group(0).rstrip(".,;:!?)]}")
        host = host_from_url(link)
        # Отсекаем «слова с точкой» вроде «т.д» или имена файлов «фото.jpg».
        if not host or "." not in host or host.rsplit(".", 1)[-1] in {"jpg", "png", "pdf", "apk", "txt"}:
            continue
        if link not in found:
            found.append(link)
        if len(found) >= limit:
            break
    return found


def analyze_host(host: str, blocklist_hashes: set[str] | frozenset[str] = frozenset()) -> Verdict:
    domain = registrable_domain(host)
    v = Verdict(host=host, domain=domain)

    if is_official(host):
        v.level, v.reasons = "official", ["Официальный сайт из списка Qorgau"]
        return v

    if sha256_hex(domain) in blocklist_hashes:
        v.level, v.score = "danger", 100
        v.reasons = ["Домен есть в базе мошеннических сайтов Qorgau"]
        return v

    score = 0
    reasons: list[str] = []

    if any(label.startswith("xn--") for label in host.split(".")):
        score += 40
        reasons.append("В адресе есть буквы другого алфавита — так подделывают известные сайты")

    if is_ip(host):
        score += 45
        reasons.append("Вместо названия сайта — голый IP-адрес")

    # Официальный домен вставлен в начало чужого: gov.kz.evil.com, kaspi.kz-pay.com.
    # 75 баллов, а не 60: это классический фишинг, и он должен блокироваться сразу.
    spoofed = next((d for d in sorted(OFFICIAL_DOMAINS)
                    if host.startswith(f"{d}.") or host.startswith(f"{d}-")), None)
    if spoofed:
        score += 75
        reasons.append(f"Адрес начинается с «{spoofed}», но ведёт на другой сайт ({domain})")
    elif not is_ip(host):
        variants = _de_leet(host)
        label = domain.split(".")[0]
        for token, name in BRANDS.items():
            # Короткие названия (olx) — только отдельным словом, иначе ловим solx, volxa и т.п.
            if token in WORD_ONLY_BRANDS or len(token) < 5:
                mentions = any(token in re.split(r"[.-]", var) for var in variants)
            else:
                mentions = any(token in var for var in variants)
            lookalike = len(token) >= 5 and _levenshtein(label, token) == 1
            if mentions or lookalike:
                score += 55
                reasons.append(f"Адрес похож на сайт «{name}», но это не его официальный домен")
                # Бренд виден только после замены цифр (m1crosoft, kasp1) — намеренная подделка.
                raw_parts = re.split(r"[.-]", host)
                in_raw = token in raw_parts if (token in WORD_ONLY_BRANDS or len(token) < 5) else token in host
                if mentions and not in_raw:
                    score += 20
                    reasons.append("Буквы в названии заменены похожими цифрами или символами")
                break

    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        score += 15
        reasons.append(f"Доменная зона .{tld} часто используется для фишинга")

    plain = re.sub(r"(^|\.)xn--", r"\1", host)  # дефисы punycode не считаем
    if plain.count("-") >= 3 or len(host) > 40:
        score += 10
        reasons.append("Слишком длинный адрес или много дефисов")

    v.score = min(score, 100)
    v.level = level_for(v.score)
    v.reasons = reasons
    return v
