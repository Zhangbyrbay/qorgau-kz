"""Внешние источники данных о ссылках.

Каждый источник:
  * включается, только если для него есть ключ в .env (RDAP ключ не нужен);
  * при ошибке сети или лимите НЕ ломает проверку — просто молчит;
  * возвращает список сигналов Signal(score, reason, additive).

Источники:
  RDAP            — дата регистрации домена (молодой домен = подозрительно);
  Safe Browsing   — база Google фишинговых и вредоносных сайтов (некоммерческое использование);
  URLhaus         — база abuse.ch вредоносных ссылок;
  VirusTotal      — мнение ~90 антивирусов о домене или IP (бесплатно: 4/мин, 500/день,
                    только некоммерческое использование);
  AbuseIPDB       — жалобы на IP-адрес (бесплатно: 1000 проверок в день).

Статусы источника: ok — проверено; off — нет ключа; error — ошибка/неверный ключ;
limit — исчерпан лимит запросов.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx

from .config import settings

log = logging.getLogger("qorgau.sources")
TIMEOUT_S = 4.0


@dataclass
class Signal:
    score: int
    reason: str
    additive: bool = False


@dataclass
class SourceResult:
    name: str
    status: str  # "ok" | "off" (нет ключа) | "error" | "limit"
    signals: list[Signal]


# ---------- RDAP: возраст домена ----------

async def rdap_age(domain: str, client: httpx.AsyncClient) -> SourceResult:
    try:
        # rdap.org сам перенаправляет на RDAP-сервер нужной доменной зоны.
        resp = await client.get(f"https://rdap.org/domain/{domain}", follow_redirects=True, timeout=TIMEOUT_S)
        if resp.status_code == 404:
            return SourceResult("RDAP", "ok", [])  # зона без RDAP или домена нет
        resp.raise_for_status()
        events = resp.json().get("events", [])
    except (httpx.HTTPError, ValueError) as exc:
        log.info("RDAP недоступен для %s: %s", domain, exc)
        return SourceResult("RDAP", "error", [])

    registered = next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None)
    if not registered:
        return SourceResult("RDAP", "ok", [])
    try:
        when = datetime.fromisoformat(registered.replace("Z", "+00:00"))
    except ValueError:
        return SourceResult("RDAP", "ok", [])
    days = (datetime.now(timezone.utc) - when).days

    if days < 7:
        return SourceResult("RDAP", "ok", [Signal(40, f"Сайт зарегистрирован всего {max(days, 0)} дн. назад", True)])
    if days < 30:
        return SourceResult("RDAP", "ok", [Signal(20, f"Сайт зарегистрирован недавно — {days} дн. назад", True)])
    return SourceResult("RDAP", "ok", [])


# ---------- Google Safe Browsing ----------

async def safe_browsing(url: str, client: httpx.AsyncClient) -> SourceResult:
    key = settings.safe_browsing_key
    if not key:
        return SourceResult("Google Safe Browsing", "off", [])
    body = {
        "client": {"clientId": "qorgau-kz", "clientVersion": "0.2.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        resp = await client.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": key}, json=body, timeout=TIMEOUT_S,
        )
        resp.raise_for_status()
        matches = resp.json().get("matches", [])
    except (httpx.HTTPError, ValueError) as exc:
        log.info("Safe Browsing недоступен: %s", exc)
        return SourceResult("Google Safe Browsing", "error", [])
    if not matches:
        return SourceResult("Google Safe Browsing", "ok", [])
    # Правила Google: формулировка должна быть осторожной («возможно») и с указанием источника.
    return SourceResult("Google Safe Browsing", "ok", [
        Signal(100, "По данным Google Safe Browsing, сайт возможно опасен (фишинг или вредоносные программы)")
    ])


# ---------- URLhaus (abuse.ch) ----------

async def urlhaus(url: str, host: str, client: httpx.AsyncClient) -> SourceResult:
    key = settings.urlhaus_key
    if not key:
        return SourceResult("URLhaus", "off", [])
    headers = {"Auth-Key": key}
    signals: list[Signal] = []
    try:
        r_url = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                                  headers=headers, timeout=TIMEOUT_S)
        r_host = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": host},
                                   headers=headers, timeout=TIMEOUT_S)
        if r_url.status_code in (401, 403) or r_host.status_code in (401, 403):
            log.warning("URLhaus отклонил ключ (код %s)", r_url.status_code)
            return SourceResult("URLhaus", "error", [])
        url_data, host_data = r_url.json(), r_host.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.info("URLhaus недоступен: %s", exc)
        return SourceResult("URLhaus", "error", [])

    if url_data.get("query_status") == "ok":
        online = url_data.get("url_status") == "online"
        signals.append(Signal(100 if online else 85,
                              "Ссылка есть в базе вредоносных ссылок URLhaus"
                              + (" и сейчас активна" if online else "")))
    elif host_data.get("query_status") == "ok" and int(host_data.get("url_count") or 0) > 0:
        signals.append(Signal(80, "На этом сайте URLhaus находил вредоносные ссылки"))
    return SourceResult("URLhaus", "ok", signals)


# ---------- VirusTotal ----------

class Quota:
    """Счётчик запросов в окне времени. Нужен, чтобы не превышать лимиты бесплатного API:
    VirusTotal за превышение отвечает ошибкой 429, а при систематических нарушениях
    может заблокировать ключ. Лучше самим пропустить проверку, чем потерять ключ."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit, self.window_s = limit, window_s
        self._hits: deque[float] = deque()

    def take(self) -> bool:
        now = time.monotonic()
        while self._hits and now - self._hits[0] > self.window_s:
            self._hits.popleft()
        if len(self._hits) >= self.limit:
            return False
        self._hits.append(now)
        return True

    def reset(self) -> None:
        self._hits.clear()


vt_minute = Quota(settings.virustotal_per_minute, 60)
vt_day = Quota(settings.virustotal_per_day, 24 * 3600)


async def virustotal(host: str, is_ip_address: bool, client: httpx.AsyncClient) -> SourceResult:
    """Репутация домена или IP по данным антивирусов.

    Спрашиваем про ДОМЕН, а не про конкретную ссылку: свежие фишинговые ссылки
    VirusTotal обычно ещё не видел, а репутация домена копится. Ссылки на анализ
    сами не отправляем: это расходует лимит и публикует ссылку пользователя.
    """
    name = "VirusTotal"
    key = settings.virustotal_key
    if not key:
        return SourceResult(name, "off", [])
    if not (vt_day.take() and vt_minute.take()):
        return SourceResult(name, "limit", [])

    kind = "ip_addresses" if is_ip_address else "domains"
    try:
        resp = await client.get(f"https://www.virustotal.com/api/v3/{kind}/{host}",
                                headers={"x-apikey": key}, timeout=TIMEOUT_S)
    except httpx.HTTPError as exc:
        log.info("VirusTotal недоступен: %s", exc)
        return SourceResult(name, "error", [])
    if resp.status_code == 404:
        return SourceResult(name, "ok", [])  # VirusTotal про этот адрес ничего не знает
    if resp.status_code == 429:
        return SourceResult(name, "limit", [])
    if resp.status_code != 200:
        log.warning("VirusTotal ответил %s (неверный ключ?)", resp.status_code)
        return SourceResult(name, "error", [])

    try:
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values())
    except (ValueError, KeyError, TypeError):
        return SourceResult(name, "error", [])

    what = "IP-адрес" if is_ip_address else "сайт"
    if malicious >= 3:
        return SourceResult(name, "ok", [Signal(90, f"VirusTotal: {malicious} антивирусов из {total} считают этот {what} опасным")])
    if malicious >= 1:
        return SourceResult(name, "ok", [Signal(30, f"VirusTotal: {malicious} антивирус(а) из {total} отметили этот {what} как опасный", True)])
    if suspicious >= 1:
        return SourceResult(name, "ok", [Signal(15, f"VirusTotal: {suspicious} антивирус(а) считают этот {what} подозрительным", True)])
    return SourceResult(name, "ok", [])


# ---------- AbuseIPDB ----------

async def abuseipdb(ip: str, client: httpx.AsyncClient) -> SourceResult:
    """Жалобы на IP-адрес от администраторов серверов по всему миру (за 90 дней)."""
    name = "AbuseIPDB"
    key = settings.abuseipdb_key
    if not key:
        return SourceResult(name, "off", [])
    try:
        resp = await client.get("https://api.abuseipdb.com/api/v2/check",
                                params={"ipAddress": ip, "maxAgeInDays": 90},
                                headers={"Key": key, "Accept": "application/json"}, timeout=TIMEOUT_S)
    except httpx.HTTPError as exc:
        log.info("AbuseIPDB недоступен: %s", exc)
        return SourceResult(name, "error", [])
    if resp.status_code == 429:
        return SourceResult(name, "limit", [])
    if resp.status_code != 200:
        log.warning("AbuseIPDB ответил %s (неверный ключ?)", resp.status_code)
        return SourceResult(name, "error", [])
    try:
        data = resp.json()["data"]
        confidence = int(data.get("abuseConfidenceScore") or 0)
        reports = int(data.get("totalReports") or 0)
    except (ValueError, KeyError, TypeError):
        return SourceResult(name, "error", [])

    if confidence >= 75:
        return SourceResult(name, "ok", [Signal(85, f"AbuseIPDB: на этот IP {reports} жалоб, уверенность во вредоносности {confidence}%")])
    if confidence >= 25:
        return SourceResult(name, "ok", [Signal(30, f"AbuseIPDB: на этот IP есть жалобы ({reports}), уверенность {confidence}%", True)])
    return SourceResult(name, "ok", [])
