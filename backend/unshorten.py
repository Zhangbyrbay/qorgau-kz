"""Раскрытие коротких ссылок (bit.ly, clck.ru и т.п.) с защитой от SSRF.

Почему это опасное место. Если сервер послушно открывает любую ссылку от
пользователя, злоумышленник подсунет http://169.254.169.254/ (метаданные облака),
http://localhost:8000/admin или адрес во внутренней сети — и наш сервер сам сходит
туда от своего имени. Это SSRF (Server-Side Request Forgery).

Наша защита в несколько слоёв:
  1. Ходим ТОЛЬКО на известные сервисы сокращения ссылок. Конечный сайт мы
     не открываем вообще — только читаем, куда ведёт редирект.
  2. Перед запросом резолвим DNS и требуем, чтобы все IP были публичными.
  3. Только http/https, только стандартные порты, не больше 5 переходов,
     короткий таймаут, запрос HEAD — тело страницы не скачиваем.

Остаточный риск: DNS rebinding (DNS отвечает по-разному при проверке и при
запросе). Слой 1 делает его маловероятным: адреса сокращателей нам известны.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import httpx

SHORTENERS = {
    "bit.ly", "clck.ru", "tinyurl.com", "goo.su", "cutt.ly", "t.ly", "is.gd", "u.to",
    "vk.cc", "rb.gy", "shorturl.at", "tiny.cc", "ow.ly", "s.id", "surl.li", "qps.ru",
}
MAX_HOPS = 5
TIMEOUT_S = 3.0


class UnsafeTarget(Exception):
    """Адрес ведёт во внутреннюю сеть или использует запрещённую схему/порт."""


def is_shortener(host: str) -> bool:
    return host.lower().removeprefix("www.") in SHORTENERS


async def ensure_public(host: str, port: int) -> None:
    """Проверяет, что все IP-адреса хоста публичные. Иначе — UnsafeTarget."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTarget(f"не удалось найти адрес {host}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise UnsafeTarget(f"{host} указывает на внутренний адрес")


async def expand(url: str, client: httpx.AsyncClient) -> tuple[str, list[str]]:
    """Возвращает (конечная ссылка, цепочка переходов). Ошибки сети не валят проверку."""
    chain = [url]
    for _ in range(MAX_HOPS):
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme not in ("http", "https") or not is_shortener(host):
            break  # дальше не идём: это уже конечный сайт
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if port not in (80, 443):
            raise UnsafeTarget("нестандартный порт")
        await ensure_public(host, port)
        try:
            resp = await client.head(url, follow_redirects=False, timeout=TIMEOUT_S)
        except httpx.HTTPError:
            break
        location = resp.headers.get("location")
        if not (300 <= resp.status_code < 400 and location):
            break
        url = urljoin(url, location)
        chain.append(url)
    return url, chain
