"""Qorgau KZ — сервер: API для сайта и расширения + раздача сайта.

Запуск для разработки:  uvicorn backend.main:app --reload --port 8000
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import httpx
from fastapi import FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import ai, sources
from .config import settings
from .heuristics import (
    analyze_host, extract_links, host_from_url, is_ip, level_for, sha256_hex,
)
from .privacy import mask_personal_data
from .unshorten import UnsafeTarget, expand, is_shortener

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("qorgau")

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
SITE_DIR = ROOT / "site"
DOMAIN_PATTERN = r"^[a-z0-9.-]+$"

ADVICE = {
    "danger": "Не открывайте сайт и ничего не вводите: ни данные карты, ни коды из SMS, ни пароль. "
              "Если уже ввели — сразу позвоните в банк по номеру с обратной стороны карты.",
    "warn": "Будьте осторожны. Откройте официальный сайт или приложение банка сами, "
            "а не по ссылке из сообщения, и не вводите коды из SMS.",
    "unknown": "Явных признаков не нашли, но это не гарантия. Не сообщайте коды из SMS "
               "и данные карты, если вас торопят или пугают.",
    "official": "Это официальный сайт. Всё равно проверяйте адрес побуквенно: мошенники "
                "делают очень похожие адреса.",
}


# ---------- Лимиты запросов и кэш ----------

class RateLimiter:
    """Скользящее окно в памяти: не больше `limit` запросов за `window` секунд с одного IP.

    Для одного сервера этого достаточно. Если серверов станет несколько — нужен Redis.
    """

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, limit: int, window: float) -> bool:
        now = time.monotonic()
        hits = self._hits[key]
        while hits and now - hits[0] > window:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True

    def reset(self) -> None:
        self._hits.clear()


class TTLCache:
    def __init__(self, ttl: float, max_items: int = 5000) -> None:
        self.ttl, self.max_items = ttl, max_items
        self._data: dict[str, tuple[float, dict]] = {}

    def get(self, key: str) -> dict | None:
        item = self._data.get(key)
        if item and item[0] > time.monotonic():
            return item[1]
        self._data.pop(key, None)
        return None

    def set(self, key: str, value: dict) -> None:
        if len(self._data) >= self.max_items:
            self._data.pop(next(iter(self._data)))  # выкидываем самую старую запись
        self._data[key] = (time.monotonic() + self.ttl, value)

    def clear(self) -> None:
        self._data.clear()


limiter = RateLimiter()
link_cache = TTLCache(ttl=30 * 60)


def client_ip(request: Request) -> str:
    if settings.trust_proxy:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            # Последний адрес добавил ближайший (наш) прокси — ему и верим.
            return forwarded.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


def enforce_limit(request: Request, bucket: str, limit: int, window: float) -> None:
    if not limiter.allow(f"{bucket}:{client_ip(request)}", limit, window):
        raise HTTPException(429, "Слишком много запросов. Подождите немного и попробуйте снова.")


# ---------- Приложение ----------

@asynccontextmanager
async def lifespan(app: FastAPI):
    DATA_DIR.mkdir(exist_ok=True)
    async with httpx.AsyncClient(headers={"User-Agent": "QorgauKZ/0.2 (+antifraud student project)"}) as client:
        app.state.http = client
        yield


app = FastAPI(title="Qorgau KZ API", version="0.2.0", lifespan=lifespan)

if settings.allowed_origins:
    app.add_middleware(CORSMiddleware, allow_origins=list(settings.allowed_origins),
                       allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ---------- Проверка ссылки (ядро) ----------

def load_blocklist() -> set[str]:
    """Свой список опасных доменов: data/blocklist.txt, по одному домену в строке."""
    path = DATA_DIR / "blocklist.txt"
    if not path.exists():
        return set()
    domains = (line.strip().lower() for line in path.read_text(encoding="utf-8").splitlines())
    return {sha256_hex(d) for d in domains if d and not d.startswith("#")}


async def check_link(raw_url: str, client: httpx.AsyncClient) -> dict:
    raw_url = raw_url.strip()[:2000]
    if not raw_url.lower().startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    host = host_from_url(raw_url)
    if not host:
        raise HTTPException(422, "Это не похоже на ссылку или домен.")

    cached = link_cache.get(raw_url)
    if cached:
        return cached

    final_url, chain, extra_reasons = raw_url, [raw_url], []
    if is_shortener(host):
        try:
            final_url, chain = await expand(raw_url, client)
        except UnsafeTarget as exc:
            extra_reasons.append(f"Короткая ссылка ведёт на запрещённый адрес: {exc}")
        final_host = host_from_url(final_url)
        if final_host and final_host != host:
            extra_reasons.append(f"Короткая ссылка на самом деле ведёт на {final_host}")
            host = final_host

    verdict = analyze_host(host, load_blocklist())
    for reason in extra_reasons:
        verdict.add(45 if "запрещённый" in reason else 0, reason)

    checks = [sources.safe_browsing(final_url, client), sources.urlhaus(final_url, host, client)]
    host_is_ip = is_ip(host)
    if host_is_ip:
        checks.append(sources.abuseipdb(host.strip("[]"), client))
    elif verdict.level != "official":
        checks.append(sources.rdap_age(verdict.domain, client))
    # VirusTotal не тратим на официальные сайты: лимит всего 4 запроса в минуту.
    if verdict.level != "official":
        checks.append(sources.virustotal(host.strip("[]") if host_is_ip else verdict.domain, host_is_ip, client))
    results = await asyncio.gather(*checks)
    for result in results:
        for signal in result.signals:
            verdict.add(signal.score, signal.reason, additive=signal.additive)

    out = {
        "kind": "link",
        **verdict.as_dict(),
        "url": raw_url,
        "final_url": final_url,
        "redirects": chain,
        "advice": ADVICE[verdict.level],
        "sources": [{"name": "Эвристики Qorgau", "status": "ok"}]
                   + [{"name": r.name, "status": r.status} for r in results],
    }
    link_cache.set(raw_url, out)
    return out


def combine(kind: str, ai_result: ai.AiAnalysis | None, ai_status: str, links: list[dict]) -> dict:
    """Итог для текста/скриншота: худший из ИИ и проверок ссылок. ИИ не может снизить риск."""
    link_scores = [link["score"] for link in links if link["level"] != "official"]
    score = max([ai_result.score if ai_result else 0, *link_scores], default=0)
    if any(link["level"] == "danger" for link in links):
        score = max(score, 70)
    level = level_for(score)

    reasons: list[str] = list(ai_result.signs) if ai_result else []
    for link in links:
        if link["level"] in ("danger", "warn"):
            reasons.append(f"Ссылка {link['host']}: {link['reasons'][0] if link['reasons'] else 'есть признаки риска'}")

    advice = ai_result.advice if ai_result and ai_result.advice else ADVICE[level]
    if level == "danger" and ai_result and ai_result.score < 70:
        advice = ADVICE["danger"]  # ИИ мог «не заметить» — ссылки важнее

    # Честность: если ИИ не отработал и рискованных ссылок нет, мы НЕ проверили
    # сообщение. Нельзя показывать «признаков не найдено» — человек решит, что всё чисто.
    if ai_result is None and level == "unknown":
        level = "unchecked"
        advice = ("Сообщение проверить не удалось. Проверьте ссылки из него на вкладке «Ссылка» "
                  "и помните: банк и госорганы никогда не просят коды из SMS.")

    return {
        "kind": kind, "level": level, "score": score, "reasons": reasons, "advice": advice,
        "category": ai_result.category if ai_result else None,
        "ai": ai_status, "links": links,
    }


async def check_links_safely(links: list[str], client: httpx.AsyncClient) -> list[dict]:
    async def one(link: str) -> dict | None:
        try:
            return await check_link(link, client)
        except HTTPException:
            return None
    results = await asyncio.gather(*(one(link) for link in links[:5]))
    return [r for r in results if r]


# ---------- Эндпоинты сайта ----------

class LinkIn(BaseModel):
    url: str = Field(min_length=3, max_length=2000)


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=20000)


@app.post("/v1/check-link")
async def api_check_link(body: LinkIn, request: Request) -> dict:
    enforce_limit(request, "link", settings.link_requests_per_minute, 60)
    return await check_link(body.url, request.app.state.http)


@app.post("/v1/analyze-text")
async def api_analyze_text(body: TextIn, request: Request) -> dict:
    text = body.text.strip()
    if len(text) > settings.max_text_chars:
        raise HTTPException(413, f"Слишком длинный текст: максимум {settings.max_text_chars} символов.")
    enforce_limit(request, "ai", settings.ai_requests_per_hour, 3600)

    client = request.app.state.http
    links_task = asyncio.create_task(check_links_safely(extract_links(text), client))
    ai_result, ai_status = None, "ok"
    try:
        ai_result = await ai.analyze_text(mask_personal_data(text))
    except ai.AiUnavailable:
        ai_status = "error" if settings.gemini_key else "off"
    return combine("text", ai_result, ai_status, await links_task)


IMAGE_SIGNATURES = {b"\x89PNG\r\n\x1a\n": "image/png", b"\xff\xd8\xff": "image/jpeg"}


def sniff_image(data: bytes) -> str | None:
    """Тип определяем по первым байтам файла, а не по расширению или заголовку от клиента."""
    for magic, mime in IMAGE_SIGNATURES.items():
        if data.startswith(magic):
            return mime
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


@app.post("/v1/analyze-image")
async def api_analyze_image(request: Request, image: UploadFile = File(...)) -> dict:
    data = await image.read(settings.max_image_bytes + 1)
    if len(data) > settings.max_image_bytes:
        raise HTTPException(413, "Слишком большой файл: максимум 4 МБ.")
    mime = sniff_image(data)
    if not mime:
        raise HTTPException(415, "Нужна картинка PNG, JPEG или WEBP.")
    enforce_limit(request, "ai", settings.ai_requests_per_hour, 3600)

    try:
        ai_result = await ai.analyze_image(data, mime)
    except ai.AiUnavailable:
        status = "error" if settings.gemini_key else "off"
        return combine("image", None, status, [])
    links = await check_links_safely(ai_result.links, request.app.state.http)
    return combine("image", ai_result, "ok", links)


@app.get("/v1/status")
async def api_status() -> dict:
    """Какие источники включены — сайт показывает это пользователю."""
    return {
        "ai": bool(settings.gemini_key),
        "safe_browsing": bool(settings.safe_browsing_key),
        "urlhaus": bool(settings.urlhaus_key),
        "virustotal": bool(settings.virustotal_key),
        "abuseipdb": bool(settings.abuseipdb_key),
    }


# ---------- Совместимость с расширением (те же адреса, что в api_stub.py) ----------

@app.get("/v1/check")
async def ext_check(request: Request,
                    domain: str = Query(min_length=3, max_length=253, pattern=DOMAIN_PATTERN)) -> dict:
    enforce_limit(request, "link", settings.link_requests_per_minute, 60)
    result = await check_link(f"https://{domain.lower()}/", request.app.state.http)
    return {"level": result["level"], "score": result["score"], "reasons": result["reasons"]}


@app.get("/v1/blocklist")
async def ext_blocklist() -> dict:
    return {"version": datetime.now(timezone.utc).strftime("%Y%m%d%H"), "hashes": sorted(load_blocklist())}


class ReportIn(BaseModel):
    domain: str = Field(min_length=3, max_length=253, pattern=DOMAIN_PATTERN)


@app.post("/v1/report", status_code=202)
async def ext_report(body: ReportIn, request: Request) -> dict:
    enforce_limit(request, "report", 10, 3600)
    # Жалобы НЕ попадают в blocklist автоматически — их должен проверить человек.
    line = json.dumps({"domain": body.domain.lower(), "at": datetime.now(timezone.utc).isoformat()})
    with (DATA_DIR / "reports.jsonl").open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    return {"status": "accepted"}


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Необработанная ошибка: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "Внутренняя ошибка сервера."})


# Сайт раздаём последним, чтобы он не перекрывал адреса /v1/...
if SITE_DIR.exists():
    app.mount("/", StaticFiles(directory=SITE_DIR, html=True), name="site")
