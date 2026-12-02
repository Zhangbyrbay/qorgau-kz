"""Локальная заглушка API Qorgau для разработки расширения.

Запуск:  uvicorn api_stub:app --reload --port 8000
В боевом сервисе /v1/check добавляет WHOIS/RDAP-возраст, CT-логи и внешние фиды.
"""

import hashlib
from datetime import datetime, timezone

from fastapi import FastAPI, Query
from pydantic import BaseModel, Field

DOMAIN_PATTERN = r"^[a-z0-9.-]+$"

# Тестовые домены в зарезервированной зоне .example — они никогда не откроются по-настоящему.
BLOCKED_DOMAINS = {
    "qorgau-test-phish.example",
    "kaspi-bonus-test.example",
}

REPORTS: list[dict] = []

app = FastAPI(title="Qorgau API stub", version="0.1.0")


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class Verdict(BaseModel):
    level: str
    score: int
    reasons: list[str]


class Report(BaseModel):
    domain: str = Field(min_length=3, max_length=253, pattern=DOMAIN_PATTERN)


@app.get("/v1/blocklist")
def blocklist() -> dict:
    """Хэши опасных доменов: расширение сверяет адреса локально и не отправляет историю."""
    return {
        "version": datetime.now(timezone.utc).strftime("%Y%m%d%H%M"),
        "hashes": sorted(sha256_hex(d) for d in BLOCKED_DOMAINS),
    }


@app.get("/v1/check", response_model=Verdict)
def check(domain: str = Query(min_length=3, max_length=253, pattern=DOMAIN_PATTERN)) -> Verdict:
    domain = domain.lower()
    if domain in BLOCKED_DOMAINS:
        return Verdict(level="danger", score=100, reasons=["Домен есть в базе мошеннических сайтов Qorgau"])
    # Здесь в реальном сервисе: возраст домена, сертификаты, внешние базы, жалобы.
    return Verdict(level="unknown", score=0, reasons=[])


@app.post("/v1/report", status_code=202)
def report(body: Report) -> dict:
    REPORTS.append({"domain": body.domain.lower(), "at": datetime.now(timezone.utc).isoformat()})
    return {"status": "accepted"}
