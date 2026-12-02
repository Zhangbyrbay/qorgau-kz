"""Настройки из переменных окружения (.env). Ключи никогда не пишем в код."""

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent.parent / ".env")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    gemini_key: str = os.getenv("GEMINI_API_KEY", "")
    # Точное имя модели возьмите в Google AI Studio (Flash-модели дешевле и быстрее).
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-flash-latest")
    safe_browsing_key: str = os.getenv("SAFE_BROWSING_API_KEY", "")
    urlhaus_key: str = os.getenv("URLHAUS_AUTH_KEY", "")
    virustotal_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    abuseipdb_key: str = os.getenv("ABUSEIPDB_API_KEY", "")
    # Лимиты бесплатного VirusTotal: 4 запроса в минуту и 500 в день. Сервер сам за ними следит.
    virustotal_per_minute: int = _int("VIRUSTOTAL_PER_MINUTE", 4)
    virustotal_per_day: int = _int("VIRUSTOTAL_PER_DAY", 500)

    # Защита кредитов: сколько запросов к ИИ с одного IP в час и максимальные размеры.
    ai_requests_per_hour: int = _int("AI_REQUESTS_PER_HOUR", 20)
    link_requests_per_minute: int = _int("LINK_REQUESTS_PER_MINUTE", 30)
    max_text_chars: int = _int("MAX_TEXT_CHARS", 2000)
    max_image_bytes: int = _int("MAX_IMAGE_BYTES", 4 * 1024 * 1024)

    # Включайте только за обратным прокси хостинга (Render, Railway): тогда IP клиента
    # берётся из X-Forwarded-For. Без прокси заголовок подделывается — лимиты обойдут.
    trust_proxy: bool = os.getenv("TRUST_PROXY", "0") == "1"

    # Откуда разрешены запросы из браузера (адрес вашего сайта). Пусто = только тот же сайт.
    allowed_origins: tuple[str, ...] = tuple(
        o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()
    )


settings = Settings()
