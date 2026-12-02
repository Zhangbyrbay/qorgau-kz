"""Самопроверка: какие внешние сервисы подключены и реально отвечают.

Запуск (из папки проекта, с активированным .venv):
    py check_services.py            — проверить всё
    py check_services.py --no-ai    — не тратить запрос к Gemini

Ключи читаются из .env. Скрипт ничего не меняет, только делает по одному
тестовому запросу к каждому сервису.
"""

import asyncio
import sys

import httpx

from backend import ai, sources
from backend.config import settings

OK, OFF, FAIL = "[ OK ]", "[ -- ]", "[ !! ]"


def line(mark: str, name: str, text: str) -> None:
    print(f"{mark} {name:<22} {text}")


async def main(check_ai: bool) -> int:
    problems = 0
    print("Qorgau KZ — проверка внешних сервисов\n")
    async with httpx.AsyncClient(headers={"User-Agent": "QorgauKZ/0.3 selfcheck"}) as client:

        # 1. Интернет и RDAP (ключ не нужен)
        try:
            r = await client.get("https://rdap.org/domain/google.com", follow_redirects=True, timeout=8)
            if r.status_code == 200 and "events" in r.json():
                line(OK, "RDAP (возраст домена)", "отвечает, ключ не нужен")
            else:
                line(FAIL, "RDAP (возраст домена)", f"странный ответ, код {r.status_code}")
                problems += 1
        except Exception as exc:  # noqa: BLE001
            line(FAIL, "RDAP (возраст домена)", f"нет связи: {exc}. Есть ли интернет?")
            problems += 1

        # 2. Google Safe Browsing — у Google есть специальный тестовый адрес, который всегда «опасен»
        if not settings.safe_browsing_key:
            line(OFF, "Google Safe Browsing", "нет ключа SAFE_BROWSING_API_KEY в .env")
        else:
            res = await sources.safe_browsing("http://malware.testing.google.test/testing/malware/", client)
            if res.status == "ok" and res.signals:
                line(OK, "Google Safe Browsing", "ключ работает, тестовая угроза распознана")
            elif res.status == "ok":
                line(FAIL, "Google Safe Browsing", "отвечает, но не распознал тестовую угрозу")
                problems += 1
            else:
                line(FAIL, "Google Safe Browsing", "ошибка — проверьте ключ и включён ли Safe Browsing API в Google Cloud")
                problems += 1

        # 3. URLhaus
        if not settings.urlhaus_key:
            line(OFF, "URLhaus", "нет ключа URLHAUS_AUTH_KEY в .env")
        else:
            res = await sources.urlhaus("https://example.com/", "example.com", client)
            if res.status == "ok":
                line(OK, "URLhaus", "ключ работает")
            else:
                line(FAIL, "URLhaus", "ошибка — проверьте ключ (auth.abuse.ch)")
                problems += 1

        # 4. VirusTotal
        if not settings.virustotal_key:
            line(OFF, "VirusTotal", "нет ключа VIRUSTOTAL_API_KEY в .env")
        else:
            res = await sources.virustotal("google.com", False, client)
            if res.status == "ok":
                line(OK, "VirusTotal", "ключ работает (лимит: 4 запроса в минуту, 500 в день)")
            elif res.status == "limit":
                line(FAIL, "VirusTotal", "лимит запросов исчерпан — подождите минуту")
                problems += 1
            else:
                line(FAIL, "VirusTotal", "ошибка — проверьте ключ (virustotal.com → профиль → API key)")
                problems += 1

        # 5. AbuseIPDB
        if not settings.abuseipdb_key:
            line(OFF, "AbuseIPDB", "нет ключа ABUSEIPDB_API_KEY в .env")
        else:
            res = await sources.abuseipdb("8.8.8.8", client)
            if res.status == "ok":
                line(OK, "AbuseIPDB", "ключ работает")
            else:
                line(FAIL, "AbuseIPDB", "ошибка — проверьте ключ (abuseipdb.com → Account → API)")
                problems += 1

    # 6. Gemini — один крошечный запрос, стоит доли цента
    if not settings.gemini_key:
        line(OFF, "Gemini", "нет ключа GEMINI_API_KEY в .env — сообщения и скриншоты не проверяются")
    elif not check_ai:
        line(OFF, "Gemini", "пропущено (--no-ai)")
    else:
        try:
            result = await ai.analyze_text("Здравствуйте! Ваша карта заблокирована, назовите [код] из SMS.")
            line(OK, "Gemini", f"модель {settings.gemini_model} отвечает, тестовый риск {result.score}/100")
        except ai.AiUnavailable as exc:
            text = str(exc)
            low = text.lower()
            if "not_found" in low or "is not found" in low:
                hint = ("модели с таким именем нет — запустите "
                        ".venv\\Scripts\\python.exe fix_gemini_model.py, он подберёт правильную")
            elif "billing" in low or "free tier" in low:
                hint = ("ключ создан в проекте без биллинга — создайте ключ в проекте, "
                        "к которому привязаны кредиты (AI Studio → API Keys)")
            elif "credit" in low:
                hint = "закончились кредиты — пополните баланс в AI Studio → Billing"
            elif "api_key_invalid" in low or "api key not valid" in low:
                hint = "неверный ключ — скопируйте его заново из AI Studio → API Keys"
            else:
                hint = "неизвестная ошибка"
            line(FAIL, "Gemini", f"ошибка: {hint}. Подробно: {text[:200]}")
            problems += 1

    print()
    if problems:
        print(f"Проблем: {problems}. Сайт работает, но эти источники при проверках будут пропущены.")
    else:
        print("Всё, что подключено, работает. Источники с [ -- ] просто не подключены.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(check_ai="--no-ai" not in sys.argv)))
