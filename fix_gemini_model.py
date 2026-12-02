"""Подбирает модель Gemini, доступную для вашего ключа, и записывает её в .env.

Запуск из папки проекта:
    .venv\\Scripts\\python.exe fix_gemini_model.py

Что делает:
  1. Спрашивает у Google список моделей, доступных вашему ключу.
  2. Выбирает самую новую стабильную Flash-модель (быстрая и дешёвая).
  3. Проверяет её одним крошечным запросом (стоит доли цента).
  4. Записывает GEMINI_MODEL=... в .env. Ключи в файле не трогает и не выводит на экран.
"""

import re
import sys
from pathlib import Path

from dotenv import dotenv_values
from google import genai

ENV = Path(__file__).resolve().parent / ".env"
SKIP_WORDS = ("image", "tts", "audio", "live", "embedding", "thinking", "exp", "native")


def version_of(name: str) -> float:
    match = re.search(r"gemini-(\d+(?:\.\d+)?)", name)
    return float(match.group(1)) if match else 0.0


def rank(name: str) -> tuple:
    """Чем больше кортеж, тем лучше модель для нас."""
    stable = "preview" not in name
    plain = re.fullmatch(r"gemini-\d+(?:\.\d+)?-flash", name) is not None  # без -lite и прочих суффиксов
    return (stable, plain, "lite" not in name, version_of(name))


def main() -> int:
    key = (dotenv_values(ENV).get("GEMINI_API_KEY") or "").strip()
    if not key:
        print("В .env нет GEMINI_API_KEY. Откройте .env (notepad .env) и впишите ключ.")
        return 1

    client = genai.Client(api_key=key)
    print("Спрашиваю у Google список моделей...")
    try:
        models = list(client.models.list())
    except Exception as exc:  # noqa: BLE001
        print(f"Не удалось получить список моделей: {exc}")
        return 1

    names = []
    for m in models:
        name = (m.name or "").removeprefix("models/")
        actions = m.supported_actions or []
        if "flash" in name and "generateContent" in actions and not any(w in name for w in SKIP_WORDS):
            names.append(name)
    if not names:
        print("Не нашёл Flash-моделей для этого ключа. Все доступные модели:")
        for m in models:
            print("  ", (m.name or "").removeprefix("models/"))
        return 1

    names.sort(key=rank, reverse=True)
    print("Доступные Flash-модели (лучшие сверху):")
    for n in names:
        print("  ", n)

    for name in names:
        try:
            client.models.generate_content(model=name, contents="Ответь одним словом: ок")
        except Exception as exc:  # noqa: BLE001
            print(f"  {name}: не отвечает ({str(exc)[:120]}), пробую следующую")
            continue
        text = ENV.read_text(encoding="utf-8")
        if re.search(r"(?m)^GEMINI_MODEL=.*$", text):
            text = re.sub(r"(?m)^GEMINI_MODEL=.*$", f"GEMINI_MODEL={name}", text)
        else:
            text = text.rstrip("\n") + f"\nGEMINI_MODEL={name}\n"
        ENV.write_text(text, encoding="utf-8")
        print(f"\nГотово: модель {name} работает и записана в .env.")
        print("Теперь запустите: .venv\\Scripts\\python.exe check_services.py")
        return 0

    print("Ни одна модель не ответила. Пришлите этот вывод в чат.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
