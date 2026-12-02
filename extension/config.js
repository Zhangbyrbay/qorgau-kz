// Адрес API Qorgau. Для разработки — локальная заглушка (api_stub.py).
// Перед публикацией заменить на боевой адрес, строго https.
export const API_BASE = 'http://localhost:8000';

// Как часто скачивать свежий список опасных доменов.
export const SYNC_MINUTES = 60;

// Сколько ждать ответа сервера, прежде чем остаться с локальным вердиктом.
// Сервер опрашивает внешние базы (RDAP, Safe Browsing, URLhaus) — им нужно до ~4 секунд.
export const SERVER_TIMEOUT_MS = 5000;

// Сколько хранить вердикт по домену в памяти.
export const CACHE_TTL_MS = 30 * 60 * 1000;
