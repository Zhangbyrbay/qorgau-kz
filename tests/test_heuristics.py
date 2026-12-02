import pytest

from backend.heuristics import analyze_host, extract_links, host_from_url, registrable_domain, sha256_hex
from backend.privacy import mask_personal_data


@pytest.mark.parametrize("host,level", [
    ("kaspi.kz", "official"),
    ("kgd.gov.kz", "official"),
    ("kaspi-bonus.top", "danger"),
    ("egov-kz.online", "danger"),
    # Официальный домен в начале чужого — теперь сразу «опасно» (раньше было 60 → только риск).
    ("gov.kz.evil.com", "danger"),
    ("halykbank.kz.secure-login.ru", "danger"),
    ("beeline.kz-pay.com", "danger"),
    ("kasp1-prize.kz", "danger"),   # цифра вместо буквы — намеренная подделка
    # Мировые бренды: раньше проходили как «признаков нет».
    ("m1crosoft.com", "danger"),
    ("paypa1.com", "danger"),
    ("g00gle.com", "danger"),
    ("instagrarn.com", "danger"),
    ("telegram-premium.xyz", "danger"),
    ("google-drive.com", "warn"),
    ("microsoft.com", "official"),
    ("login.microsoftonline.com", "official"),
    # Ложных тревог быть не должно.
    ("pineapple.com", "unknown"),
    ("steamboat.kz", "unknown"),
    ("modern.kz", "unknown"),
    ("haiyk.kz", "warn"),
    ("olx-dostavka.kz", "warn"),
    ("solx.kz", "unknown"),
    ("google.com", "official"),
    ("sdu.edu.kz", "unknown"),
])
def test_levels(host, level):
    assert analyze_host(host).level == level


def test_blocklist_hit():
    v = analyze_host("shop.scam-example.com", {sha256_hex("scam-example.com")})
    assert v.level == "danger" and v.score == 100


def test_ip_host():
    v = analyze_host("185.10.10.10")
    assert v.level == "warn" and any("IP" in r for r in v.reasons)


def test_host_from_url():
    assert host_from_url("WWW.Kaspi.KZ/shop") == "kaspi.kz"
    assert host_from_url("javascript:alert(1)") is None
    assert host_from_url("каспи.кз") == "xn--80aa0bdn.xn--j1aef" or host_from_url("каспи.кз").startswith("xn--")


def test_registrable_domain():
    assert registrable_domain("a.b.com.kz") == "b.com.kz"
    assert registrable_domain("login.kaspi-bonus.top") == "kaspi-bonus.top"


def test_extract_links():
    text = ("Ваша карта заблокирована! Перейдите https://kaspi-bonus.top/login, "
            "или halykbank.kz.secure-login.ru/verify. Фото.jpg и т.д. не ссылки")
    links = extract_links(text)
    assert "https://kaspi-bonus.top/login" in links
    assert "halykbank.kz.secure-login.ru/verify" in links
    assert len(links) == 2


def test_mask_personal_data():
    text = "Карта 4400 4301 2345 6789, звоните +7 701 123 45 67, ИИН 990101300123, код 4821"
    masked = mask_personal_data(text)
    for secret in ("4400 4301", "701 123", "990101300123", "4821"):
        assert secret not in masked
    assert "[номер карты]" in masked and "[телефон]" in masked and "[ИИН]" in masked and "[код]" in masked
