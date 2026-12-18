"""
CloudSec Audit — Extended Passive & Authorized Active Security Checks (Stage 3).

Strict safety rules:
- Non-destructive methods only: GET, HEAD, OPTIONS.
- Active checks run ONLY for verified domains.
- Max 25 HTTP requests per active scan, >= 200 ms pause between requests,
  5s timeout per request, max 4 KB body read via safe_get(stream=True).
- Every check is fault-tolerant: one failure never stops the remaining checks.
"""

from __future__ import annotations

import hashlib
import logging
import re
import secrets
import socket
import ssl
import time
from typing import Any

import dns.exception
import dns.resolver
import requests

from scanner import SSRFError, mask_secret, safe_get

logger = logging.getLogger("cloudsec_audit.active_checks")

MAX_ACTIVE_REQUESTS = 25
DEFAULT_DELAY_SECONDS = 0.2
CORS_TEST_ORIGIN = "https://cloudsec-audit-test.example"

OWASP_A01 = "A01:2021 Broken Access Control"
OWASP_A02 = "A02:2021 Cryptographic Failures"
OWASP_A05 = "A05:2021 Security Misconfiguration"
OWASP_A06 = "A06:2021 Vulnerable and Outdated Components"
OWASP_A07 = "A07:2021 Identification and Authentication Failures"


def _truncate(text: str, limit: int = 200) -> str:
    clean = " ".join((text or "").split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3] + "..."


def _parse_version_tuple(ver_str: str) -> tuple[int, ...]:
    return tuple(int(p) for p in ver_str.split(".") if p.isdigit())


def _mask_env_preview(body: str) -> str:
    """Return a short masked preview of .env key=value lines (never exposing raw values)."""
    masked_lines: list[str] = []
    for line in body.splitlines():
        m = re.match(r"^([A-Z][A-Z0-9_]+)=(.+)$", line.strip())
        if m:
            masked_lines.append(f"{m.group(1)}={mask_secret(m.group(2).strip())}")
        if len(masked_lines) >= 3:
            break
    return _truncate("; ".join(masked_lines), 200)


# ===========================================================================
# EXTENDED PASSIVE CHECKS (run for ALL domains)
# ===========================================================================

def check_header_quality(headers: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Audit quality of HSTS, CSP, Permissions-Policy, and version-disclosure headers."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    hsts_val = headers.get("Strict-Transport-Security")
    if hsts_val:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts_val, re.IGNORECASE)
        if m and int(m.group(1)) < 15552000:
            findings.append({
                "id": "hsts_short_max_age",
                "category": "HTTP Security Headers",
                "severity": "low",
                "owasp": OWASP_A05,
                "evidence": {
                    "request": "GET /",
                    "response": _truncate(f"Strict-Transport-Security: {hsts_val}"),
                },
                "title_uz": f"HSTS max-age muddati juda qisqa ({m.group(1)} soniya)",
                "title_en": f"HSTS max-age is too short ({m.group(1)} seconds)",
                "title_ru": f"Слишком короткий HSTS max-age ({m.group(1)} секунд)",
                "why_uz": "HSTS muddati 6 oydan (15552000 soniya) kam bo'lsa, brauzerlar HTTPS ni uzoq muddatga eslab qolmaydi.",
                "why_en": "An HSTS max-age under 6 months (15552000s) weakens long-term HTTPS downgrade protection.",
                "why_ru": "HSTS max-age меньше 6 месяцев (15552000 с) ослабляет долгосрочную защиту от понижения до HTTP.",
                "fix_uz": "HSTS `max-age` qiymatini kamida `31536000` (1 yil) qilib o'rnating.",
                "fix_en": "Increase HSTS `max-age` to at least `31536000` (1 year).",
                "fix_ru": "Увеличьте HSTS `max-age` минимум до `31536000` (1 год).",
                "fix_code": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
            })

    csp_val = headers.get("Content-Security-Policy")
    if csp_val:
        weak_tokens = []
        if "'unsafe-inline'" in csp_val:
            weak_tokens.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_val:
            weak_tokens.append("'unsafe-eval'")
        if re.search(r"(?:^|[\s;])\*(?:$|[\s;])", csp_val):
            weak_tokens.append("*")
        if weak_tokens:
            findings.append({
                "id": "csp_unsafe_directives",
                "category": "HTTP Security Headers",
                "severity": "medium",
                "owasp": OWASP_A05,
                "evidence": {
                    "request": "GET /",
                    "response": _truncate(f"Content-Security-Policy: {csp_val}"),
                },
                "title_uz": f"CSP tarkibida zaif direktivalar mavjud: {', '.join(weak_tokens)}",
                "title_en": f"CSP contains weak directives: {', '.join(weak_tokens)}",
                "title_ru": f"CSP содержит слабые директивы: {', '.join(weak_tokens)}",
                "why_uz": "`'unsafe-inline'`, `'unsafe-eval'` yoki `*` direktivalari XSS hujumlariga qarshi CSP himoyasini sezilarli zaiflashtiradi.",
                "why_en": "Using `'unsafe-inline'`, `'unsafe-eval'`, or `*` undermines CSP protection against XSS attacks.",
                "why_ru": "`'unsafe-inline'`, `'unsafe-eval'` или `*` сводят на нет защиту CSP от XSS.",
                "fix_uz": "Inline skript/stillarni alohida `.js`/`.css` fayllarga ko'chiring va CSP dan zaif direktivalarni olib tashlang.",
                "fix_en": "Move inline scripts/styles to external files and remove unsafe directives from CSP.",
                "fix_ru": "Вынесите встроенные скрипты/стили во внешние файлы и уберите небезопасные директивы из CSP.",
                "fix_code": "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self';",
            })

        if "default-src" not in csp_val.lower():
            findings.append({
                "id": "csp_missing_default_src",
                "category": "HTTP Security Headers",
                "severity": "low",
                "owasp": OWASP_A05,
                "evidence": {
                    "request": "GET /",
                    "response": _truncate(f"Content-Security-Policy: {csp_val}"),
                },
                "title_uz": "CSP sarlavhasida `default-src` direktivasi yo'q",
                "title_en": "CSP header is missing `default-src` fallback directive",
                "title_ru": "В CSP нет резервной директивы `default-src`",
                "why_uz": "`default-src` bo'lmasa, aniq ko'rsatilmagan resurs turlari cheklanmay qolishi mumkin.",
                "why_en": "Without `default-src`, unspecified fetch directives have no secure fallback restriction.",
                "why_ru": "Без `default-src` для неуказанных типов ресурсов нет безопасного ограничения по умолчанию.",
                "fix_uz": "CSP boshiga `default-src 'self';` direktivasini qo'shing.",
                "fix_en": "Add `default-src 'self';` to your Content-Security-Policy header.",
                "fix_ru": "Добавьте `default-src 'self';` в заголовок Content-Security-Policy.",
                "fix_code": "Content-Security-Policy: default-src 'self'; script-src 'self';",
            })

    # Permissions-Policy
    if not headers.get("Permissions-Policy"):
        findings.append({
            "id": "missing_permissions_policy",
            "category": "HTTP Security Headers",
            "severity": "low",
            "owasp": OWASP_A05,
            "evidence": {
                "request": "GET /",
                "response": "Permissions-Policy sarlavhasi topilmadi",
            },
            "title_uz": "Permissions-Policy sarlavhasi yetishmayapti",
            "title_en": "Missing Permissions-Policy header",
            "title_ru": "Отсутствует заголовок Permissions-Policy",
            "why_uz": "Permissions-Policy brauzer funksiyalarini (kamera, mikrofon, geolokatsiya) ruxsatsiz ishlatilishidan cheklaydi.",
            "why_en": "Permissions-Policy restricts browser features (camera, mic, geolocation) from unauthorized scripts or iframes.",
            "why_ru": "Permissions-Policy запрещает чужим скриптам и iframe доступ к функциям браузера (камера, микрофон, геолокация).",
            "fix_uz": "Keraksiz brauzer API larini o'chiruvchi `Permissions-Policy` sarlavhasini qo'shing.",
            "fix_en": "Add a `Permissions-Policy` header disabling unused browser features.",
            "fix_ru": "Добавьте заголовок `Permissions-Policy`, отключающий неиспользуемые функции браузера.",
            "fix_code": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
        })
    else:
        passed.append({
            "uz": "`Permissions-Policy` sarlavhasi sozlangan.",
            "en": "`Permissions-Policy` header is configured.",
            "ru": "Заголовок `Permissions-Policy` настроен.",
        })

    # Version disclosure (Server / X-Powered-By)
    disclosed: list[str] = []
    for hdr_name in ("Server", "X-Powered-By"):
        val = headers.get(hdr_name)
        if val and re.search(r"[A-Za-z0-9_.-]+/\d+\.\d+", val):
            disclosed.append(f"{hdr_name}: {val}")
    if disclosed:
        findings.append({
            "id": "server_version_disclosure",
            "category": "HTTP Security Headers",
            "severity": "low",
            "owasp": OWASP_A05,
            "evidence": {
                "request": "GET /",
                "response": _truncate("; ".join(disclosed)),
            },
            "title_uz": "Server yoki texnologiya versiyasi oshkor bo'lmoqda",
            "title_en": "Server or technology version disclosed in HTTP headers",
            "title_ru": "В HTTP-заголовках раскрыта версия сервера или технологии",
            "why_uz": "Aniq dastur versiyasi (`Apache/2.4.x`, `PHP/7.x` va b.) tajovuzkorlarga ma'lum CVE zaifliklarini topishni osonlashtiradi.",
            "why_en": "Exposing exact software versions helps attackers target known CVEs for that release.",
            "why_ru": "Точные версии ПО помогают атакующим подобрать известные уязвимости (CVE).",
            "fix_uz": "Nginx da `server_tokens off;`, Apache da `ServerTokens Prod`, PHP da `expose_php = Off` qilib sozlang.",
            "fix_en": "Hide version banners (`server_tokens off;` in Nginx, `ServerTokens Prod` in Apache).",
            "fix_ru": "Скройте версии (`server_tokens off;` в Nginx, `ServerTokens Prod` в Apache).",
            "fix_code": "# Nginx:\nserver_tokens off;\n\n# Apache:\nServerTokens Prod\nServerSignature Off",
        })

    return findings, passed


def check_cookie_flags(response: requests.Response) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check Set-Cookie headers for Secure, HttpOnly, and SameSite flags (never logs cookie values)."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    raw_cookies: list[str] = []
    if hasattr(response, "raw") and getattr(response.raw, "headers", None) is not None:
        getlist = getattr(response.raw.headers, "getlist", None)
        if callable(getlist):
            raw_cookies = list(getlist("Set-Cookie"))
    if not raw_cookies and response.headers.get("Set-Cookie"):
        raw_cookies = [response.headers["Set-Cookie"]]

    if not raw_cookies:
        return findings, passed

    weak_cookies: list[str] = []
    for cookie_hdr in raw_cookies:
        parts = [p.strip() for p in cookie_hdr.split(";") if p.strip()]
        if not parts:
            continue
        name = parts[0].split("=", 1)[0].strip() or "unknown"
        attrs_lower = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing = [
            flag for flag in ("secure", "httponly", "samesite")
            if flag not in attrs_lower
        ]
        if missing:
            weak_cookies.append(f"{name} (yo'q: {', '.join(missing)})")

    if weak_cookies:
        findings.append({
            "id": "insecure_cookie_flags",
            "category": "Cookie Xavfsizligi",
            "severity": "medium",
            "owasp": OWASP_A07,
            "evidence": {
                "request": "GET /",
                "response": _truncate("Set-Cookie: " + "; ".join(weak_cookies)),
            },
            "title_uz": f"Cookie xavfsizlik bayroqlari yetishmayapti ({len(weak_cookies)} ta cookie)",
            "title_en": f"Missing security flags on cookies ({len(weak_cookies)} cookie(s))",
            "title_ru": f"У cookie нет флагов безопасности (cookie: {len(weak_cookies)})",
            "why_uz": "`Secure`, `HttpOnly` yoki `SameSite` bayroqlari bo'lmagan cookie lar XSS, CSRF yoki shifrlanmagan tarmoq orqali o'g'irlanishi mumkin.",
            "why_en": "Cookies without `Secure`, `HttpOnly`, or `SameSite` are exposed to interception, XSS theft, or CSRF.",
            "why_ru": "Cookie без `Secure`, `HttpOnly` или `SameSite` можно перехватить, украсть через XSS или использовать для CSRF.",
            "fix_uz": "Barcha sessiya cookie lariga `Secure; HttpOnly; SameSite=Lax` (yoki `Strict`) atributlarini qo'shing.",
            "fix_en": "Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on all sensitive cookies.",
            "fix_ru": "Установите `Secure; HttpOnly; SameSite=Lax` (или `Strict`) для всех важных cookie.",
            "fix_code": "# FastAPI / Starlette misoli:\nresponse.set_cookie('session_id', value, secure=True, httponly=True, samesite='lax')",
        })
    else:
        passed.append({
            "uz": "Barcha Set-Cookie sarlavhalarida Secure, HttpOnly va SameSite bayroqlari mavjud.",
            "en": "All Set-Cookie headers include Secure, HttpOnly, and SameSite flags.",
            "ru": "Все заголовки Set-Cookie содержат флаги Secure, HttpOnly и SameSite.",
        })

    return findings, passed


def check_dns_caa_and_dnssec(domain: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check DNS CAA and DNSSEC (DNSKEY) records."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 5.0

    # CAA record
    caa_found = False
    try:
        answers = resolver.resolve(domain, "CAA")
        if len(answers) > 0:
            caa_found = True
    except dns.exception.DNSException:
        pass

    if not caa_found:
        findings.append({
            "id": "dns_missing_caa",
            "category": "DNS / Email",
            "severity": "low",
            "owasp": OWASP_A02,
            "evidence": {
                "request": f"DNS CAA {domain}",
                "response": "CAA yozuvi topilmadi",
            },
            "title_uz": "DNS CAA yozuvi topilmadi",
            "title_en": "Missing DNS CAA record",
            "title_ru": "Отсутствует DNS-запись CAA",
            "why_uz": "CAA yozuvi qaysi sertifikat markazlari (CA) sizning domeningiz uchun SSL sertifikat berishga haqli ekanini cheklaydi.",
            "why_en": "CAA records restrict which Certificate Authorities (CAs) are allowed to issue SSL certificates for your domain.",
            "why_ru": "Запись CAA ограничивает, какие центры сертификации (CA) могут выпускать SSL-сертификаты для домена.",
            "fix_uz": "DNS panelida (masalan AWS Route 53) ruxsat etilgan CA uchun CAA yozuvini qo'shing.",
            "fix_en": "Add a DNS CAA record specifying your trusted Certificate Authority.",
            "fix_ru": "Добавьте DNS-запись CAA с вашим доверенным центром сертификации.",
            "fix_code": f'{domain}.  IN  CAA  0 issue "letsencrypt.org"',
        })
    else:
        passed.append({
            "uz": "DNS CAA yozuvi sozlangan.",
            "en": "DNS CAA record is configured.",
            "ru": "DNS-запись CAA настроена.",
        })

    # DNSSEC (DNSKEY)
    dnssec_found = False
    try:
        answers = resolver.resolve(domain, "DNSKEY")
        if len(answers) > 0:
            dnssec_found = True
    except dns.exception.DNSException:
        pass

    if not dnssec_found:
        findings.append({
            "id": "dns_no_dnssec",
            "category": "DNS / Email",
            "severity": "info",
            "owasp": OWASP_A02,
            "evidence": {
                "request": f"DNS DNSKEY {domain}",
                "response": "DNSKEY topilmadi (DNSSEC yoqilmagan)",
            },
            "title_uz": "DNSSEC (DNSKEY) yoqilmagan",
            "title_en": "DNSSEC (DNSKEY) is not enabled",
            "title_ru": "DNSSEC (DNSKEY) не включён",
            "why_uz": "DNSSEC DNS javoblarini kriptografik imzolab, DNS spoofing/cache poisoning hujumlarining oldini oladi.",
            "why_en": "DNSSEC cryptographically signs DNS records to prevent DNS spoofing and cache poisoning.",
            "why_ru": "DNSSEC подписывает DNS-записи и защищает от подмены DNS и отравления кэша.",
            "fix_uz": "Domen registratori va DNS provayderingizda (Route 53 / Cloudflare) DNSSEC ni yoqing.",
            "fix_en": "Enable DNSSEC in your DNS provider and add the DS record at your registrar.",
            "fix_ru": "Включите DNSSEC у DNS-провайдера и добавьте DS-запись у регистратора.",
            "fix_code": "# AWS Route 53 -> Hosted Zone -> DNSSEC signing -> Enable DNSSEC signing",
        })
    else:
        passed.append({
            "uz": "DNSSEC (DNSKEY) faol.",
            "en": "DNSSEC (DNSKEY) is enabled.",
            "ru": "DNSSEC (DNSKEY) включён.",
        })

    return findings, passed


def check_security_txt(domain: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check presence of /.well-known/security.txt (RFC 9116)."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []
    try:
        resp = safe_get(f"https://{domain}/.well-known/security.txt", timeout=5.0, max_bytes=4096)
        if resp.status_code == 200 and resp.text.strip():
            passed.append({
                "uz": "`/.well-known/security.txt` mavjud.",
                "en": "`/.well-known/security.txt` is present.",
                "ru": "Файл `/.well-known/security.txt` присутствует.",
            })
            return findings, passed
        status_note = f"HTTP {resp.status_code}"
    except Exception:
        status_note = "Ulanib bo'lmadi / Topilmadi"

    findings.append({
        "id": "missing_security_txt",
        "category": "Xavfsizlik Siyosati",
        "severity": "info",
        "owasp": OWASP_A05,
        "evidence": {
            "request": "GET /.well-known/security.txt",
            "response": status_note,
        },
        "title_uz": "`/.well-known/security.txt` fayli topilmadi",
        "title_en": "Missing `/.well-known/security.txt` file",
        "title_ru": "Отсутствует файл `/.well-known/security.txt`",
        "why_uz": "RFC 9116 standarti bo'yicha `security.txt` xavfsizlik tadqiqotchilariga topilgan zaifliklarni qaysi manzilga xabar berishni ko'rsatadi.",
        "why_en": "RFC 9116 `security.txt` helps security researchers responsibly report vulnerabilities to your team.",
        "why_ru": "Файл `security.txt` (RFC 9116) помогает исследователям ответственно сообщать вам об уязвимостях.",
        "fix_uz": "`/.well-known/security.txt` faylini yarating va aloqa emailini kiriting.",
        "fix_en": "Publish `/.well-known/security.txt` with your security contact and expiry date.",
        "fix_ru": "Опубликуйте `/.well-known/security.txt` с контактом по безопасности и сроком действия.",
        "fix_code": "Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:00.000Z",
    })
    return findings, passed


def check_html_passive(url_checked: str | None, html_body: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check HTML body (capped at 4 KB) for mixed content and outdated JS libraries."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []
    if not html_body:
        return findings, passed

    # 1. Mixed Content on HTTPS pages
    if url_checked and url_checked.startswith("https://"):
        mixed_matches = re.findall(r"""src\s*=\s*["'](http://[^"']+)["']""", html_body, re.IGNORECASE)
        if mixed_matches:
            findings.append({
                "id": "mixed_content_http_src",
                "category": "Kontent Xavfsizligi",
                "severity": "medium",
                "owasp": OWASP_A02,
                "evidence": {
                    "request": "GET /",
                    "response": _truncate(f"Mixed content src: {', '.join(mixed_matches[:3])}"),
                },
                "title_uz": f"HTTPS sahifada shifrlanmagan HTTP resurs (Mixed Content) topildi ({len(mixed_matches)} ta)",
                "title_en": f"Mixed content (`src=\"http://...\"`) detected on HTTPS page ({len(mixed_matches)})",
                "title_ru": f"Смешанный контент (`src=\"http://...\"`) на HTTPS-странице ({len(mixed_matches)})",
                "why_uz": "HTTPS sahifa ichidan `http://` skript yoki media yuklanishi MITM hujumlariga va brauzer bloklashiga olib keladi.",
                "why_en": "Loading `http://` resources inside an HTTPS page exposes users to MITM tampering and browser blocks.",
                "why_ru": "Загрузка `http://` ресурсов на HTTPS-странице открывает подмену (MITM) и блокировку браузером.",
                "fix_uz": "HTML dagi barcha `http://` `src` havolalarini `https://` ga o'zgartiring.",
                "fix_en": "Change all `http://` asset URLs in HTML to `https://`.",
                "fix_ru": "Замените все `http://` адреса ресурсов в HTML на `https://`.",
                "fix_code": f'<!-- O\'zgartiring: -->\n<script src="{mixed_matches[0].replace("http://", "https://", 1)}"></script>',
            })

    # 2. Outdated JS libraries (jQuery < 3.5.0, Bootstrap < 4.3.1, AngularJS < 1.8.0)
    js_checks = [
        (
            "jquery",
            re.compile(r"jquery(?:[-./]min)?[-./](\d+\.\d+\.\d+)", re.IGNORECASE),
            (3, 5, 0),
            "CVE-2020-11022, CVE-2020-11023",
            "jQuery",
            "3.7.1+",
        ),
        (
            "bootstrap",
            re.compile(r"bootstrap(?:[-./]bundle|[-./]min)?[-./](\d+\.\d+\.\d+)", re.IGNORECASE),
            (4, 3, 1),
            "CVE-2019-8331",
            "Bootstrap",
            "5.3.x (yoki >= 4.3.1)",
        ),
        (
            "angular",
            re.compile(r"angular(?:[-./]min)?[-./](1\.\d+\.\d+)", re.IGNORECASE),
            (1, 8, 0),
            "CVE-2019-10768 / EOL XSS",
            "AngularJS",
            "Zamonaviy Angular / >= 1.8.3",
        ),
    ]

    for lib_id, pattern, min_ver, cve_ref, display_name, recommended in js_checks:
        match = pattern.search(html_body)
        if not match:
            continue
        ver_str = match.group(1)
        if _parse_version_tuple(ver_str) < min_ver:
            findings.append({
                "id": f"outdated_js_{lib_id}",
                "category": "Eskirgan Komponentlar",
                "severity": "medium",
                "owasp": OWASP_A06,
                "evidence": {
                    "request": "GET /",
                    "response": _truncate(f"{display_name} {ver_str} aniqlandi: {match.group(0)}"),
                },
                "title_uz": f"Eskirgan {display_name} kutubxonasi aniqlandi (v{ver_str})",
                "title_en": f"Outdated {display_name} library detected (v{ver_str})",
                "title_ru": f"Обнаружена устаревшая библиотека {display_name} (v{ver_str})",
                "why_uz": f"{display_name} v{ver_str} versiyasida ma'lum XSS zaifliklari mavjud ({cve_ref}).",
                "why_en": f"{display_name} v{ver_str} is affected by known XSS vulnerabilities ({cve_ref}).",
                "why_ru": f"{display_name} v{ver_str} содержит известные XSS-уязвимости ({cve_ref}).",
                "fix_uz": f"{display_name} kutubxonasini {recommended} versiyasiga yangilang.",
                "fix_en": f"Upgrade {display_name} to {recommended}.",
                "fix_ru": f"Обновите {display_name} до {recommended}.",
                "fix_code": f"# {display_name} ni yangilang -> {recommended}",
            })

    return findings, passed


def run_extra_passive_checks(
    domain: str,
    response: requests.Response | None,
    url_checked: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Run all Stage-3 passive checks safely; each sub-check is fault-isolated."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    if response is not None:
        for fn, args in [
            (check_header_quality, (dict(response.headers),)),
            (check_cookie_flags, (response,)),
            (check_html_passive, (url_checked, response.text or "")),
        ]:
            try:
                f_list, p_list = fn(*args)
                findings.extend(f_list)
                passed.extend(p_list)
            except Exception:
                logger.exception("Passive check %s failed for %s", fn.__name__, domain)

    for fn in (check_dns_caa_and_dnssec, check_security_txt):
        try:
            f_list, p_list = fn(domain)
            findings.extend(f_list)
            passed.extend(p_list)
        except Exception:
            logger.exception("Passive check %s failed for %s", fn.__name__, domain)

    return findings, passed


# ===========================================================================
# AUTHORIZED ACTIVE CHECKS (verified domains ONLY)
# ===========================================================================

class ActiveRequestBudget:
    """Enforces <= 25 HTTP requests and >= 200ms pacing between active requests."""

    def __init__(self, max_requests: int = MAX_ACTIVE_REQUESTS, delay: float = DEFAULT_DELAY_SECONDS):
        self.max_requests = max_requests
        self.delay = delay
        self.used = 0

    def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
    ) -> requests.Response | None:
        if self.used >= self.max_requests:
            logger.warning("Active request budget (%d) reached; skipping %s", self.max_requests, url)
            return None
        if self.used > 0 and self.delay > 0:
            time.sleep(self.delay)
        self.used += 1
        try:
            return safe_get(url, method=method, headers=headers, timeout=5.0, max_bytes=4096)
        except (requests.RequestException, SSRFError, ValueError):
            return None


def fetch_soft404_baseline(domain: str, budget: ActiveRequestBudget) -> dict[str, Any] | None:
    """Request a guaranteed non-existent path to fingerprint soft-404 responses."""
    random_path = f"/cloudsec-{secrets.token_hex(6)}.txt"
    resp = budget.request(f"https://{domain}{random_path}", method="GET")
    if resp is None:
        return None
    body_bytes = resp.content or b""
    return {
        "path": random_path,
        "status_code": resp.status_code,
        "length": len(body_bytes),
        "sha256": hashlib.sha256(body_bytes).hexdigest(),
    }


def is_soft_404(resp: requests.Response, baseline: dict[str, Any] | None) -> bool:
    """Return True if a response closely matches the soft-404 baseline."""
    if baseline is None:
        return False
    if resp.status_code != baseline["status_code"]:
        return False
    body_bytes = resp.content or b""
    if hashlib.sha256(body_bytes).hexdigest() == baseline["sha256"]:
        return True
    base_len = baseline["length"]
    curr_len = len(body_bytes)
    if base_len > 0 and abs(curr_len - base_len) <= max(64, int(base_len * 0.1)):
        return True
    return False


def check_exposed_files(
    domain: str,
    budget: ActiveRequestBudget,
    baseline: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check a strict allowlist of sensitive files with content-signature confirmation."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    # 1. GET signature-verified files
    get_targets = [
        ("/.git/HEAD", "high", OWASP_A01, "git_head"),
        ("/.git/config", "high", OWASP_A01, "git_config"),
        ("/.env", "high", OWASP_A02, "env_file"),
        ("/.DS_Store", "medium", OWASP_A05, "ds_store"),
        ("/config.php.bak", "medium", OWASP_A05, "config_bak"),
        ("/wp-config.php.bak", "medium", OWASP_A05, "wp_config_bak"),
        ("/phpinfo.php", "medium", OWASP_A05, "phpinfo"),
        ("/server-status", "medium", OWASP_A05, "server_status"),
    ]

    for path, severity, owasp, fid in get_targets:
        resp = budget.request(f"https://{domain}{path}", method="GET")
        if resp is None or resp.status_code != 200 or is_soft_404(resp, baseline):
            continue

        body = resp.text or ""
        confirmed = False
        evidence_body = f"HTTP 200 | len={len(resp.content)}"

        if path == "/.git/HEAD" and body.lstrip().startswith("ref: refs/"):
            confirmed = True
            evidence_body = _truncate(f"HTTP 200 | {body}")
        elif path == "/.git/config" and "[core]" in body:
            confirmed = True
            evidence_body = _truncate(f"HTTP 200 | {body}")
        elif path == "/.env":
            env_lines = re.findall(r"^[A-Z][A-Z0-9_]+=", body, re.MULTILINE)
            if len(env_lines) >= 2:
                confirmed = True
                evidence_body = f"HTTP 200 | {_mask_env_preview(body)}"
        elif path == "/phpinfo.php" and ("phpinfo()" in body or "PHP Version" in body):
            confirmed = True
            evidence_body = "HTTP 200 | PHP Version / phpinfo() aniqlandi"
        elif path == "/server-status" and "Apache Server Status" in body:
            confirmed = True
            evidence_body = "HTTP 200 | Apache Server Status aniqlandi"
        elif path in {"/.DS_Store", "/config.php.bak", "/wp-config.php.bak"} and len(resp.content) > 0:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" not in ctype:
                confirmed = True
                evidence_body = _truncate(f"HTTP 200 | Content-Type: {ctype or 'unknown'} | len={len(resp.content)}")

        if confirmed:
            findings.append({
                "id": f"active_exposed_{fid}",
                "category": "Ochiq Maxfiy Fayllar",
                "severity": severity,
                "owasp": owasp,
                "evidence": {"request": f"GET {path}", "response": evidence_body},
                "title_uz": f"Ochiq qolgan maxfiy fayl aniqlandi: `{path}`",
                "title_en": f"Exposed sensitive file detected: `{path}`",
                "title_ru": f"Обнаружен открытый конфиденциальный файл: `{path}`",
                "why_uz": f"`{path}` faylining internetdan ochiq bo'lishi manba kodi, parollar yoki ichki konfiguratsiya sizib chiqishiga olib keladi.",
                "why_en": f"Public exposure of `{path}` can leak source code, credentials, or internal server configuration.",
                "why_ru": f"Открытый доступ к `{path}` может раскрыть исходный код, пароли или конфигурацию сервера.",
                "fix_uz": f"`{path}` faylini veb-ildizdan (webroot) olib tashlang va Nginx/Apache da yashirin/zaxira fayllarga kirishni bloklang.",
                "fix_en": f"Remove `{path}` from the webroot and deny access to dotfiles/backups in your web server.",
                "fix_ru": f"Удалите `{path}` из корня сайта и запретите доступ к скрытым файлам и бэкапам на веб-сервере.",
                "fix_code": "# Nginx:\nlocation ~ /\\.(git|env|DS_Store) { deny all; return 404; }\nlocation ~* \\.(bak|sql|zip)$ { deny all; return 404; }",
            })

    # 2. HEAD-only archive/database backup files
    for path, fid in [("/backup.zip", "backup_zip"), ("/backup.sql", "backup_sql"), ("/db.sql", "db_sql")]:
        resp = budget.request(f"https://{domain}{path}", method="HEAD")
        if resp is None or resp.status_code != 200 or is_soft_404(resp, baseline):
            continue
        ctype = (resp.headers.get("Content-Type") or "").lower()
        clen = int(resp.headers.get("Content-Length") or 0)
        if "text/html" not in ctype and clen > 0:
            findings.append({
                "id": f"active_exposed_{fid}",
                "category": "Ochiq Maxfiy Fayllar",
                "severity": "medium",
                "owasp": OWASP_A05,
                "evidence": {
                    "request": f"HEAD {path}",
                    "response": _truncate(f"HTTP 200 | Content-Type: {ctype or 'unknown'} | Content-Length: {clen}"),
                },
                "title_uz": f"Ochiq zaxira/bazaviy fayl aniqlandi: `{path}`",
                "title_en": f"Exposed backup/database file detected: `{path}`",
                "title_ru": f"Обнаружен открытый файл бэкапа/базы данных: `{path}`",
                "why_uz": f"`{path}` kabi arxiv yoki SQL fayllar butun ma'lumotlar bazasi va maxfiy ma'lumotlarni oshkor qilishi mumkin.",
                "why_en": f"Publicly downloadable `{path}` files may expose full database dumps or application source.",
                "why_ru": f"Публично доступный `{path}` может раскрыть полный дамп базы данных или исходники приложения.",
                "fix_uz": "Zaxira fayllarni veb-serverdan o'chiring va faqat xavfsiz xotirada (masalan, maxfiy AWS S3 bucket) saqlang.",
                "fix_en": "Remove backup files from public web directories and store them in private storage (e.g., private S3).",
                "fix_ru": "Уберите бэкапы из публичных папок и храните их в приватном хранилище (например, приватный S3).",
                "fix_code": "# Nginx:\nlocation ~* \\.(zip|sql|bak)$ { deny all; return 404; }",
            })

    if not findings:
        passed.append({
            "uz": "Ochiq `.git`, `.env`, `phpinfo.php`, `server-status` va zaxira fayllar topilmadi.",
            "en": "No exposed `.git`, `.env`, `phpinfo.php`, `server-status`, or backup files detected.",
            "ru": "Открытых файлов `.git`, `.env`, `phpinfo.php`, `server-status` или бэкапов не обнаружено.",
        })
    return findings, passed


def check_directory_listing(
    domain: str,
    budget: ActiveRequestBudget,
    baseline: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check /images/, /uploads/, /assets/, /static/ for open directory listing."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    for path in ("/images/", "/uploads/", "/assets/", "/static/"):
        resp = budget.request(f"https://{domain}{path}", method="GET")
        if resp is None or resp.status_code != 200 or is_soft_404(resp, baseline):
            continue
        if "Index of /" in (resp.text or ""):
            findings.append({
                "id": f"active_dir_listing_{path.strip('/')}",
                "category": "Katalog Xavfsizligi",
                "severity": "medium",
                "owasp": OWASP_A05,
                "evidence": {
                    "request": f"GET {path}",
                    "response": "HTTP 200 | 'Index of /' sarlavhasi aniqlandi",
                },
                "title_uz": f"Katalog ro'yxati ochiq (Directory Listing): `{path}`",
                "title_en": f"Directory listing enabled on `{path}`",
                "title_ru": f"Включён листинг каталога `{path}`",
                "why_uz": "Katalog ro'yxati ochiq bo'lsa, tashrif buyuruvchilar ichidagi barcha fayllar ro'yxatini ko'rishi va yuklab olishi mumkin.",
                "why_en": "Open directory listings expose internal filenames and assets to unauthorized enumeration.",
                "why_ru": "Открытый листинг каталога раскрывает внутренние имена файлов для перебора.",
                "fix_uz": "Nginx da `autoindex off;`, Apache da `Options -Indexes` qilib katalog ro'yxatini o'chiring.",
                "fix_en": "Disable directory indexing (`autoindex off;` in Nginx or `Options -Indexes` in Apache).",
                "fix_ru": "Отключите индексацию каталогов (`autoindex off;` в Nginx или `Options -Indexes` в Apache).",
                "fix_code": "# Nginx:\nautoindex off;\n\n# Apache (.htaccess):\nOptions -Indexes",
            })

    if not findings:
        passed.append({
            "uz": "Tekshirilgan kataloglarda (`/images/`, `/uploads/`, `/assets/`, `/static/`) ochiq Directory Listing topilmadi.",
            "en": "No open directory listing found on `/images/`, `/uploads/`, `/assets/`, or `/static/`.",
            "ru": "Открытого листинга каталогов в `/images/`, `/uploads/`, `/assets/` или `/static/` не найдено.",
        })
    return findings, passed


def check_cors(domain: str, budget: ActiveRequestBudget) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check CORS policy using an untrusted test Origin header."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    resp = budget.request(f"https://{domain}/", method="GET", headers={"Origin": CORS_TEST_ORIGIN})
    if resp is None:
        return findings, passed

    acao = (resp.headers.get("Access-Control-Allow-Origin") or "").strip()
    acac = (resp.headers.get("Access-Control-Allow-Credentials") or "").strip().lower()
    ev_resp = _truncate(f"HTTP {resp.status_code} | ACAO: {acao or 'none'} | ACAC: {acac or 'none'}")

    if acao == CORS_TEST_ORIGIN and acac == "true":
        findings.append({
            "id": "active_cors_reflected_credentials",
            "category": "CORS Siyosati",
            "severity": "high",
            "owasp": OWASP_A01,
            "evidence": {"request": f"GET / (Origin: {CORS_TEST_ORIGIN})", "response": ev_resp},
            "title_uz": "Xavfli CORS: begona Origin aks ettirilmoqda va Credentials ruxsat etilgan",
            "title_en": "Dangerous CORS: arbitrary Origin reflected with Allow-Credentials=true",
            "title_ru": "Опасный CORS: отражается любой Origin при Allow-Credentials=true",
            "why_uz": "Har qanday tashqi sayt foydalanuvchi cookie/sessiyasi bilan API ga murojaat qilib shaxsiy ma'lumotlarni o'g'irlashi mumkin.",
            "why_en": "Any malicious website can make authenticated cross-origin requests and read sensitive user data.",
            "why_ru": "Любой вредоносный сайт может делать запросы от имени пользователя и читать его данные.",
            "fix_uz": "CORS da faqat ishonchli domenlarning aniq oq ro'yxatini (allowlist) belgilang.",
            "fix_en": "Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted origins.",
            "fix_ru": "Ограничьте `Access-Control-Allow-Origin` явным списком доверенных источников.",
            "fix_code": '# FastAPI CORSMiddleware:\nallow_origins=["https://sizning-domeningiz.uz"],\nallow_credentials=True',
        })
    elif acao == "*" and acac == "true":
        findings.append({
            "id": "active_cors_wildcard_credentials",
            "category": "CORS Siyosati",
            "severity": "high",
            "owasp": OWASP_A01,
            "evidence": {"request": f"GET / (Origin: {CORS_TEST_ORIGIN})", "response": ev_resp},
            "title_uz": "Xavfli CORS: `*` va `Access-Control-Allow-Credentials: true` birga ishlatilgan",
            "title_en": "Dangerous CORS: wildcard `*` combined with `Allow-Credentials: true`",
            "title_ru": "Опасный CORS: `*` вместе с `Allow-Credentials: true`",
            "why_uz": "Wildcard origin va credentials birgalikda noto'g'ri va xavfli konfiguratsiya hisoblanadi.",
            "why_en": "Combining wildcard origin with credentials indicates a misconfigured cross-origin trust policy.",
            "why_ru": "Сочетание любого источника с учётными данными означает неверную политику доверия.",
            "fix_uz": "Wildcard `*` o'rniga aniq ishonchli origin larni ko'rsating.",
            "fix_en": "Replace `*` with explicit trusted origins when credentials are enabled.",
            "fix_ru": "Замените `*` явными доверенными источниками, если включены учётные данные.",
            "fix_code": 'allow_origins=["https://sizning-domeningiz.uz"]',
        })
    elif acao == CORS_TEST_ORIGIN:
        findings.append({
            "id": "active_cors_reflected_origin",
            "category": "CORS Siyosati",
            "severity": "medium",
            "owasp": OWASP_A01,
            "evidence": {"request": f"GET / (Origin: {CORS_TEST_ORIGIN})", "response": ev_resp},
            "title_uz": "CORS begona Origin ni avtomatik aks ettirmoqda",
            "title_en": "CORS reflects arbitrary untrusted Origin",
            "title_ru": "CORS отражает любой недоверенный Origin",
            "why_uz": "Begona origin larni tekshirmasdan aks ettirish ma'lumotlar sizib chiqishi xavfini oshiradi.",
            "why_en": "Reflecting arbitrary origins without validation weakens cross-origin isolation.",
            "why_ru": "Отражение любых источников без проверки ослабляет изоляцию между сайтами.",
            "fix_uz": "Origin sarlavhasini faqat ruxsat etilgan domenlar ro'yxati bilan solishtiring.",
            "fix_en": "Validate the `Origin` header against an explicit allowlist.",
            "fix_ru": "Проверяйте заголовок `Origin` по явному списку разрешённых.",
            "fix_code": 'allow_origins=["https://sizning-domeningiz.uz"]',
        })
    else:
        passed.append({
            "uz": "CORS siyosati begona Origin ni aks ettirmayapti.",
            "en": "CORS policy does not reflect untrusted origins.",
            "ru": "Политика CORS не отражает недоверенные источники.",
        })

    return findings, passed


def check_http_methods(domain: str, budget: ActiveRequestBudget) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Send OPTIONS / (never TRACE/PUT/DELETE) and inspect Allow header."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    resp = budget.request(f"https://{domain}/", method="OPTIONS")
    if resp is None:
        return findings, passed

    allow_hdr = resp.headers.get("Allow") or resp.headers.get("Access-Control-Allow-Methods") or ""
    methods = {m.strip().upper() for m in allow_hdr.split(",") if m.strip()}
    risky = sorted(methods.intersection({"TRACE", "PUT", "DELETE"}))

    if risky:
        findings.append({
            "id": "active_risky_http_methods",
            "category": "HTTP Metodlari",
            "severity": "medium",
            "owasp": OWASP_A05,
            "evidence": {
                "request": "OPTIONS /",
                "response": _truncate(f"HTTP {resp.status_code} | Allow: {allow_hdr}"),
            },
            "title_uz": f"Xavfli HTTP metodlari ruxsat etilgan: {', '.join(risky)}",
            "title_en": f"Risky HTTP methods advertised in Allow header: {', '.join(risky)}",
            "title_ru": f"В заголовке Allow указаны рискованные HTTP-методы: {', '.join(risky)}",
            "why_uz": "`TRACE`, `PUT` yoki `DELETE` metodlari ochiq bo'lsa, ruxsatsiz fayl o'zgartirish yoki Cross-Site Tracing xavfi yuzaga kelishi mumkin.",
            "why_en": "Exposing `TRACE`, `PUT`, or `DELETE` on public endpoints increases risk of unauthorized modification or XST.",
            "why_ru": "Открытые `TRACE`, `PUT` или `DELETE` повышают риск несанкционированных изменений или XST.",
            "fix_uz": "Veb-serverda keraksiz HTTP metodlarini o'chiring (faqat `GET`, `HEAD`, `POST` qoldiring).",
            "fix_en": "Disable unnecessary HTTP methods in your web server configuration.",
            "fix_ru": "Отключите ненужные HTTP-методы в конфигурации веб-сервера.",
            "fix_code": "# Nginx:\nif ($request_method !~ ^(GET|HEAD|POST)$) { return 405; }",
        })
    else:
        passed.append({
            "uz": "OPTIONS tekshiruvida xavfli HTTP metodlari (`TRACE`, `PUT`, `DELETE`) aniqlanmadi.",
            "en": "No risky HTTP methods (`TRACE`, `PUT`, `DELETE`) advertised via OPTIONS.",
            "ru": "Рискованные HTTP-методы (`TRACE`, `PUT`, `DELETE`) через OPTIONS не объявлены.",
        })

    return findings, passed


def check_legacy_tls(domain: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Check if server still accepts deprecated TLS <= 1.1 connections."""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    except (AttributeError, ValueError, ssl.SSLError):
        findings.append({
            "id": "active_legacy_tls_untestable",
            "category": "SSL/TLS",
            "severity": "info",
            "owasp": OWASP_A02,
            "evidence": {
                "request": f"TLS <= 1.1 handshake {domain}:443",
                "response": "Mahalliy OpenSSL TLS 1.1 ni qo'llamaydi — tekshirib bo'lmadi",
            },
            "title_uz": "Eski TLS (1.0/1.1) tekshiruvini bajarib bo'lmadi",
            "title_en": "Legacy TLS (1.0/1.1) check could not be performed",
            "title_ru": "Проверку устаревшего TLS (1.0/1.1) выполнить не удалось",
            "why_uz": "Server muhitidagi OpenSSL siyosati TLS 1.1 ulanishni yaratishga ruxsat bermadi.",
            "why_en": "The local OpenSSL security level disables TLS 1.1 client handshakes.",
            "why_ru": "Локальный уровень безопасности OpenSSL запрещает клиентское подключение по TLS 1.1.",
            "fix_uz": "TLS konfiguratsiyangizni SSL Labs orqali ham qo'shimcha tekshirib ko'ring.",
            "fix_en": "Verify TLS protocol support externally (e.g., SSL Labs) if required.",
            "fix_ru": "При необходимости проверьте поддержку протоколов внешним сервисом (например, SSL Labs).",
            "fix_code": "# Nginx (faqat zamonaviy TLS):\nssl_protocols TLSv1.2 TLSv1.3;",
        })
        return findings, passed

    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                negotiated = ssock.version() or "TLSv1.0/1.1"
                findings.append({
                    "id": "active_legacy_tls_enabled",
                    "category": "SSL/TLS",
                    "severity": "medium",
                    "owasp": OWASP_A02,
                    "evidence": {
                        "request": f"TLS <= 1.1 handshake {domain}:443",
                        "response": f"Ulanish muvaffaqiyatli o'tdi: {negotiated}",
                    },
                    "title_uz": f"Eskirgan TLS protokoli qo'llab-quvvatlanmoqda ({negotiated})",
                    "title_en": f"Deprecated legacy TLS protocol accepted ({negotiated})",
                    "title_ru": f"Сервер принимает устаревший протокол TLS ({negotiated})",
                    "why_uz": "TLS 1.0 va 1.1 protokollarida ma'lum kriptografik zaifliklar (BEAST, POODLE) mavjud va ular eskirgan deb topilgan.",
                    "why_en": "TLS 1.0 and 1.1 are deprecated due to cryptographic weaknesses and fail modern compliance standards.",
                    "why_ru": "TLS 1.0 и 1.1 устарели из-за криптографических слабостей и не соответствуют современным стандартам.",
                    "fix_uz": "Veb-serverda faqat `TLSv1.2` va `TLSv1.3` protokollarini qoldiring.",
                    "fix_en": "Disable TLS 1.0/1.1 and allow only `TLSv1.2` and `TLSv1.3`.",
                    "fix_ru": "Отключите TLS 1.0/1.1 и оставьте только `TLSv1.2` и `TLSv1.3`.",
                    "fix_code": "# Nginx:\nssl_protocols TLSv1.2 TLSv1.3;",
                })
    except ssl.SSLError as exc:
        err_msg = str(exc).lower()
        if "no protocols available" in err_msg or "unsupported protocol" in err_msg or "wrong version" not in err_msg and "alert" not in err_msg and "handshake" not in err_msg:
            findings.append({
                "id": "active_legacy_tls_untestable",
                "category": "SSL/TLS",
                "severity": "info",
                "owasp": OWASP_A02,
                "evidence": {
                    "request": f"TLS <= 1.1 handshake {domain}:443",
                    "response": "Mahalliy OpenSSL cheklovi sababli tekshirib bo'lmadi",
                },
                "title_uz": "Eski TLS (1.0/1.1) tekshiruvini bajarib bo'lmadi",
                "title_en": "Legacy TLS (1.0/1.1) check could not be performed",
                "title_ru": "Проверку устаревшего TLS (1.0/1.1) выполнить не удалось",
                "why_uz": "Mahalliy OpenSSL kutubxonasi TLS 1.1 ulanishni qo'llamaydi.",
                "why_en": "Local OpenSSL configuration does not permit TLS 1.1 client handshakes.",
                "why_ru": "Локальная конфигурация OpenSSL не позволяет подключение по TLS 1.1.",
                "fix_uz": "Serverda faqat `TLSv1.2` va `TLSv1.3` yoqilganligiga ishonch hosil qiling.",
                "fix_en": "Ensure your server restricts TLS to `TLSv1.2` and `TLSv1.3`.",
                "fix_ru": "Убедитесь, что сервер разрешает только `TLSv1.2` и `TLSv1.3`.",
                "fix_code": "ssl_protocols TLSv1.2 TLSv1.3;",
            })
        else:
            passed.append({
                "uz": "Server eskirgan TLS 1.0 / 1.1 protokollarini rad etmoqda.",
                "en": "Server properly rejects deprecated TLS 1.0 / 1.1 protocols.",
                "ru": "Сервер корректно отклоняет устаревшие протоколы TLS 1.0 / 1.1.",
            })
    except OSError:
        pass

    return findings, passed


def run_active_checks(
    domain: str,
    *,
    delay: float = DEFAULT_DELAY_SECONDS,
) -> dict[str, Any]:
    """Run all authorized active checks within strict request/time/body budgets."""
    budget = ActiveRequestBudget(max_requests=MAX_ACTIVE_REQUESTS, delay=delay)
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    baseline = fetch_soft404_baseline(domain, budget)

    for fn, args in [
        (check_exposed_files, (domain, budget, baseline)),
        (check_directory_listing, (domain, budget, baseline)),
        (check_cors, (domain, budget)),
        (check_http_methods, (domain, budget)),
        (check_legacy_tls, (domain,)),
    ]:
        try:
            f_list, p_list = fn(*args)
            findings.extend(f_list)
            passed.extend(p_list)
        except Exception:
            logger.exception("Active check %s failed for %s", fn.__name__, domain)

    return {
        "findings": findings,
        "passed": passed,
        "requests_sent": budget.used,
        "soft404_baseline": baseline,
    }
