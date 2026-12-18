"""
CloudSec Audit — Passive Security & Network Diagnostics Engine.

Provides safe, non-intrusive checks for:
1. Website / Domain diagnostics (DNS, SSL/TLS, HTTP Security Headers, Ports 80/443)
2. Static configuration & mobile manifest analysis (AndroidManifest.xml, package.json, .txt, .json, .env)
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException
import dns.exception
import dns.resolver
import requests

# ---------------------------------------------------------------------------
# Constants & Rules
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]

PAAS_SHARED_SUFFIXES = (
    ".onrender.com",
    ".vercel.app",
    ".netlify.app",
    ".herokuapp.com",
    ".github.io",
    ".pages.dev",
    ".fly.dev",
)

DANGEROUS_ANDROID_PERMISSIONS: dict[str, dict[str, str]] = {
    "android.permission.READ_SMS": {
        "severity": "high",
        "why_uz": "SMS xabarlarni o'qish ruxsati OTP (bir martalik kodlar) va shaxsiy xabarlarni o'g'irlash xavfini tug'diradi.",
        "why_en": "Reading SMS messages risks exposing OTP codes and private user communications.",
        "why_ru": "Чтение SMS грозит утечкой одноразовых кодов (OTP) и личной переписки пользователя.",
    },
    "android.permission.SEND_SMS": {
        "severity": "high",
        "why_uz": "Foydalanuvchi ruxsatisiz pullik yoki spam SMS yuborish xavfini yaratadi.",
        "why_en": "Allows sending SMS messages, which can be abused for toll fraud or spam.",
        "why_ru": "Позволяет отправлять SMS, что можно использовать для платного мошенничества или спама.",
    },
    "android.permission.RECEIVE_SMS": {
        "severity": "high",
        "why_uz": "Kiruvchi SMS xabarlarni tutib qolish (interception) imkonini beradi.",
        "why_en": "Allows intercepting incoming SMS messages including verification codes.",
        "why_ru": "Позволяет перехватывать входящие SMS, включая коды подтверждения.",
    },
    "android.permission.READ_CALL_LOG": {
        "severity": "high",
        "why_uz": "Qo'ng'iroqlar tarixiga kirish foydalanuvchi maxfiyligini jiddiy buzishi mumkin.",
        "why_en": "Access to call history exposes sensitive personal metadata.",
        "why_ru": "Доступ к журналу звонков раскрывает конфиденциальные персональные данные.",
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "severity": "high",
        "why_uz": "Boshqa ilovalar ustidan oyna chiqarish (tapjacking / phishing overlay) hujumlariga yo'l ochishi mumkin.",
        "why_en": "Can be abused for overlay / tapjacking attacks over other applications.",
        "why_ru": "Может использоваться для атак наложения окон (tapjacking) поверх других приложений.",
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "severity": "high",
        "why_uz": "Noma'lum manbalardan qo'shimcha APK fayllarni o'rnatish xavfini tug'diradi.",
        "why_en": "Allows prompting installation of arbitrary APK packages.",
        "why_ru": "Позволяет предлагать установку произвольных APK-пакетов.",
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "severity": "medium",
        "why_uz": "Foydalanuvchining aniq GPS joylashuvini kuzatish imkonini beradi; faqat zarur bo'lganda ishlatilishi kerak.",
        "why_en": "Grants precise GPS location tracking; should follow least-privilege.",
        "why_ru": "Даёт точное отслеживание GPS-местоположения; нужен принцип минимальных привилегий.",
    },
    "android.permission.READ_CONTACTS": {
        "severity": "medium",
        "why_uz": "Barcha kontaktlar ro'yxatini o'qish shaxsiy ma'lumotlar sizib chiqishi xavfini oshiradi.",
        "why_en": "Exposes the user's address book to potential data leakage.",
        "why_ru": "Открывает адресную книгу пользователя для возможной утечки данных.",
    },
    "android.permission.RECORD_AUDIO": {
        "severity": "medium",
        "why_uz": "Mikrofon orqali ovoz yozib olish ruxsati maxfiylik nuqtai nazaridan yuqori e'tibor talab qiladi.",
        "why_en": "Microphone access poses privacy risks if not strictly required.",
        "why_ru": "Доступ к микрофону создаёт риски для приватности, если он не строго необходим.",
    },
    "android.permission.CAMERA": {
        "severity": "low",
        "why_uz": "Kamera ruxsati faqat ilova funksionalligi uchun zarur bo'lganda va runtime-da so'ralishi lozim.",
        "why_en": "Camera permission should only be requested when strictly needed.",
        "why_ru": "Разрешение на камеру следует запрашивать только при реальной необходимости.",
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "severity": "medium",
        "why_uz": "Tashqi xotiraga yozish boshqa ilovalar bilan ma'lumotlar aralashishi va maxfiy fayllar oshkor bo'lishiga olib keladi.",
        "why_en": "Writing to shared external storage can expose sensitive app data to other apps.",
        "why_ru": "Запись в общее внешнее хранилище может раскрыть данные приложения другим приложениям.",
    },
}

SECRET_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "aws_access_key",
        "regex": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "severity": "high",
        "title_uz": "Ochiq qolgan AWS Access Key ID aniqlandi",
        "title_en": "Exposed AWS Access Key ID detected",
        "title_ru": "Обнаружен открытый AWS Access Key ID",
        "why_uz": "AWS Access Key ID kod yoki konfiguratsiyada ochiq qolsa, tajovuzkorlar AWS resurslaringizga (S3, EC2, IAM) ruxsatsiz kirishi mumkin.",
        "why_en": "Hardcoded AWS Access Key IDs can lead to unauthorized access to AWS resources and unexpected billing.",
        "why_ru": "Ключи AWS в коде могут привести к несанкционированному доступу к ресурсам AWS и неожиданным счетам.",
        "fix_uz": "Kalitni zudlik bilan AWS IAM orqali bekor qiling (rotate/deactivate) va IAM Role yoki AWS Secrets Manager / muhit o'zgaruvchilaridan (.env) foydalaning.",
        "fix_en": "Immediately rotate/revoke the key in AWS IAM and use IAM Roles or environment variables.",
        "fix_ru": "Немедленно отзовите/замените ключ в AWS IAM и используйте IAM-роли или переменные окружения.",
        "fix_code": "# .env (Gitga qo'shmang!)\nAWS_ACCESS_KEY_ID=your_key_here\nAWS_SECRET_ACCESS_KEY=your_secret_here\n\n# Python misoli:\nimport os\naws_key = os.environ.get('AWS_ACCESS_KEY_ID')",
    },
    {
        "id": "private_key",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        "severity": "high",
        "title_uz": "Maxfiy kriptografik kalit (Private Key) topildi",
        "title_en": "Hardcoded Private Key detected",
        "title_ru": "Обнаружен приватный ключ в коде",
        "why_uz": "Private Key fayl ichida saqlanishi server, SSL yoki SSH ulanishlarni to'liq egallab olish xavfini tug'diradi.",
        "why_en": "Embedded private keys compromise server authentication, TLS encryption, or SSH access.",
        "why_ru": "Встроенный приватный ключ компрометирует аутентификацию сервера, TLS-шифрование или SSH-доступ.",
        "fix_uz": "Kalitni repozitoriydan olib tashlang, yangi kalit juftligini yarating va uni faqat xavfsiz vault/secret managerda saqlang.",
        "fix_en": "Remove the key from source, regenerate the key pair, and store it in a secure secret manager.",
        "fix_ru": "Удалите ключ из исходников, сгенерируйте новую пару и храните её в менеджере секретов.",
        "fix_code": "# .gitignore fayliga qo'shing:\n*.pem\n*.key\nid_rsa",
    },
    {
        "id": "google_api_key",
        "regex": re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        "severity": "medium",
        "title_uz": "Ochiq qolgan Google / Firebase API kaliti aniqlandi",
        "title_en": "Exposed Google / Firebase API Key detected",
        "title_ru": "Обнаружен открытый API-ключ Google / Firebase",
        "why_uz": "Cheklanmagan Google/Firebase API kaliti uchinchi shaxslar tomonidan kvotani sarflash yoki ma'lumotlar bazasiga murojaat qilish uchun ishlatilishi mumkin.",
        "why_en": "Unrestricted Google/Firebase API keys can be abused to consume quota or access backend services.",
        "why_ru": "Неограниченные ключи Google/Firebase могут быть использованы для расхода квоты или доступа к бэкенду.",
        "fix_uz": "Google Cloud Console orqali kalitga HTTP referrer / ilova cheklovlarini qo'ying va server-tomon kalitlarini muhit o'zgaruvchilariga ko'chiring.",
        "fix_en": "Restrict the key by referrer/package in Google Cloud Console and move sensitive keys to environment variables.",
        "fix_ru": "Ограничьте ключ по referrer/пакету в Google Cloud Console и перенесите секреты в переменные окружения.",
        "fix_code": "# Google Cloud Console -> Credentials -> API Key Restrictions\n# Application restrictions: HTTP referrers / Android apps",
    },
    {
        "id": "generic_secret",
        "regex": re.compile(
            r"""(?i)\b(api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|db[_-]?password|password|passwd)\b\s*[:=]\s*["']([^"'\s]{6,})["']"""
        ),
        "severity": "high",
        "title_uz": "Kod/konfiguratsiyada qattiq yozilgan (hardcoded) maxfiy kalit yoki parol",
        "title_en": "Hardcoded secret, token, or password detected",
        "title_ru": "Обнаружен секрет, токен или пароль в коде",
        "why_uz": "Parol va API tokenlarning faylda ochiq saqlanishi manba kodi sizib chiqqanda barcha integratsiyalar xavf ostida qolishiga olib keladi.",
        "why_en": "Storing credentials directly in config or code exposes services if the file is leaked or committed.",
        "why_ru": "Хранение учётных данных прямо в конфиге или коде раскрывает сервисы при утечке файла.",
        "fix_uz": "Barcha parol va tokenlarni muhit o'zgaruvchilariga (Environment Variables) ko'chiring va eski qiymatlarni yangilang.",
        "fix_en": "Move credentials to environment variables or a secret manager and rotate exposed values.",
        "fix_ru": "Перенесите учётные данные в переменные окружения или менеджер секретов и замените раскрытые значения.",
        "fix_code": "# Render.com -> Environment -> Environment Variables\nAPI_SECRET_KEY=<yangi_maxfiy_qiymat>\n\n# Kodda ishlatish:\nimport os\nSECRET = os.getenv('API_SECRET_KEY')",
    },
    {
        "id": "debug_enabled",
        "regex": re.compile(
            r"""(?i)(?:["']?debug["']?\s*[:=]\s*true\b|android:debuggable\s*=\s*["']true["'])"""
        ),
        "severity": "medium",
        "title_uz": "Debug (sozlash) rejimi yoqilgan (DEBUG=True)",
        "title_en": "Debug mode is enabled",
        "title_ru": "Включён режим отладки (debug)",
        "why_uz": "Production muhitida debug rejimi yoqilgan bo'lsa, xatolik steklari (stack trace), ichki yo'llar va konfiguratsiya ma'lumotlari foydalanuvchiga ko'rinib qoladi.",
        "why_en": "Enabled debug mode in production leaks stack traces, internal paths, and allows debugger attachment.",
        "why_ru": "Включённая отладка в продакшене раскрывает трассировки, внутренние пути и позволяет подключить отладчик.",
        "fix_uz": "Production konfiguratsiyasida debug rejimini `false` qilib o'chiring.",
        "fix_en": "Disable debug mode (`false`) for all production builds and deployments.",
        "fix_ru": "Отключите режим отладки (`false`) во всех продакшен-сборках.",
        "fix_code": '# AndroidManifest.xml:\n<application android:debuggable="false" ...>\n\n# JSON / Python:\n"debug": false\nDEBUG = False',
    },
]


# ---------------------------------------------------------------------------
# Helpers & SSRF Protection
# ---------------------------------------------------------------------------

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
METADATA_IPS = {"169.254.169.254"}


class SSRFError(ValueError):
    """Raised when a target URL or redirect resolves to a forbidden address, scheme, or port."""


def _is_forbidden_ip(ip_str: str) -> bool:
    """Return True if an IPv4 or IPv6 address is private, loopback, link-local, metadata, or non-public."""
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if str(ip_obj) in METADATA_IPS:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_host_ips(host: str, port: int = 443) -> list[str]:
    """Resolve host using socket.getaddrinfo (IPv4 + IPv6) and reject any forbidden IP."""
    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Domen IP manzilini aniqlab bo'lmadi (DNS xatosi): '{host}'.") from exc

    if not addr_infos:
        raise ValueError(f"Domen uchun IP manzil topilmadi: '{host}'.")

    resolved_ips: list[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        if _is_forbidden_ip(ip_str):
            raise SSRFError(
                f"Xavfsizlik sababli ichki yoki ruxsat etilmagan IP manzilga ({ip_str}) ulanish taqiqlangan."
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
    return resolved_ips


def validate_url_for_ssrf(url: str) -> tuple[str, int]:
    """Validate URL scheme (http/https), port (80/443), and all resolved IPv4/IPv6 addresses."""
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFError(f"Faqat http va https sxemalariga ruxsat etilgan (berilgan: '{scheme}').")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise SSRFError("URL tarkibida host nomi topilmadi.")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise SSRFError("Ichki/lokal manzillarni skanerlash taqiqlangan.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError("URL porti noto'g'ri.") from exc

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port not in ALLOWED_PORTS:
        raise SSRFError(f"Faqat 80 va 443 portlarga ruxsat etilgan (berilgan port: {effective_port}).")

    # Direct IP literal check before DNS lookup
    try:
        is_forbidden_literal = _is_forbidden_ip(host)
    except ValueError:
        is_forbidden_literal = False
    if is_forbidden_literal:
        raise SSRFError(
            f"Xavfsizlik sababli ichki yoki ruxsat etilmagan IP manzilga ({host}) ulanish taqiqlangan."
        )

    validate_host_ips(host, effective_port)
    return host, effective_port


def safe_get(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
    max_redirects: int = 5,
    max_bytes: int = 4096,
) -> requests.Response:
    """Perform an SSRF-safe HTTP request (GET/HEAD/OPTIONS only) with manual redirect validation and stream cap."""
    method_upper = method.upper()
    if method_upper not in {"GET", "HEAD", "OPTIONS"}:
        raise ValueError(f"Faqat GET, HEAD va OPTIONS metodlariga ruxsat etilgan (berilgan: {method_upper}).")

    req_headers = {"User-Agent": "CloudSec-Audit/1.0 (Passive Security Diagnostic)"}
    if headers:
        req_headers.update(headers)

    current_url = url
    for _ in range(max_redirects + 1):
        validate_url_for_ssrf(current_url)
        resp = requests.request(
            method_upper,
            current_url,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=False,
            stream=True,
        )

        if resp.status_code in {301, 302, 303, 307, 308} and "Location" in resp.headers:
            location = resp.headers["Location"]
            resp.close()
            current_url = urljoin(current_url, location)
            continue

        chunks: list[bytes] = []
        total = 0
        try:
            if method_upper != "HEAD":
                for chunk in resp.iter_content(chunk_size=1024):
                    if not chunk:
                        continue
                    remaining = max_bytes - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= max_bytes:
                        break
        finally:
            resp.close()

        resp._content = b"".join(chunks)
        resp._content_consumed = True
        return resp

    raise SSRFError(f"Juda ko'p yo'naltirish (redirect > {max_redirects}).")


def normalize_domain(raw_input: str) -> str:
    """Extract and validate a clean public hostname from user input (IPv4/IPv6 SSRF safe)."""
    target = (raw_input or "").strip()
    if not target:
        raise ValueError("Domen yoki URL kiritilmadi.")

    if "://" not in target:
        target = f"https://{target}"

    parsed = urlparse(target)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFError(f"Faqat http va https sxemalariga ruxsat etilgan (berilgan: '{scheme}').")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL porti noto'g'ri.") from exc
    if port is not None and port not in ALLOWED_PORTS:
        raise SSRFError(f"Faqat 80 va 443 portlarga ruxsat etilgan (berilgan port: {port}).")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Noto'g'ri domen yoki URL formati.")

    # Reject localhost / .local explicitly
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise SSRFError("Ichki/lokal manzillarni skanerlash taqiqlangan.")

    # Reject literal IPv4 / IPv6 addresses that are forbidden
    try:
        is_forbidden_literal = _is_forbidden_ip(host)
    except ValueError:
        is_forbidden_literal = False
    if is_forbidden_literal:
        raise SSRFError(f"Xavfsizlik sababli ichki yoki ruxsat etilmagan IP manzil ({host}) taqiqlangan.")

    # Basic hostname format validation
    if len(host) > 253 or not re.match(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$",
        host,
    ):
        raise ValueError(f"Noto'g'ri domen nomi: '{host}'. Masalan: example.com")

    # Resolve all IPv4 and IPv6 addresses via getaddrinfo and reject any non-public IP or DNS failure
    validate_host_ips(host, port or 443)

    return host


def mask_secret(value: str) -> str:
    """Mask sensitive string so full credentials are never echoed back."""
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}***{value[-3:]}"


def calculate_score(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute a 0-100 security score and grade: high -20, medium -8, low -3, info 0 (max -30 per category)."""
    penalties = {"high": 20, "medium": 8, "low": 3, "info": 0}
    max_category_penalty = 30

    score = 100
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    cat_deductions: dict[str, int] = {}

    for f in findings:
        sev = f.get("severity", "low")
        counts[sev] = counts.get(sev, 0) + 1
        cat = f.get("category", "General")
        raw_pen = penalties.get(sev, 0)
        already = cat_deductions.get(cat, 0)
        applied = min(raw_pen, max(0, max_category_penalty - already))
        cat_deductions[cat] = already + applied
        score -= applied

    score = max(0, min(100, score))
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    return {"score": score, "grade": grade, "counts": counts}


# ---------------------------------------------------------------------------
# Website / Domain Passive Checks
# ---------------------------------------------------------------------------

def check_dns(domain: str) -> dict[str, Any]:
    """Safely query A, MX, TXT (SPF) and _dmarc TXT records."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 6.0

    result: dict[str, Any] = {
        "a_records": [],
        "mx_records": [],
        "txt_records": [],
        "spf_present": False,
        "spf_record": None,
        "dmarc_present": False,
        "dmarc_record": None,
        "error": None,
    }

    # A records
    try:
        answers = resolver.resolve(domain, "A")
        result["a_records"] = [rdata.to_text() for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.DNSException) as exc:
        if isinstance(exc, dns.resolver.NXDOMAIN):
            result["error"] = f"Domen topilmadi (NXDOMAIN): {domain}"
            return result

    # MX records
    try:
        answers = resolver.resolve(domain, "MX")
        result["mx_records"] = [
            f"{rdata.preference} {rdata.exchange.to_text().rstrip('.')}" for rdata in answers
        ]
    except dns.exception.DNSException:
        pass

    # TXT records & SPF
    try:
        answers = resolver.resolve(domain, "TXT")
        txts = [b"".join(rdata.strings).decode("utf-8", errors="ignore") for rdata in answers]
        result["txt_records"] = txts
        for txt in txts:
            if txt.lower().startswith("v=spf1"):
                result["spf_present"] = True
                result["spf_record"] = txt
                break
    except dns.exception.DNSException:
        pass

    # DMARC record (_dmarc.<domain>, with RFC 7489 parent-domain fallback for subdomains)
    dmarc_targets = [domain]
    parts = domain.split(".")
    if len(parts) > 2:
        dmarc_targets.append(".".join(parts[-2:]))

    for d_target in dmarc_targets:
        try:
            answers = resolver.resolve(f"_dmarc.{d_target}", "TXT")
            for rdata in answers:
                txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
                if txt.lower().startswith("v=dmarc1"):
                    result["dmarc_present"] = True
                    result["dmarc_record"] = txt if d_target == domain else f"{txt} (asosiy domen: {d_target})"
                    break
            if result["dmarc_present"]:
                break
        except dns.exception.DNSException:
            pass

    return result


def check_ports(domain: str) -> dict[str, Any]:
    """Check ONLY standard web ports 80 (HTTP) and 443 (HTTPS) passively."""
    ports_status: dict[str, Any] = {}
    for port, service in [(80, "HTTP"), (443, "HTTPS")]:
        is_open = False
        try:
            with socket.create_connection((domain, port), timeout=4):
                is_open = True
        except OSError:
            is_open = False
        ports_status[str(port)] = {
            "port": port,
            "service": service,
            "open": is_open,
        }
    return ports_status


def check_ssl(domain: str) -> dict[str, Any]:
    """Inspect SSL/TLS certificate status on port 443."""
    ssl_info: dict[str, Any] = {
        "https_working": False,
        "valid": False,
        "issuer": None,
        "subject": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "protocol": None,
        "error": None,
    }

    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                ssl_info["https_working"] = True
                ssl_info["valid"] = True
                ssl_info["protocol"] = ssock.version()

                issuer_dict = dict(x[0] for x in cert.get("issuer", ()))
                subject_dict = dict(x[0] for x in cert.get("subject", ()))
                ssl_info["issuer"] = issuer_dict.get("organizationName") or issuer_dict.get("commonName") or "Noma'lum"
                ssl_info["subject"] = subject_dict.get("commonName") or domain

                not_before_str = cert.get("notBefore")
                not_after_str = cert.get("notAfter")
                if not_before_str:
                    ssl_info["not_before"] = not_before_str
                if not_after_str:
                    ssl_info["not_after"] = not_after_str
                    exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    now_dt = datetime.now(timezone.utc)
                    ssl_info["days_remaining"] = (exp_dt - now_dt).days
    except ssl.SSLCertVerificationError as exc:
        ssl_info["https_working"] = True
        ssl_info["valid"] = False
        ssl_info["error"] = f"Sertifikat tasdiqlanmadi: {exc.verify_message}"
    except Exception as exc:
        ssl_info["error"] = f"SSL/TLS ulanish amalga oshmadi: {str(exc)}"

    return ssl_info


def check_http_headers(domain: str) -> dict[str, Any]:
    """Fetch HTTP response headers and verify key security headers."""
    result: dict[str, Any] = {
        "url_checked": None,
        "status_code": None,
        "http_to_https_redirect": False,
        "server_header": None,
        "headers": {},
        "error": None,
    }

    req_headers = {"User-Agent": "CloudSec-Audit/1.0 (Passive Security Diagnostic)"}

    # Check if HTTP redirects to HTTPS (SSRF-safe)
    try:
        http_resp = safe_get(
            f"http://{domain}",
            timeout=5.0,
            headers=req_headers,
            max_bytes=4096,
        )
        if http_resp.url.startswith("https://"):
            result["http_to_https_redirect"] = True
    except (requests.RequestException, SSRFError, ValueError):
        pass

    # Fetch HTTPS first, fallback to HTTP (SSRF-safe)
    response = None
    for scheme in ("https", "http"):
        try:
            response = safe_get(
                f"{scheme}://{domain}",
                timeout=5.0,
                headers=req_headers,
                max_bytes=4096,
            )
            result["url_checked"] = response.url
            result["status_code"] = response.status_code
            break
        except (requests.RequestException, SSRFError, ValueError) as exc:
            result["error"] = str(exc)

    if response is None:
        return result

    result["error"] = None
    result["server_header"] = response.headers.get("Server")
    result["_response"] = response

    for header in SECURITY_HEADERS:
        val = response.headers.get(header)
        result["headers"][header] = {
            "present": bool(val),
            "value": val,
        }

    return result


def scan_website(raw_target: str, mode: str = "passive") -> dict[str, Any]:
    """Run passive (and optionally authorized active) website diagnostics."""
    from active_checks import run_active_checks, run_extra_passive_checks

    scan_mode = "active" if mode == "active" else "passive"
    domain = normalize_domain(raw_target)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    dns_res = check_dns(domain)
    ports_res = check_ports(domain)
    ssl_res = check_ssl(domain)
    http_res = check_http_headers(domain)
    raw_response = http_res.pop("_response", None)

    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []

    # --- 1. SSL/TLS Findings ---
    if not ssl_res["https_working"] or not ssl_res["valid"]:
        findings.append({
            "id": "ssl_invalid",
            "category": "SSL/TLS",
            "severity": "high",
            "owasp": "A02:2021 Cryptographic Failures",
            "evidence": {
                "request": f"TLS handshake {domain}:443",
                "response": (ssl_res.get("error") or "SSL/TLS ulanish muvaffaqiyatsiz")[:200],
            },
            "title_uz": "HTTPS / SSL sertifikati ishlamayapti yoki yaroqsiz",
            "title_en": "HTTPS / SSL certificate is missing or invalid",
            "title_ru": "HTTPS / SSL-сертификат отсутствует или недействителен",
            "why_uz": "SSL/TLS sertifikati bo'lmasa yoki yaroqsiz bo'lsa, foydalanuvchi va server o'rtasidagi trafik shifrlanmaydi (MITM hujumi xavfi) va brauzerlar xavfsizlik ogohlantirishini ko'rsatadi.",
            "why_en": "Without a valid SSL/TLS certificate, traffic is unencrypted and vulnerable to Man-in-the-Middle (MITM) attacks.",
            "why_ru": "Без действительного SSL/TLS-сертификата трафик не шифруется и уязвим для атак «человек посередине» (MITM).",
            "fix_uz": "Let's Encrypt (Certbot) yoki AWS Certificate Manager (ACM) orqali bepul va ishonchli SSL sertifikat o'rnating.",
            "fix_en": "Install a trusted SSL certificate using Let's Encrypt (Certbot) or AWS Certificate Manager (ACM).",
            "fix_ru": "Установите доверенный SSL-сертификат через Let's Encrypt (Certbot) или AWS Certificate Manager (ACM).",
            "fix_code": "# Ubuntu + Nginx uchun Certbot orqali bepul SSL:\nsudo apt install certbot python3-certbot-nginx\nsudo certbot --nginx -d " + domain,
        })
    else:
        days = ssl_res.get("days_remaining")
        if days is not None and days < 30:
            findings.append({
                "id": "ssl_expiring_soon",
                "category": "SSL/TLS",
                "severity": "medium",
                "owasp": "A02:2021 Cryptographic Failures",
                "evidence": {
                    "request": f"TLS handshake {domain}:443",
                    "response": f"Issuer: {ssl_res.get('issuer')} | Expires: {ssl_res.get('not_after')} ({days} days)",
                },
                "title_uz": f"SSL sertifikat muddati tugashiga oz qoldi ({days} kun)",
                "title_en": f"SSL certificate expires soon ({days} days left)",
                "title_ru": f"SSL-сертификат скоро истекает (осталось {days} дн.)",
                "why_uz": "Sertifikat muddati tugasa, foydalanuvchilar saytga kira olmaydi va ishonch yo'qoladi.",
                "why_en": "An expired certificate causes browser security blocks and service downtime.",
                "why_ru": "Истёкший сертификат вызывает блокировку в браузерах и простой сервиса.",
                "fix_uz": "Sertifikatni yangilang va Certbot avtomatik yangilash (auto-renew) cron/systemd taymerini tekshiring.",
                "fix_en": "Renew the certificate and ensure automatic renewal is enabled.",
                "fix_ru": "Обновите сертификат и включите автоматическое продление.",
                "fix_code": "# Avtomatik yangilashni sinab ko'rish:\nsudo certbot renew --dry-run",
            })
        else:
            passed.append({
                "uz": f"SSL/TLS sertifikat faol va yaroqli ({ssl_res.get('issuer')}, {days} kun qolgan).",
                "en": f"SSL/TLS certificate is valid ({ssl_res.get('issuer')}, {days} days remaining).",
                "ru": f"SSL/TLS-сертификат действителен ({ssl_res.get('issuer')}, осталось {days} дн.).",
            })

    # --- 2. Port 80 -> HTTPS redirect ---
    if ports_res["80"]["open"] and not http_res.get("http_to_https_redirect"):
        findings.append({
            "id": "no_https_redirect",
            "category": "Tarmoq / HTTP",
            "severity": "medium",
            "owasp": "A02:2021 Cryptographic Failures",
            "evidence": {
                "request": f"GET http://{domain}/",
                "response": "Port 80 ochiq, lekin HTTPS ga yo'naltirish topilmadi",
            },
            "title_uz": "HTTP (80-port) avtomatik ravishda HTTPS-ga yo'naltirilmayapti",
            "title_en": "HTTP (port 80) does not automatically redirect to HTTPS",
            "title_ru": "HTTP (порт 80) не перенаправляет автоматически на HTTPS",
            "why_uz": "Foydalanuvchilar saytga `http://` orqali kirsa, trafik shifrlanmagan holda uzatilishi mumkin.",
            "why_en": "Users visiting via plain HTTP may transmit data unencrypted.",
            "why_ru": "Пользователи, заходящие по HTTP, могут передавать данные без шифрования.",
            "fix_uz": "Nginx yoki Apache konfiguratsiyasida 80-portdan 443-portga 301 yo'naltirish (redirect) sozlang.",
            "fix_en": "Configure a permanent 301 redirect from HTTP (port 80) to HTTPS (port 443).",
            "fix_ru": "Настройте постоянный редирект 301 с HTTP (порт 80) на HTTPS (порт 443).",
            "fix_code": "# Nginx konfiguratsiyasi:\nserver {\n    listen 80;\n    server_name " + domain + ";\n    return 301 https://$host$request_uri;\n}",
        })
    elif http_res.get("http_to_https_redirect"):
        passed.append({
            "uz": "HTTP (80-port) so'rovlari avtomatik HTTPS-ga yo'naltirilmoqda.",
            "en": "HTTP requests automatically redirect to HTTPS.",
            "ru": "HTTP-запросы автоматически перенаправляются на HTTPS.",
        })

    # --- 3. DNS (SPF & DMARC) Findings ---
    is_paas_no_mail = domain.endswith(PAAS_SHARED_SUFFIXES) and not dns_res["mx_records"]

    if not dns_res["spf_present"]:
        if is_paas_no_mail:
            passed.append({
                "uz": "Umumiy PaaS hosting subdomeni (MX pochta yozuvi yo'q) — shaxsiy domen ulanganda SPF qo'shish tavsiya etiladi.",
                "en": "Shared PaaS subdomain without MX mail records — SPF is only needed when attaching a custom domain.",
                "ru": "Общий PaaS-поддомен без MX-записей — SPF нужен только при подключении своего домена.",
            })
        else:
            findings.append({
                "id": "dns_missing_spf",
                "category": "DNS / Email",
                "severity": "medium",
                "owasp": "A05:2021 Security Misconfiguration",
                "evidence": {
                    "request": f"DNS TXT {domain}",
                    "response": "v=spf1 yozuvi topilmadi",
                },
                "title_uz": "DNS TXT (SPF) yozuvi topilmadi",
                "title_en": "Missing DNS SPF record",
                "title_ru": "Отсутствует DNS-запись SPF",
                "why_uz": "SPF yozuvi bo'lmasa, tajovuzkorlar sizning domeningiz nomidan soxta (phishing/spoofing) elektron pochta xabarlarini yuborishi osonlashadi.",
                "why_en": "Without SPF, attackers can more easily spoof emails claiming to come from your domain.",
                "why_ru": "Без SPF злоумышленникам проще подделывать письма от имени вашего домена.",
                "fix_uz": "DNS panelida (Route 53, Cloudflare va b.) domeningiz uchun TXT turidagi SPF yozuvini qo'shing.",
                "fix_en": "Add a TXT SPF record in your DNS provider (e.g., AWS Route 53 or Cloudflare).",
                "fix_ru": "Добавьте TXT-запись SPF у вашего DNS-провайдера (например, AWS Route 53 или Cloudflare).",
                "fix_code": f"# DNS TXT yozuvi (masalan, agar email yubormasangiz):\nHost: {domain}\nType: TXT\nValue: \"v=spf1 -all\"\n\n# Agar Google Workspace ishlatsangiz:\nValue: \"v=spf1 include:_spf.google.com ~all\"",
            })
    else:
        passed.append({
            "uz": f"DNS SPF yozuvi mavjud: `{dns_res['spf_record']}`",
            "en": f"DNS SPF record is configured: `{dns_res['spf_record']}`",
            "ru": f"DNS-запись SPF настроена: `{dns_res['spf_record']}`",
        })

    if not dns_res["dmarc_present"]:
        if is_paas_no_mail:
            passed.append({
                "uz": "Umumiy PaaS hosting subdomeni (MX pochta yozuvi yo'q) — shaxsiy domen ulanganda DMARC qo'shish tavsiya etiladi.",
                "en": "Shared PaaS subdomain without MX mail records — DMARC is only needed when attaching a custom domain.",
                "ru": "Общий PaaS-поддомен без MX-записей — DMARC нужен только при подключении своего домена.",
            })
        else:
            findings.append({
                "id": "dns_missing_dmarc",
                "category": "DNS / Email",
                "severity": "medium",
                "owasp": "A05:2021 Security Misconfiguration",
                "evidence": {
                    "request": f"DNS TXT _dmarc.{domain}",
                    "response": "v=DMARC1 yozuvi topilmadi",
                },
                "title_uz": "DNS DMARC yozuvi topilmadi",
                "title_en": "Missing DNS DMARC record",
                "title_ru": "Отсутствует DNS-запись DMARC",
                "why_uz": "DMARC yozuvi bo'lmasa, pochta serverlari sizning domeningiz nomidan kelgan soxta xatlarni qanday bloklashni (quarantine/reject) bilmaydi.",
                "why_en": "Without DMARC, receiving mail servers lack policy instructions for handling spoofed emails.",
                "why_ru": "Без DMARC почтовые серверы не знают, как обрабатывать поддельные письма.",
                "fix_uz": "`_dmarc." + domain + "` subdomeni uchun TXT turidagi DMARC yozuvini qo'shing.",
                "fix_en": f"Add a TXT DMARC record at `_dmarc.{domain}`.",
                "fix_ru": f"Добавьте TXT-запись DMARC по адресу `_dmarc.{domain}`.",
                "fix_code": f"# DNS TXT yozuvi:\nHost: _dmarc.{domain}\nType: TXT\nValue: \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; pct=100\"",
            })
    else:
        passed.append({
            "uz": f"DNS DMARC yozuvi mavjud: `{dns_res['dmarc_record']}`",
            "en": f"DNS DMARC record is configured: `{dns_res['dmarc_record']}`",
            "ru": f"DNS-запись DMARC настроена: `{dns_res['dmarc_record']}`",
        })

    # --- 4. HTTP Security Headers Findings ---
    header_rules = {
        "Strict-Transport-Security": {
            "severity": "high",
            "owasp": "A02:2021 Cryptographic Failures",
            "title_uz": "Strict-Transport-Security (HSTS) sarlavhasi yetishmayapti",
            "title_en": "Missing Strict-Transport-Security (HSTS) header",
            "title_ru": "Отсутствует заголовок Strict-Transport-Security (HSTS)",
            "why_uz": "HSTS bo'lmasa, brauzerlar saytga shifrlanmagan HTTP orqali ulanishga urinishi mumkin, bu esa SSL-stripping hujumlariga yo'l ochadi.",
            "why_en": "Without HSTS, browsers may allow downgrade attacks (SSL stripping) over insecure HTTP.",
            "why_ru": "Без HSTS браузеры допускают атаки понижения (SSL stripping) через небезопасный HTTP.",
            "fix_uz": "Veb-server (Nginx/Apache) yoki ilova javobiga `Strict-Transport-Security` sarlavhasini qo'shing.",
            "fix_en": "Add the Strict-Transport-Security header to HTTPS responses.",
            "fix_ru": "Добавьте заголовок Strict-Transport-Security в HTTPS-ответы.",
            "fix_code": '# Nginx:\nadd_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n\n# Apache:\nHeader always set Strict-Transport-Security "max-age=31536000; includeSubDomains"',
        },
        "Content-Security-Policy": {
            "severity": "high",
            "owasp": "A05:2021 Security Misconfiguration",
            "title_uz": "Content-Security-Policy (CSP) sarlavhasi yetishmayapti",
            "title_en": "Missing Content-Security-Policy (CSP) header",
            "title_ru": "Отсутствует заголовок Content-Security-Policy (CSP)",
            "why_uz": "CSP bo'lmasa, sayt Cross-Site Scripting (XSS) va zararli skriptlarni yuklash hujumlariga qarshi zaifroq bo'ladi.",
            "why_en": "Missing CSP increases exposure to Cross-Site Scripting (XSS) and unauthorized script injection.",
            "why_ru": "Без CSP выше риск межсайтового скриптинга (XSS) и внедрения чужих скриптов.",
            "fix_uz": "Ruxsat etilgan manbalarni cheklovchi `Content-Security-Policy` sarlavhasini sozlang.",
            "fix_en": "Define a strict Content-Security-Policy header restricting trusted script/style sources.",
            "fix_ru": "Задайте строгий заголовок Content-Security-Policy с разрешёнными источниками скриптов и стилей.",
            "fix_code": "# Nginx:\nadd_header Content-Security-Policy \"default-src 'self'; script-src 'self'; style-src 'self';\" always;",
        },
        "X-Frame-Options": {
            "severity": "medium",
            "owasp": "A05:2021 Security Misconfiguration",
            "title_uz": "X-Frame-Options sarlavhasi yetishmayapti",
            "title_en": "Missing X-Frame-Options header",
            "title_ru": "Отсутствует заголовок X-Frame-Options",
            "why_uz": "Ushbu sarlavha bo'lmasa, tajovuzkorlar saytingizni yashirin `<iframe>` ichida ochib Clickjacking hujumini amalga oshirishi mumkin.",
            "why_en": "Without X-Frame-Options, the site can be embedded in an iframe for Clickjacking attacks.",
            "why_ru": "Без X-Frame-Options сайт можно встроить в iframe для атак Clickjacking.",
            "fix_uz": "`X-Frame-Options: DENY` yoki `SAMEORIGIN` sarlavhasini qo'shing.",
            "fix_en": "Set `X-Frame-Options: DENY` or `SAMEORIGIN`.",
            "fix_ru": "Установите `X-Frame-Options: DENY` или `SAMEORIGIN`.",
            "fix_code": '# Nginx:\nadd_header X-Frame-Options "SAMEORIGIN" always;\n\n# Apache:\nHeader always set X-Frame-Options "SAMEORIGIN"',
        },
        "X-Content-Type-Options": {
            "severity": "low",
            "owasp": "A05:2021 Security Misconfiguration",
            "title_uz": "X-Content-Type-Options sarlavhasi yetishmayapti",
            "title_en": "Missing X-Content-Type-Options header",
            "title_ru": "Отсутствует заголовок X-Content-Type-Options",
            "why_uz": "Brauzer fayl turini noto'g'ri taxmin qilishi (MIME-sniffing) oqibatida oddiy matn yoki rasm fayli skript sifatida ishga tushib ketishi mumkin.",
            "why_en": "Prevents browsers from MIME-sniffing a response away from the declared Content-Type.",
            "why_ru": "Не даёт браузеру «угадывать» тип ответа вместо указанного Content-Type (MIME-sniffing).",
            "fix_uz": "`X-Content-Type-Options: nosniff` sarlavhasini qo'shing.",
            "fix_en": "Set `X-Content-Type-Options: nosniff`.",
            "fix_ru": "Установите `X-Content-Type-Options: nosniff`.",
            "fix_code": '# Nginx:\nadd_header X-Content-Type-Options "nosniff" always;\n\n# Apache:\nHeader always set X-Content-Type-Options "nosniff"',
        },
        "Referrer-Policy": {
            "severity": "low",
            "owasp": "A05:2021 Security Misconfiguration",
            "title_uz": "Referrer-Policy sarlavhasi yetishmayapti",
            "title_en": "Missing Referrer-Policy header",
            "title_ru": "Отсутствует заголовок Referrer-Policy",
            "why_uz": "Foydalanuvchi tashqi havolaga o'tganda URL tarkibidagi maxfiy parametrlar (masalan, tokenlar) Referer sarlavhasi orqali uchinchi saytlarga o'tib ketishi mumkin.",
            "why_en": "Without Referrer-Policy, full URLs including sensitive query strings may leak to third-party sites.",
            "why_ru": "Без Referrer-Policy полные URL с чувствительными параметрами могут утекать на сторонние сайты.",
            "fix_uz": "`Referrer-Policy: strict-origin-when-cross-origin` sarlavhasini o'rnating.",
            "fix_en": "Set `Referrer-Policy: strict-origin-when-cross-origin`.",
            "fix_ru": "Установите `Referrer-Policy: strict-origin-when-cross-origin`.",
            "fix_code": '# Nginx:\nadd_header Referrer-Policy "strict-origin-when-cross-origin" always;',
        },
    }

    csp_val_lower = ((http_res.get("headers") or {}).get("Content-Security-Policy", {}).get("value") or "").lower()
    if http_res["headers"]:
        for h_name, rule in header_rules.items():
            h_info = http_res["headers"].get(h_name, {})
            if not h_info.get("present"):
                # Stage 3 rule: if X-Frame-Options is missing but CSP has frame-ancestors, do not penalize
                if h_name == "X-Frame-Options" and "frame-ancestors" in csp_val_lower:
                    passed.append({
                        "uz": "Clickjacking himoyasi CSP `frame-ancestors` direktivasi orqali ta'minlangan.",
                        "en": "Clickjacking protection is provided via CSP `frame-ancestors`.",
                        "ru": "Защита от Clickjacking обеспечена через CSP `frame-ancestors`.",
                    })
                    continue
                findings.append({
                    "id": f"missing_header_{h_name.lower().replace('-', '_')}",
                    "category": "HTTP Security Headers",
                    "evidence": {
                        "request": f"GET {http_res.get('url_checked') or f'https://{domain}/'}",
                        "response": f"HTTP {http_res.get('status_code') or 'N/A'} | {h_name} sarlavhasi yo'q",
                    },
                    **rule,
                })
            else:
                passed.append({
                    "uz": f"`{h_name}` sarlavhasi to'g'ri sozlangan.",
                    "en": f"`{h_name}` header is present.",
                    "ru": f"Заголовок `{h_name}` присутствует.",
                })

    # --- 5. Extended Passive Checks (Stage 3) ---
    extra_findings, extra_passed = run_extra_passive_checks(domain, raw_response, http_res.get("url_checked"))
    findings.extend(extra_findings)
    passed.extend(extra_passed)

    # --- 6. Authorized Active Checks (Stage 3 — ONLY when verified) ---
    active_meta: dict[str, Any] | None = None
    if scan_mode == "active":
        active_res = run_active_checks(domain)
        findings.extend(active_res["findings"])
        passed.extend(active_res["passed"])
        active_meta = {
            "requests_sent": active_res["requests_sent"],
            "soft404_detected": bool(active_res["soft404_baseline"]),
        }

    summary = calculate_score(findings)

    details: dict[str, Any] = {
        "dns": dns_res,
        "ports": ports_res,
        "ssl": ssl_res,
        "http": http_res,
    }
    if active_meta is not None:
        details["active"] = active_meta

    return {
        "scan_type": "website",
        "mode": scan_mode,
        "target": domain,
        "timestamp": timestamp,
        "summary": summary,
        "details": details,
        "findings": findings,
        "passed": passed,
    }


# ---------------------------------------------------------------------------
# Mobile App / Config File Static Analysis
# ---------------------------------------------------------------------------

def scan_static_file(filename: str, content: str) -> dict[str, Any]:
    """Perform safe static security analysis on AndroidManifest.xml, package.json, .txt, .json, .env."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    ext = ("." + filename.rsplit(".", 1)[-1].lower()) if "." in filename else ""
    findings: list[dict[str, Any]] = []
    passed: list[dict[str, str]] = []
    meta: dict[str, Any] = {
        "filename": filename,
        "extension": ext,
        "size_bytes": len(content.encode("utf-8", errors="ignore")),
        "line_count": len(content.splitlines()),
        "detected_type": "Konfiguratsiya / Matn fayli",
    }

    # 1. AndroidManifest.xml specific checks
    is_android_manifest = "androidmanifest" in filename.lower() or (
        ext == ".xml" and "schemas.android.com/apk/res/android" in content
    )
    if is_android_manifest:
        meta["detected_type"] = "Android Manifest (AndroidManifest.xml)"
        found_perms: set[str] = set()

        # Try XML parsing first, fallback to regex
        try:
            root = ET.fromstring(content)
            android_ns = "{http://schemas.android.com/apk/res/android}"
            for elem in root.iter():
                if elem.tag.endswith("uses-permission"):
                    perm_name = elem.attrib.get(f"{android_ns}name") or elem.attrib.get("android:name")
                    if perm_name:
                        found_perms.add(perm_name)
                if elem.tag == "application":
                    if elem.attrib.get(f"{android_ns}usesCleartextTraffic") == "true":
                        findings.append({
                            "id": "android_cleartext",
                            "category": "Android Manifest",
                            "severity": "high",
                            "title_uz": "Shifrlanmagan HTTP trafik ruxsat etilgan (usesCleartextTraffic=true)",
                            "title_en": "Cleartext HTTP traffic allowed (usesCleartextTraffic=true)",
                            "title_ru": "Разрешён незашифрованный HTTP-трафик (usesCleartextTraffic=true)",
                            "why_uz": "Ilova HTTPS o'rniga oddiy HTTP orqali ma'lumot yuborishi mumkin, bu esa tarmoqda ma'lumotlarni ushlab qolish (MITM) xavfini tug'diradi.",
                            "why_en": "Allows unencrypted HTTP traffic, exposing app data to network eavesdropping.",
                            "why_ru": "Разрешает незашифрованный HTTP-трафик, данные приложения можно перехватить в сети.",
                            "fix_uz": "`AndroidManifest.xml` faylida `android:usesCleartextTraffic=\"false\"` qilib belgilang va faqat HTTPS ishlating.",
                            "fix_en": "Set `android:usesCleartextTraffic=\"false\"` in AndroidManifest.xml.",
                            "fix_ru": "Установите `android:usesCleartextTraffic=\"false\"` в AndroidManifest.xml.",
                            "fix_code": '<application\n    android:usesCleartextTraffic="false"\n    ...>',
                        })
                    if elem.attrib.get(f"{android_ns}allowBackup") == "true":
                        findings.append({
                            "id": "android_allow_backup",
                            "category": "Android Manifest",
                            "severity": "low",
                            "title_uz": "Ilova zaxira nusxasi ochiq (allowBackup=true)",
                            "title_en": "Application backup enabled (allowBackup=true)",
                            "title_ru": "Включено резервное копирование приложения (allowBackup=true)",
                            "why_uz": "USB debugging yoqilgan qurilmada `adb backup` orqali ilovaning ichki ma'lumotlarini nusxalab olish mumkin.",
                            "why_en": "Allows extracting private app data via `adb backup` if USB debugging is enabled.",
                            "why_ru": "Позволяет извлечь приватные данные через `adb backup` при включённой USB-отладке.",
                            "fix_uz": "Maxfiy ma'lumotlar saqlanadigan ilovalarda `android:allowBackup=\"false\"` qiymatini o'rnating.",
                            "fix_en": "Set `android:allowBackup=\"false\"` in the `<application>` tag.",
                            "fix_ru": "Установите `android:allowBackup=\"false\"` в теге `<application>`.",
                            "fix_code": '<application\n    android:allowBackup="false"\n    ...>',
                        })
        except (ET.ParseError, DefusedXmlException):
            # Regex fallback for malformed XML
            for match in re.findall(r'android:name\s*=\s*["\'](android\.permission\.[A-Z0-9_]+)["\']', content):
                found_perms.add(match)
            if re.search(r'android:usesCleartextTraffic\s*=\s*["\']true["\']', content, re.IGNORECASE):
                findings.append({
                    "id": "android_cleartext",
                    "category": "Android Manifest",
                    "severity": "high",
                    "title_uz": "Shifrlanmagan HTTP trafik ruxsat etilgan (usesCleartextTraffic=true)",
                    "title_en": "Cleartext HTTP traffic allowed (usesCleartextTraffic=true)",
                    "title_ru": "Разрешён незашифрованный HTTP-трафик (usesCleartextTraffic=true)",
                    "why_uz": "Ilova shifrlanmagan HTTP orqali ma'lumot yuborishi mumkin.",
                    "why_en": "Allows unencrypted HTTP traffic.",
                    "why_ru": "Разрешает незашифрованный HTTP-трафик.",
                    "fix_uz": "`android:usesCleartextTraffic=\"false\"` qilib belgilang.",
                    "fix_en": "Set `android:usesCleartextTraffic=\"false\"`.",
                    "fix_ru": "Установите `android:usesCleartextTraffic=\"false\"`.",
                    "fix_code": '<application android:usesCleartextTraffic="false" ...>',
                })

        for perm in sorted(found_perms):
            if perm in DANGEROUS_ANDROID_PERMISSIONS:
                info = DANGEROUS_ANDROID_PERMISSIONS[perm]
                short_name = perm.split(".")[-1]
                findings.append({
                    "id": f"android_perm_{short_name.lower()}",
                    "category": "Android Ruxsatlar",
                    "severity": info["severity"],
                    "title_uz": f"Xavfli Android ruxsati aniqlandi: {short_name}",
                    "title_en": f"Dangerous Android permission detected: {short_name}",
                    "title_ru": f"Обнаружено опасное разрешение Android: {short_name}",
                    "why_uz": info["why_uz"],
                    "why_en": info["why_en"],
                    "why_ru": info["why_ru"],
                    "fix_uz": f"Agar `{perm}` ilova uchun mutlaqo zarur bo'lmasa, uni `AndroidManifest.xml` dan olib tashlang (eng kam imtiyoz tamoyili — Principle of Least Privilege).",
                    "fix_en": f"Remove `{perm}` from AndroidManifest.xml if not strictly required (Principle of Least Privilege).",
                    "fix_ru": f"Удалите `{perm}` из AndroidManifest.xml, если оно не строго необходимо (принцип минимальных привилегий).",
                    "fix_code": f"<!-- Keraksiz bo'lsa olib tashlang: -->\n<!-- <uses-permission android:name=\"{perm}\" /> -->",
                })

        if not any(f["category"] == "Android Ruxsatlar" for f in findings):
            passed.append({
                "uz": "AndroidManifest.xml da yuqori xavfli ruxsatlar topilmadi.",
                "en": "No high-risk Android permissions detected in AndroidManifest.xml.",
                "ru": "Опасных разрешений Android в AndroidManifest.xml не обнаружено.",
            })

    # 2. package.json / JSON checks
    if ext == ".json" or filename.lower() == "package.json":
        meta["detected_type"] = "Node.js / JSON Konfiguratsiya"
        try:
            parsed_json = json.loads(content)
            if isinstance(parsed_json, dict) and "dependencies" in parsed_json:
                meta["detected_type"] = "Node.js package.json"
                deps = parsed_json.get("dependencies", {})
                if isinstance(deps, dict):
                    wildcard_deps = [k for k, v in deps.items() if isinstance(v, str) and v.strip() in {"*", "latest"}]
                    if wildcard_deps:
                        findings.append({
                            "id": "npm_wildcard_versions",
                            "category": "Dependency Xavfsizligi",
                            "severity": "medium",
                            "title_uz": f"Kutubxona versiyalari qat'iy belgilanmagan (* yoki latest): {', '.join(wildcard_deps[:5])}",
                            "title_en": f"Unpinned dependency versions (* or latest): {', '.join(wildcard_deps[:5])}",
                            "title_ru": f"Незафиксированные версии зависимостей (* или latest): {', '.join(wildcard_deps[:5])}",
                            "why_uz": "`*` yoki `latest` ishlatilishi kutilmagan buzilishlar va supply-chain hujumlari xavfini oshiradi.",
                            "why_en": "Using `*` or `latest` risks pulling unverified or compromised package updates.",
                            "why_ru": "Использование `*` или `latest` может подтянуть непроверенные или скомпрометированные обновления.",
                            "fix_uz": "Barcha paketlar uchun aniq versiya (masalan `^4.18.2`) belgilang va `package-lock.json` faylini ishlating.",
                            "fix_en": "Pin explicit semver versions and commit package-lock.json.",
                            "fix_ru": "Зафиксируйте точные версии semver и закоммитьте package-lock.json.",
                            "fix_code": '"dependencies": {\n  "express": "^4.18.2"\n}',
                        })
                    else:
                        passed.append({
                            "uz": "package.json da `*` yoki `latest` kabi xavfli versiya belgilari yo'q.",
                            "en": "No wildcard (`*` or `latest`) dependency versions found in package.json.",
                            "ru": "В package.json не найдено версий `*` или `latest`.",
                        })
        except json.JSONDecodeError:
            pass

    # 3. Universal secret / debug / insecure pattern checks
    for pattern in SECRET_PATTERNS:
        matches = list(pattern["regex"].finditer(content))
        if matches:
            sample = matches[0].group(0)
            masked = mask_secret(sample)
            findings.append({
                "id": pattern["id"],
                "category": "Statik Kod / Maxfiy Kalitlar",
                "severity": pattern["severity"],
                "title_uz": f"{pattern['title_uz']} ({len(matches)} ta moslik)",
                "title_en": f"{pattern['title_en']} ({len(matches)} match(es))",
                "title_ru": f"{pattern['title_ru']} (совпадений: {len(matches)})",
                "why_uz": f"{pattern['why_uz']} (Namuna: `{masked}`)",
                "why_en": f"{pattern['why_en']} (Sample: `{masked}`)",
                "why_ru": f"{pattern['why_ru']} (Пример: `{masked}`)",
                "fix_uz": pattern["fix_uz"],
                "fix_en": pattern["fix_en"],
                "fix_ru": pattern["fix_ru"],
                "fix_code": pattern["fix_code"],
            })

    # Check for insecure http:// endpoints (excluding xml schemas & localhost)
    http_urls = re.findall(r"http://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s\"'<>]*)?", content)
    unsafe_http = [
        u for u in http_urls
        if not any(safe in u.lower() for safe in ("localhost", "127.0.0.1", "schemas.android.com", "www.w3.org", "example.com"))
    ]
    if unsafe_http:
        findings.append({
            "id": "insecure_http_urls",
            "category": "Tarmoq Konfiguratsiyasi",
            "severity": "low",
            "title_uz": f"Shifrlanmagan HTTP havolalar topildi ({len(unsafe_http)} ta)",
            "title_en": f"Insecure plain HTTP URLs detected ({len(unsafe_http)})",
            "title_ru": f"Обнаружены небезопасные HTTP-ссылки ({len(unsafe_http)})",
            "why_uz": "Tashqi API yoki resurslarga `http://` orqali ulanish ma'lumotlar shifrlanmasdan uzatilishiga olib keladi.",
            "why_en": "Communicating with external endpoints over plain HTTP exposes traffic to interception.",
            "why_ru": "Обмен данными с внешними адресами по HTTP позволяет перехватить трафик.",
            "fix_uz": "Barcha tashqi havolalarni `https://` protokoliga o'tkazing.",
            "fix_en": "Upgrade all external URLs from `http://` to `https://`.",
            "fix_ru": "Замените все внешние ссылки с `http://` на `https://`.",
            "fix_code": f"# O'zgartirish:\n# {unsafe_http[0]}\n# -> {unsafe_http[0].replace('http://', 'https://', 1)}",
        })

    if not any(f["category"] == "Statik Kod / Maxfiy Kalitlar" for f in findings):
        passed.append({
            "uz": "Faylda ochiq qolgan AWS/Google API kalitlari, parollar yoki Private Key izlari topilmadi.",
            "en": "No exposed AWS/Google API keys, hardcoded passwords, or private keys detected.",
            "ru": "Открытых ключей AWS/Google, паролей в коде или приватных ключей не обнаружено.",
        })

    # Attach OWASP category and masked evidence to every static finding
    static_owasp_map = {
        "Android Manifest": "A05:2021 Security Misconfiguration",
        "Android Ruxsatlar": "A01:2021 Broken Access Control",
        "Dependency Xavfsizligi": "A06:2021 Vulnerable and Outdated Components",
        "Statik Kod / Maxfiy Kalitlar": "A02:2021 Cryptographic Failures",
        "Tarmoq Konfiguratsiyasi": "A02:2021 Cryptographic Failures",
    }
    for f in findings:
        f.setdefault("owasp", static_owasp_map.get(f.get("category", ""), "A05:2021 Security Misconfiguration"))
        f.setdefault(
            "evidence",
            {
                "request": f"STATIC {filename}",
                "response": (f.get("title_uz") or "")[:200],
            },
        )

    summary = calculate_score(findings)

    return {
        "scan_type": "file",
        "mode": "passive",
        "target": filename,
        "timestamp": timestamp,
        "summary": summary,
        "details": meta,
        "findings": findings,
        "passed": passed,
    }
