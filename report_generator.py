"""
CloudSec Audit — Automated README.md Security Report Generator (Stage 4).

Generates structured, actionable security audit reports in Uzbek (default), English or Russian:
- Header with target, timestamp, and scan mode (passive/active)
- Executive Summary (3-4 sentences with score & grade)
- "Fix First" (High-severity priority checklist)
- Technical Diagnostics summary
- Findings grouped by OWASP Top 10 category with masked Evidence snippets & remediation code
- Passed Controls
- Ethics & Limitations disclaimer
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

SEVERITY_LABELS = {
    "uz": {
        "high": "🔴 Yuqori (High)",
        "medium": "🟠 O'rta (Medium)",
        "low": "🟡 Past (Low)",
        "info": "🔵 Ma'lumot (Info)",
    },
    "en": {
        "high": "🔴 High",
        "medium": "🟠 Medium",
        "low": "🟡 Low",
        "info": "🔵 Info",
    },
    "ru": {
        "high": "🔴 Высокий (High)",
        "medium": "🟠 Средний (Medium)",
        "low": "🟡 Низкий (Low)",
        "info": "🔵 Информация (Info)",
    },
}

SUPPORTED_LANGS = ("uz", "en", "ru")


def _t(lang: str, uz: str, en: str, ru: str) -> str:
    """Pick the string for the report language."""
    return {"uz": uz, "en": en, "ru": ru}.get(lang, uz)


def _field(item: dict[str, Any], name: str, lang: str) -> str:
    """Localized finding field (e.g. title_ru), falling back to English, then Uzbek."""
    return item.get(f"{name}_{lang}") or item.get(f"{name}_en") or item.get(f"{name}_uz") or ""

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _format_evidence(evidence: Any, lang: str) -> str:
    if not evidence:
        return ""
    if isinstance(evidence, dict):
        req = str(evidence.get("request") or "").strip()
        resp = str(evidence.get("response") or "").strip()[:200]
        if lang == "uz":
            return f"`{req}` → `{resp}`" if req else f"`{resp}`"
        return f"`{req}` → `{resp}`" if req else f"`{resp}`"
    return f"`{str(evidence)[:200]}`"


def generate_readme_report(result: dict[str, Any], lang: str = "uz") -> str:
    """Build a complete Markdown README.md report from a scan result dictionary."""
    lang = lang if lang in SUPPORTED_LANGS else "uz"
    sev_map = SEVERITY_LABELS[lang]

    target = result.get("target", "Noma'lum")
    timestamp = result.get("timestamp", "")
    scan_type = result.get("scan_type", "website")
    mode = result.get("mode", "passive")
    summary = result.get("summary", {})
    score = summary.get("score", 0)
    grade = summary.get("grade", "N/A")
    counts = summary.get("counts", {})
    high_cnt = counts.get("high", 0)
    med_cnt = counts.get("medium", 0)
    low_cnt = counts.get("low", 0)
    info_cnt = counts.get("info", 0)

    findings = sorted(
        result.get("findings", []),
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "low"), 99),
    )
    high_findings = [f for f in findings if f.get("severity") == "high"]
    passed = result.get("passed", [])
    details = result.get("details", {})

    mode_label = (
        _t(lang, "Aktiv (egalik tasdiqlangan)", "Active (Ownership Verified)", "Активный (владение подтверждено)")
        if mode == "active"
        else _t(lang, "Passiv", "Passive", "Пассивный")
    )

    lines: list[str] = []

    if lang == "uz":
        lines.extend([
            "# 🛡️ CloudSec Audit — Xavfsizlik Diagnostikasi Hisoboti",
            "",
            f"> **Tekshirilgan obyekt:** `{target}`  ",
            f"> **Tekshiruv turi:** {'Veb-sayt / Tarmoq diagnostikasi' if scan_type == 'website' else 'Statik fayl / Mobil manifest tahlili'}  ",
            f"> **Rejim:** **{mode_label}**  ",
            f"> **Sana va vaqt:** {timestamp}  ",
            f"> **Umumiy xavfsizlik bali:** **{score} / 100** (Baho: **{grade}**)",
            "",
            "---",
            "",
            "## 📋 1. Executive Summary (Qisqacha Xulosa)",
            "",
            (
                f"`{target}` obyekti **{mode_label}** rejimida tekshirildi va umumiy xavfsizlik bali **{score} / 100 (Baho: {grade})** deb baholandi. "
                f"Tekshiruv davomida jami **{high_cnt} ta yuqori**, **{med_cnt} ta o'rta**, **{low_cnt} ta past** darajali kamchilik hamda **{info_cnt} ta qo'shimcha ma'lumot** aniqlandi. "
                f"Shuningdek, **{len(passed)} ta xavfsizlik nazorati** muvaffaqiyatli tasdiqlandi. "
                + (
                    "Eng avvalo quyidagi yuqori xavfli (High) kamchiliklarni zudlik bilan bartaraf etish tavsiya etiladi."
                    if high_cnt > 0
                    else "Jiddiy yuqori xavfli (High) kamchiliklar aniqlanmadi; o'rta va past darajali tavsiyalarni bosqichma-bosqich joriy etish yetarli."
                )
            ),
            "",
            "| Xavf darajasi | Topilganlar soni |",
            "| :--- | :---: |",
            f"| 🔴 Yuqori (High) | **{high_cnt}** |",
            f"| 🟠 O'rta (Medium) | **{med_cnt}** |",
            f"| 🟡 Past (Low) | **{low_cnt}** |",
            f"| 🔵 Ma'lumot (Info) | **{info_cnt}** |",
            f"| ✅ Muvaffaqiyatli tekshiruvlar | **{len(passed)}** |",
            "",
        ])
    elif lang == "ru":
        lines.extend([
            "# 🛡️ CloudSec Audit — Отчёт о диагностике безопасности",
            "",
            f"> **Объект проверки:** `{target}`  ",
            f"> **Тип проверки:** {'Веб-сайт / Сетевая диагностика' if scan_type == 'website' else 'Статический файл / Анализ мобильного манифеста'}  ",
            f"> **Режим:** **{mode_label}**  ",
            f"> **Дата и время:** {timestamp}  ",
            f"> **Общий балл безопасности:** **{score} / 100** (Оценка: **{grade}**)",
            "",
            "---",
            "",
            "## 📋 1. Executive Summary (Краткий вывод)",
            "",
            (
                f"Объект `{target}` проверен в режиме **{mode_label}**, общий балл безопасности — **{score} / 100 (Оценка: {grade})**. "
                f"Обнаружено **{high_cnt} высокого**, **{med_cnt} среднего** и **{low_cnt} низкого** уровня проблем, а также **{info_cnt} информационных** замечаний. "
                f"Кроме того, **{len(passed)} проверок безопасности** пройдено успешно. "
                + (
                    "В первую очередь устраните перечисленные ниже проблемы высокого уровня (High)."
                    if high_cnt > 0
                    else "Проблем высокого уровня (High) не обнаружено; средние и низкие рекомендации можно внедрять постепенно."
                )
            ),
            "",
            "| Уровень риска | Количество |",
            "| :--- | :---: |",
            f"| 🔴 Высокий (High) | **{high_cnt}** |",
            f"| 🟠 Средний (Medium) | **{med_cnt}** |",
            f"| 🟡 Низкий (Low) | **{low_cnt}** |",
            f"| 🔵 Информация (Info) | **{info_cnt}** |",
            f"| ✅ Успешные проверки | **{len(passed)}** |",
            "",
        ])
    else:
        lines.extend([
            "# 🛡️ CloudSec Audit — Security Diagnostic Report",
            "",
            f"> **Target:** `{target}`  ",
            f"> **Scan Type:** {'Website / Network Diagnostics' if scan_type == 'website' else 'Static File / Mobile Manifest Analysis'}  ",
            f"> **Mode:** **{mode_label}**  ",
            f"> **Timestamp:** {timestamp}  ",
            f"> **Overall Security Score:** **{score} / 100** (Grade: **{grade}**)",
            "",
            "---",
            "",
            "## 📋 1. Executive Summary",
            "",
            (
                f"Target `{target}` was audited in **{mode_label}** mode and achieved an overall security score of **{score} / 100 (Grade: {grade})**. "
                f"The scan identified **{high_cnt} high**, **{med_cnt} medium**, and **{low_cnt} low** severity issues, plus **{info_cnt} informational** notes. "
                f"In addition, **{len(passed)} security controls** passed verification. "
                + (
                    "Prioritize resolving all High-severity findings listed below immediately."
                    if high_cnt > 0
                    else "No High-severity vulnerabilities were detected; address remaining Medium and Low hardening items iteratively."
                )
            ),
            "",
            "| Severity Level | Findings Count |",
            "| :--- | :---: |",
            f"| 🔴 High | **{high_cnt}** |",
            f"| 🟠 Medium | **{med_cnt}** |",
            f"| 🟡 Low | **{low_cnt}** |",
            f"| 🔵 Info | **{info_cnt}** |",
            f"| ✅ Passed Controls | **{len(passed)}** |",
            "",
        ])

    # --- Fix First (High Priority) ---
    lines.append(_t(lang, "## 🚨 2. Birinchi navbatda tuzating (Yuqori xavf)", "## 🚨 2. Fix First (High Priority)", "## 🚨 2. Исправить в первую очередь (высокий риск)"))
    lines.append("")

    if not high_findings:
        lines.append(_t(lang, "✅ Yuqori xavfli (High) kamchiliklar aniqlanmadi.", "✅ No High-severity issues were detected.", "✅ Проблем высокого уровня (High) не обнаружено."))
        lines.append("")
    else:
        for idx, hf in enumerate(high_findings, start=1):
            title = _field(hf, "title", lang)
            owasp = hf.get("owasp", "A05:2021 Security Misconfiguration")
            lines.append(f"{idx}. **{title}** — `{owasp}`")
        lines.append("")

    # --- Technical Overview ---
    if scan_type == "website":
        dns_info = details.get("dns", {})
        ssl_info = details.get("ssl", {})
        ports_info = details.get("ports", {})
        http_info = details.get("http", {})
        active_info = details.get("active")

        if lang == "uz":
            lines.extend([
                "## 🌐 3. Texnik diagnostika ma'lumotlari",
                "",
                "### DNS Yozuvlari",
                f"- **A yozuvlari (IP):** `{', '.join(dns_info.get('a_records') or ['Topilmadi'])}`",
                f"- **MX yozuvlari:** `{', '.join(dns_info.get('mx_records') or ['Topilmadi'])}`",
                f"- **SPF holati:** {'✅ Mavjud' if dns_info.get('spf_present') else '❌ Topilmadi'}",
                f"- **DMARC holati:** {'✅ Mavjud' if dns_info.get('dmarc_present') else '❌ Topilmadi'}",
                "",
                "### SSL/TLS Sertifikat",
                f"- **HTTPS ishlayapti:** {'✅ Ha' if ssl_info.get('https_working') else '❌ Yoq'}",
                f"- **Emitent (Issuer):** `{ssl_info.get('issuer') or 'Noma’lum'}`",
                f"- **Amal qilish muddati:** `{ssl_info.get('not_after') or 'Noma’lum'}` ({ssl_info.get('days_remaining', 'N/A')} kun qoldi)",
                f"- **Protokol:** `{ssl_info.get('protocol') or 'Noma’lum'}`",
                "",
                "### Asosiy Veb-Portlar (Passiv tekshiruv)",
                f"- **80-port (HTTP):** {'🟢 Ochiq' if ports_info.get('80', {}).get('open') else '⚪ Yopiq'}",
                f"- **443-port (HTTPS):** {'🟢 Ochiq' if ports_info.get('443', {}).get('open') else '⚪ Yopiq'}",
            ])
            if active_info:
                lines.append(f"- **Aktiv skan HTTP so'rovlari:** `{active_info.get('requests_sent', 0)} / 25`")
            lines.extend([
                "",
                "### HTTP Security Headers",
                "| Sarlavha (Header) | Holati | Qiymati |",
                "| :--- | :---: | :--- |",
            ])
        elif lang == "ru":
            lines.extend([
                "## 🌐 3. Техническая диагностика",
                "",
                "### DNS-записи",
                f"- **A-записи (IP):** `{', '.join(dns_info.get('a_records') or ['Не найдено'])}`",
                f"- **MX-записи:** `{', '.join(dns_info.get('mx_records') or ['Не найдено'])}`",
                f"- **SPF:** {'✅ Есть' if dns_info.get('spf_present') else '❌ Нет'}",
                f"- **DMARC:** {'✅ Есть' if dns_info.get('dmarc_present') else '❌ Нет'}",
                "",
                "### SSL/TLS-сертификат",
                f"- **HTTPS работает:** {'✅ Да' if ssl_info.get('https_working') else '❌ Нет'}",
                f"- **Издатель (Issuer):** `{ssl_info.get('issuer') or 'Неизвестно'}`",
                f"- **Действует до:** `{ssl_info.get('not_after') or 'Неизвестно'}` (осталось {ssl_info.get('days_remaining', 'N/A')} дн.)",
                f"- **Протокол:** `{ssl_info.get('protocol') or 'Неизвестно'}`",
                "",
                "### Основные веб-порты (пассивная проверка)",
                f"- **Порт 80 (HTTP):** {'🟢 Открыт' if ports_info.get('80', {}).get('open') else '⚪ Закрыт'}",
                f"- **Порт 443 (HTTPS):** {'🟢 Открыт' if ports_info.get('443', {}).get('open') else '⚪ Закрыт'}",
            ])
            if active_info:
                lines.append(f"- **HTTP-запросов активной проверки:** `{active_info.get('requests_sent', 0)} / 25`")
            lines.extend([
                "",
                "### HTTP Security Headers",
                "| Заголовок | Статус | Значение |",
                "| :--- | :---: | :--- |",
            ])
        else:
            lines.extend([
                "## 🌐 3. Technical Diagnostics",
                "",
                "### DNS Records",
                f"- **A Records:** `{', '.join(dns_info.get('a_records') or ['None'])}`",
                f"- **MX Records:** `{', '.join(dns_info.get('mx_records') or ['None'])}`",
                f"- **SPF Status:** {'✅ Present' if dns_info.get('spf_present') else '❌ Missing'}",
                f"- **DMARC Status:** {'✅ Present' if dns_info.get('dmarc_present') else '❌ Missing'}",
                "",
                "### SSL/TLS Certificate",
                f"- **HTTPS Active:** {'✅ Yes' if ssl_info.get('https_working') else '❌ No'}",
                f"- **Issuer:** `{ssl_info.get('issuer') or 'Unknown'}`",
                f"- **Expires:** `{ssl_info.get('not_after') or 'Unknown'}` ({ssl_info.get('days_remaining', 'N/A')} days left)",
                f"- **Protocol:** `{ssl_info.get('protocol') or 'Unknown'}`",
                "",
                "### Standard Web Ports (Passive Check)",
                f"- **Port 80 (HTTP):** {'🟢 Open' if ports_info.get('80', {}).get('open') else '⚪ Closed'}",
                f"- **Port 443 (HTTPS):** {'🟢 Open' if ports_info.get('443', {}).get('open') else '⚪ Closed'}",
            ])
            if active_info:
                lines.append(f"- **Active Scan HTTP Requests:** `{active_info.get('requests_sent', 0)} / 25`")
            lines.extend([
                "",
                "### HTTP Security Headers",
                "| Header | Status | Value |",
                "| :--- | :---: | :--- |",
            ])

        for h_name, h_data in (http_info.get("headers") or {}).items():
            status_icon = "✅" if h_data.get("present") else "❌"
            val_preview = (h_data.get("value") or "—").replace("|", "\\|")
            if len(val_preview) > 70:
                val_preview = val_preview[:67] + "..."
            lines.append(f"| `{h_name}` | {status_icon} | `{val_preview}` |")
        lines.append("")
    else:
        if lang == "uz":
            lines.extend([
                "## 📱 3. Fayl ma'lumotlari",
                "",
                f"- **Fayl nomi:** `{details.get('filename', target)}`",
                f"- **Aniqlangan turi:** {details.get('detected_type', 'Noma’lum')}",
                f"- **Hajmi:** {details.get('size_bytes', 0)} bayt ({details.get('line_count', 0)} qator)",
                "",
            ])
        elif lang == "ru":
            lines.extend([
                "## 📱 3. Данные файла",
                "",
                f"- **Имя файла:** `{details.get('filename', target)}`",
                f"- **Определённый тип:** {details.get('detected_type', 'Неизвестно')}",
                f"- **Размер:** {details.get('size_bytes', 0)} байт ({details.get('line_count', 0)} строк)",
                "",
            ])
        else:
            lines.extend([
                "## 📱 3. File Metadata",
                "",
                f"- **Filename:** `{details.get('filename', target)}`",
                f"- **Detected Type:** {details.get('detected_type', 'Unknown')}",
                f"- **Size:** {details.get('size_bytes', 0)} bytes ({details.get('line_count', 0)} lines)",
                "",
            ])

    # --- Findings Grouped by OWASP Top 10 ---
    lines.append(_t(
        lang,
        "## 🔍 4. OWASP Top 10 toifalari bo'yicha batafsil topilmalar",
        "## 🔍 4. Detailed Findings by OWASP Top 10 Category",
        "## 🔍 4. Подробные результаты по категориям OWASP Top 10",
    ))
    lines.append("")

    if not findings:
        lines.append(_t(
            lang,
            "🎉 **Ajoyib!** Ushbu tekshiruv davomida xavfsizlik kamchiliklari aniqlanmadi.",
            "🎉 **Great job!** No security issues were detected during this audit.",
            "🎉 **Отлично!** В ходе проверки проблем безопасности не обнаружено.",
        ))
        lines.append("")
    else:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in findings:
            owasp_cat = item.get("owasp") or "A05:2021 Security Misconfiguration"
            grouped[owasp_cat].append(item)

        counter = 1
        for owasp_cat in sorted(grouped.keys()):
            lines.append(f"### 🏷️ {owasp_cat}")
            lines.append("")
            for item in grouped[owasp_cat]:
                sev = sev_map.get(item.get("severity", "low"), item.get("severity", "low"))
                title = _field(item, "title", lang)
                why = _field(item, "why", lang)
                fix = _field(item, "fix", lang)
                fix_code = item.get("fix_code", "")
                category = item.get("category", "")
                ev_text = _format_evidence(item.get("evidence"), lang)

                lines.append(f"#### {counter}. {title}")
                lines.append("")
                if lang == "uz":
                    lines.append(f"- **Kategoriya:** {category}")
                    lines.append(f"- **Xavf darajasi:** {sev}")
                    if ev_text:
                        lines.append(f"- **Dalil (Evidence):** {ev_text}")
                    lines.append(f"- **Nima uchun xavfli?** {why}")
                    lines.append(f"- **Qanday tuzatish kerak?** {fix}")
                elif lang == "ru":
                    lines.append(f"- **Категория:** {category}")
                    lines.append(f"- **Уровень риска:** {sev}")
                    if ev_text:
                        lines.append(f"- **Доказательство (Evidence):** {ev_text}")
                    lines.append(f"- **Почему это опасно?** {why}")
                    lines.append(f"- **Как исправить?** {fix}")
                else:
                    lines.append(f"- **Category:** {category}")
                    lines.append(f"- **Severity:** {sev}")
                    if ev_text:
                        lines.append(f"- **Evidence:** {ev_text}")
                    lines.append(f"- **Why is it dangerous?** {why}")
                    lines.append(f"- **How to fix:** {fix}")

                if fix_code:
                    lines.extend(["", "```bash", fix_code, "```"])
                lines.append("")
                counter += 1

    # --- Passed Controls ---
    if passed:
        lines.append(_t(lang, "## ✅ 5. Muvaffaqiyatli o'tgan tekshiruvlar", "## ✅ 5. Passed Security Controls", "## ✅ 5. Успешно пройденные проверки"))
        lines.append("")
        for p in passed:
            lines.append(f"- {p.get(lang) or p.get('en') or p.get('uz', '')}")
        lines.append("")

    # --- Ethics & Limitations ---
    lines.extend([
        "---",
        "",
        _t(lang, "## ⚖️ Etika va Cheklovlar (CloudSec Audit)", "## ⚖️ Ethics & Limitations (CloudSec Audit)", "## ⚖️ Этика и ограничения (CloudSec Audit)"),
        "",
        (
            "Этот отчёт создан **CloudSec Audit** (итоговый проект AWS Academy Cloud Foundations). "
            "**Активные проверки выполняются только на доменах с подтверждённым владением; разрушающие запросы не отправлялись** "
            "(только `GET`, `HEAD` и `OPTIONS`; без сканирования портов кроме 80/443, без фаззинга и эксплуатации). "
            "Используйте инструмент только для своих систем или систем, на проверку которых есть письменное разрешение."
            if lang == "ru"
            else
            "Ushbu hisobot **CloudSec Audit** (AWS Academy Cloud Foundations yakuniy mustaqil ishi) tomonidan yaratildi. "
            "**Faqat egasi tasdiqlangan domenlarda aktiv tekshiruv bajariladi; hech qanday buzuvchi so'rovlar yuborilmagan** "
            "(faqat `GET`, `HEAD` va `OPTIONS`, 80/443 portlardan tashqari port-skanerlash, fuzzing yoki ekspluatatsiya qilinmaydi). "
            "Ilova faqat o'zingizga tegishli yoki yozma ruxsat berilgan tizimlarni tekshirish uchun mo'ljallangan."
            if lang == "uz"
            else "This report was generated by **CloudSec Audit** (AWS Academy Cloud Foundations Capstone Project). "
            "**Active checks run strictly on ownership-verified domains; no destructive requests were sent** "
            "(only `GET`, `HEAD`, and `OPTIONS`; no port scanning beyond 80/443, no fuzzing, and no exploitation). "
            "Use this tool exclusively on systems you own or have explicit authorization to test."
        ),
        "",
    ])

    return "\n".join(lines)
