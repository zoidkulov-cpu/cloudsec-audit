"""
CloudSec Audit — Automated README.md Security Report Generator.

Generates clear, actionable security audit reports in Uzbek (default) or English,
including severity ratings, risk explanations, and copy-paste remediation examples.
"""

from __future__ import annotations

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
}

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def generate_readme_report(result: dict[str, Any], lang: str = "uz") -> str:
    """Build a complete Markdown README.md report from a scan result dictionary."""
    lang = "en" if lang == "en" else "uz"
    sev_map = SEVERITY_LABELS[lang]

    target = result.get("target", "Noma'lum")
    timestamp = result.get("timestamp", "")
    scan_type = result.get("scan_type", "website")
    summary = result.get("summary", {})
    score = summary.get("score", 0)
    grade = summary.get("grade", "N/A")
    counts = summary.get("counts", {})
    findings = sorted(
        result.get("findings", []),
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "low"), 99),
    )
    passed = result.get("passed", [])
    details = result.get("details", {})

    lines: list[str] = []

    if lang == "uz":
        lines.extend([
            f"# 🛡️ CloudSec Audit — Xavfsizlik Diagnostikasi Hisoboti",
            "",
            f"> **Tekshirilgan obyekt:** `{target}`  ",
            f"> **Tekshiruv turi:** {'Veb-sayt / Tarmoq diagnostikasi' if scan_type == 'website' else 'Statik fayl / Mobil manifest tahlili'}  ",
            f"> **Sana va vaqt:** {timestamp}  ",
            f"> **Umumiy xavfsizlik bali:** **{score} / 100** (Daraja: **{grade}**)",
            "",
            "---",
            "",
            "## 📊 1. Qisqacha xulosa",
            "",
            "| Xavf darajasi | Topilgan kamchiliklar soni |",
            "| :--- | :---: |",
            f"| 🔴 Yuqori (High) | **{counts.get('high', 0)}** |",
            f"| 🟠 O'rta (Medium) | **{counts.get('medium', 0)}** |",
            f"| 🟡 Past (Low) | **{counts.get('low', 0)}** |",
            f"| ✅ Muvaffaqiyatli tekshiruvlar | **{len(passed)}** |",
            "",
        ])
    else:
        lines.extend([
            f"# 🛡️ CloudSec Audit — Security Diagnostic Report",
            "",
            f"> **Target:** `{target}`  ",
            f"> **Scan Type:** {'Website / Network Passive Audit' if scan_type == 'website' else 'Static File / Mobile Manifest Analysis'}  ",
            f"> **Timestamp:** {timestamp}  ",
            f"> **Overall Security Score:** **{score} / 100** (Grade: **{grade}**)",
            "",
            "---",
            "",
            "## 📊 1. Executive Summary",
            "",
            "| Severity Level | Findings Count |",
            "| :--- | :---: |",
            f"| 🔴 High | **{counts.get('high', 0)}** |",
            f"| 🟠 Medium | **{counts.get('medium', 0)}** |",
            f"| 🟡 Low | **{counts.get('low', 0)}** |",
            f"| ✅ Passed Checks | **{len(passed)}** |",
            "",
        ])

    # --- Technical Overview ---
    if scan_type == "website":
        dns_info = details.get("dns", {})
        ssl_info = details.get("ssl", {})
        ports_info = details.get("ports", {})
        http_info = details.get("http", {})

        if lang == "uz":
            lines.extend([
                "## 🌐 2. Texnik diagnostika ma'lumotlari",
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
                "",
                "### HTTP Security Headers",
                "| Sarlavha (Header) | Holati | Qiymati |",
                "| :--- | :---: | :--- |",
            ])
        else:
            lines.extend([
                "## 🌐 2. Technical Diagnostics",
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
                "## 📱 2. Fayl ma'lumotlari",
                "",
                f"- **Fayl nomi:** `{details.get('filename', target)}`",
                f"- **Aniqlangan turi:** {details.get('detected_type', 'Noma’lum')}",
                f"- **Hajmi:** {details.get('size_bytes', 0)} bayt ({details.get('line_count', 0)} qator)",
                "",
            ])
        else:
            lines.extend([
                "## 📱 2. File Metadata",
                "",
                f"- **Filename:** `{details.get('filename', target)}`",
                f"- **Detected Type:** {details.get('detected_type', 'Unknown')}",
                f"- **Size:** {details.get('size_bytes', 0)} bytes ({details.get('line_count', 0)} lines)",
                "",
            ])

    # --- Detailed Findings ---
    lines.append("## 🔍 3. Aniqlangan kamchiliklar va tuzatish yo'riqnomasi" if lang == "uz" else "## 🔍 3. Findings & Remediation Guide")
    lines.append("")

    if not findings:
        lines.append(
            "🎉 **Ajoyib!** Ushbu passiv tekshiruv davomida jiddiy xavfsizlik kamchiliklari aniqlanmadi."
            if lang == "uz"
            else "🎉 **Great job!** No security issues were detected during this passive check."
        )
        lines.append("")
    else:
        for idx, item in enumerate(findings, start=1):
            sev = sev_map.get(item.get("severity", "low"), item.get("severity", "low"))
            title = item.get("title_uz" if lang == "uz" else "title_en", "")
            why = item.get("why_uz" if lang == "uz" else "why_en", "")
            fix = item.get("fix_uz" if lang == "uz" else "fix_en", "")
            fix_code = item.get("fix_code", "")
            category = item.get("category", "")

            lines.append(f"### {idx}. {title}")
            lines.append("")
            if lang == "uz":
                lines.append(f"- **Kategoriya:** {category}")
                lines.append(f"- **Xavf darajasi:** {sev}")
                lines.append(f"- **Nima uchun xavfli?** {why}")
                lines.append(f"- **Qanday tuzatish kerak?** {fix}")
            else:
                lines.append(f"- **Category:** {category}")
                lines.append(f"- **Severity:** {sev}")
                lines.append(f"- **Why is it dangerous?** {why}")
                lines.append(f"- **How to fix:** {fix}")

            if fix_code:
                lines.extend(["", "```bash", fix_code, "```"])
            lines.append("")

    # --- Passed Checks ---
    if passed:
        lines.append("## ✅ 4. Ijobiy natijalar" if lang == "uz" else "## ✅ 4. Passed Controls")
        lines.append("")
        for p in passed:
            lines.append(f"- {p.get(lang, p.get('uz', ''))}")
        lines.append("")

    # --- Footer / Ethics Disclaimer ---
    lines.extend([
        "---",
        "",
        "## ⚖️ Xavfsizlik va Etika Eslatmasi (CloudSec Audit)" if lang == "uz" else "## ⚖️ Security & Ethics Disclaimer (CloudSec Audit)",
        "",
        (
            "Ushbu hisobot **CloudSec Audit** (AWS Academy Cloud Foundations yakuniy mustaqil ishi) tomonidan faqat **xavfsiz va passiv diagnostika** asosida yaratildi. "
            "Ilova faqat o'zingizga tegishli tizimlarni tekshirish uchun mo'ljallangan. "
            "**Roadmap v2:** Bank va moliyaviy tizimlar uchun DNS TXT yozuvi orqali domen egaligini tasdiqlash mexanizmi rejalashtirilgan."
            if lang == "uz"
            else "This report was generated by **CloudSec Audit** (AWS Academy Cloud Foundations Capstone Project) using **safe, passive diagnostics only**. "
            "Use this tool exclusively on systems you own or have explicit authorization to test. "
            "**Roadmap v2:** DNS TXT ownership verification for banking and financial systems."
        ),
        "",
    ])

    return "\n".join(lines)
