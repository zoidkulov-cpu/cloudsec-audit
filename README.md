# 🛡️ CloudSec Audit

**CloudSec Audit** — **AWS Academy Cloud Foundations** kursi yakuniy mustaqil ishi uchun yaratilgan **xavfsiz passiv va egalik-tasdiqlangan aktiv xavfsizlik diagnostikasi** veb-ilovasi. FastAPI (Python) asosida qurilgan va **Render.com** da joylashtirish uchun tayyor.

---

## 🎬 Video: sayt qanday ishlaydi

Avval ataylab zaif qilingan test sayti (TestLab), keyin haqiqiy saytlar (faqat passiv rejimda) tekshiriladi. Aktiv rejim uchun tokenni qayerdan olish, qayerga qo'yish va sayt uni qanday tekshirishi ham ko'rsatilgan. Har bir video taxminan 3,5 daqiqa.

| 🇺🇿 O'zbekcha | 🇷🇺 Русский | 🇬🇧 English |
| :---: | :---: | :---: |
| [![O'zbekcha video](docs/video/cloudsec-audit-uz.jpg)](docs/video/cloudsec-audit-uz.mp4) | [![Видео на русском](docs/video/cloudsec-audit-ru.jpg)](docs/video/cloudsec-audit-ru.mp4) | [![English video](docs/video/cloudsec-audit-en.jpg)](docs/video/cloudsec-audit-en.mp4) |

---

## ✨ Asosiy funksiyalar

### 1. 🌐 Veb-sayt Passiv Diagnostikasi (barcha domenlar uchun)
- **SSRF himoyasi (`safe_get`):** har bir so'rov va redirect qadamida (maks. 5 ta) `socket.getaddrinfo` orqali barcha IPv4 va IPv6 manzillar tekshiriladi (`private`, `loopback`, `link-local`, `reserved`, `multicast`, `unspecified`, `169.254.169.254` bloklanadi; faqat `http`/`https` va `80`/`443` portlar).
- **DNS yozuvlari:** `A`, `MX`, `TXT` (`SPF`), `_dmarc` (`DMARC`, RFC 7489 bo'yicha asosiy domen merosi bilan), `CAA` va `DNSSEC` (`DNSKEY`).
- **SSL/TLS sertifikat:** HTTPS faolligi, emitent (Issuer), amal qilish muddati, qolgan kunlar va protokol (`TLSv1.3`).
- **HTTP Security Headers (borligi + sifati):** `Strict-Transport-Security` (`max-age`), `Content-Security-Policy` (`unsafe-inline`/`unsafe-eval`/`*`/`default-src`/`frame-ancestors`), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, hamda `Server`/`X-Powered-By` versiya oshkor bo'lishi.
- **Cookie bayroqlari:** `Set-Cookie` da `Secure`, `HttpOnly`, `SameSite` tekshiruvi (cookie qiymatlari hech qachon hisobotga yozilmaydi).
- **Qo'shimcha passiv tekshiruvlar:** `/.well-known/security.txt`, HTTPS sahifada Mixed Content (`src="http://..."`), hamda eskirgan JS kutubxonalari (`jQuery < 3.5.0`, `Bootstrap < 4.3.1`, `AngularJS < 1.8.0`).

### 2. 🔐 Domen Egaligini Tasdiqlash va Aktiv Rejim
- **Holatsiz HMAC-SHA256 token:** `POST /api/verify/start` domen uchun 24 belgili token yaratadi; `POST /api/verify/check` quyidagi ikki usuldan birini tekshiradi:
  1. **DNS TXT:** `cloudsec-verify=<token>`
  2. **Fayl:** `https://<domain>/.well-known/cloudsec-verify.txt`
- Tasdiqlangach **24 soatlik** imzolangan `verification` tokeni beriladi; unsiz `mode="active"` so'rovlariga `403 Forbidden` qaytadi.
- **Aktiv tekshiruvlar (maks. 25 HTTP so'rov, ≥200 ms pauza, 5s timeout, 4 KB stream limit, faqat `GET`/`HEAD`/`OPTIONS`):**
  1. Soft-404 bazasi (`/cloudsec-<random>.txt`)
  2. Ochiq maxfiy fayllar (`/.git/HEAD`, `/.git/config`, `/.env`, `/.DS_Store`, `/backup.zip`, `/backup.sql`, `/db.sql`, `/config.php.bak`, `/wp-config.php.bak`, `/phpinfo.php`, `/server-status`)
  3. Directory listing (`/images/`, `/uploads/`, `/assets/`, `/static/`)
  4. CORS siyosati tekshiruvi (`Origin: https://cloudsec-audit-test.example`)
  5. `OPTIONS /` orqali `Allow` metodlari (`TRACE`, `PUT`, `DELETE` — o'zini yubormasdan)
  6. Eski TLS (≤ TLS 1.1) qo'llab-quvvatlanishi tekshiruvi

### 3. 📱 Mobil / Konfiguratsiya Fayli Statik Tahlili (maks. 20 MB)
- `AndroidManifest.xml` (`defusedxml` bilan xavfsiz XML tahlil), `package.json`, `.json`, `.env`, `.txt`, `.yaml`, `.xml`, `.log` fayllarida xavfli ruxsatlar, debug rejimi va ochiq AWS/Google API kalitlari hamda parollarni aniqlaydi.

### 4. 📄 OWASP Top 10 `README.md` Hisobot va Ball Tizimi
- Har bir topilmada `owasp` toifasi va maskalangan `evidence` (so'rov + qisqa javob) mavjud.
- **Ball formulasi:** `high: -20`, `medium: -8`, `low: -3`, `info: 0` (bitta toifadan jami ayirma ko'pi bilan `-30`).
- Hisobot tuzilmasi: Executive Summary, **Birinchi navbatda tuzating**, Texnik diagnostika, OWASP Top 10 bo'yicha topilmalar, Muvaffaqiyatli tekshiruvlar, Etika va cheklovlar.

---

## 📁 Arxitektura va Loyiha Tuzilmasi

```text
cloudsec-audit/
├── main.py                # FastAPI ilovasi, slowapi rate limit (5/min), qat'iy CSP, API endpointlar
├── scanner.py             # SSRF-xavfsiz safe_get, DNS/SSL/Headers/Portlar va statik fayl skaneri
├── verification.py        # HMAC-SHA256 domen egaligini tasdiqlash va 24 soatlik token
├── active_checks.py       # Kengaytirilgan passiv va tasdiqlangan aktiv tekshiruvlar
├── report_generator.py    # OWASP Top 10 guruhlangan README.md hisobot generatori (UZ / EN)
├── templates/
│   └── index.html         # Qat'iy CSP ga mos (inline JS/CSS siz) interfeys
├── static/
│   ├── style.css          # Dark/cybersecurity stillari
│   └── app.js             # Frontend mantiqi (addEventListener, Aktiv rejim oynasi)
├── tests/
│   └── test_cloudsec.py   # Pytest testlari (SSRF, HMAC, Soft-404, API moslik)
├── requirements.txt       # Pinned Python kutubxonalari
├── Procfile               # Render.com ishga tushirish buyrug'i
└── README.md              # Loyiha hujjati
```

---

## ⚙️ Muhit o'zgaruvchilari (Environment Variables)

| O'zgaruvchi | Majburiymi | Tavsifi |
| :--- | :---: | :--- |
| `SECRET_KEY` | Ha (Production) | Domen egaligini tasdiqlash tokenlari uchun HMAC-SHA256 maxfiy kaliti. O'rnatilmasa dev uchun vaqtinchalik tasodifiy kalit yaratiladi (ogohlantirish bilan). |
| `PORT` | Ixtiyoriy | Server porti (standart: `8000`; Render.com avtomatik beradi). |

---

## 🚀 Mahalliy kompyuterda ishga tushirish va testlar

```powershell
cd C:\Users\zoidk\.gemini\antigravity\scratch\cloudsec-audit
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Ixtiyoriy: SECRET_KEY o'rnatish
$env:SECRET_KEY="kuchli-tasodifiy-maxfiy-kalit"

# Serverni ishga tushirish
uvicorn main:app --host 127.0.0.1 --port 8000
```

Testlarni ishga tushirish (`pytest` va `httpx` o'rnatilgan muhitda):
```powershell
pip install pytest httpx
pytest -v
```

---

## ⚖️ Etika va Xavfsizlik Qoidalari
- Hech qanday buzuvchi so'rov (`POST`/`PUT`/`DELETE` ekspluatatsiya, parol tanlash, fuzzing, SQLi/XSS payload, 80/443 dan boshqa port-skanerlash) yuborilmaydi.
- Aktiv tekshiruvlar **faqat egasi tasdiqlangan domenlarda** ishlaydi.
- Ilova faqat o'zingizga tegishli yoki yozma ruxsat berilgan tizimlarni diagnostika qilish uchun mo'ljallangan.
