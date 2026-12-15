# 🛡️ CloudSec Audit

**CloudSec Audit** — bu **AWS Academy Cloud Foundations** kursi yakuniy mustaqil ishi uchun yaratilgan **xavfsiz va passiv xavfsizlik diagnostikasi** veb-ilovasidir. Ilova FastAPI (Python) asosida yozilgan va **Render.com** bepul hostingiga joylashtirish uchun to'liq tayyorlangan.

---

## ✨ Asosiy funksiyalar (MVP)

1. **🌐 Veb-sayt / URL xavfsizlik va tarmoq tekshiruvi (passiv):**
   - **DNS yozuvlari:** `A`, `MX`, `TXT` — `SPF` va `_dmarc` (`DMARC`) yozuvlari mavjudligini tekshirish.
   - **SSL/TLS sertifikat:** HTTPS faolligi, sertifikat emitenti (Issuer), amal qilish muddati va qolgan kunlar soni.
   - **HTTP Security Headers:** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`.
   - **Asosiy veb-portlar:** faqat `80` (HTTP) va `443` (HTTPS) portlar ochiqligi hamda `HTTP → HTTPS` yo'naltirish holati (agressiv port-skanerlash qilinmaydi).

2. **📱 Mobil ilova / konfiguratsiya fayli statik tahlili:**
   - `AndroidManifest.xml`, `package.json`, `.json`, `.txt`, `.env` fayllarini xavfsiz tahlil qiladi.
   - Xavfli Android ruxsatlari (`READ_SMS`, `SEND_SMS`, `ACCESS_FINE_LOCATION`, `SYSTEM_ALERT_WINDOW` va b.), `android:debuggable="true"`, `usesCleartextTraffic="true"` hamda ochiq qolgan AWS/Google API kalitlari va parollarni aniqlaydi.

3. **📄 Avtomatik `README.md` hisobot generatsiyasi:**
   - Natijalarni O'zbek (yoki Ingliz) tilida tushunarli kartochkalarda ko'rsatadi.
   - Har bir kamchilik uchun **Muammo nomi**, **Xavf darajasi (Past/O'rta/Yuqori)**, **Nima uchun xavfli ekani** va **Qanday tuzatish kerakligi** (Nginx/Apache/DNS/Kod misollari bilan) yozilgan `README.md` faylini 1 tugma bilan yuklab olish imkoniyati.

4. **⚖️ Xavfsizlik va Etika (Roadmap v2):**
   - Faqat o'z tizimlaringizni passiv diagnostika qilish uchun mo'ljallangan.
   - **v2 reja:** bank va moliyaviy tizimlar uchun DNS `TXT` yozuvi orqali domen egaligini tasdiqlash.

---

## 📁 Loyiha tuzilmasi

```text
cloudsec-audit/
├── main.py                # FastAPI ilovasi va API endpointlar
├── scanner.py             # DNS, SSL/TLS, HTTP Headers, 80/443 port va statik fayl tekshiruvi
├── report_generator.py    # Avtomatik README.md hisobot generatori (UZ / EN)
├── templates/
│   └── index.html         # Zamonaviy dark/cybersecurity interfeys (HTML/CSS/JS)
├── requirements.txt       # Python kutubxonalari
├── Procfile               # Render.com ishga tushirish buyrug'i
└── README.md              # Loyiha hujjati
```

---

## 🚀 Mahalliy kompyuterda (Local) ishga tushirish

1. Loyiha papkasiga o'ting:
   ```bash
   cd cloudsec-audit
   ```

2. Virtual muhit yarating va faollashtiring:
   - **Windows (PowerShell):**
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```
   - **Linux / macOS:**
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```

3. Kutubxonalarni o'rnating:
   ```bash
   pip install -r requirements.txt
   ```

4. Serverni ishga tushiring:
   ```bash
   uvicorn main:app --reload
   ```

5. Brauzerda oching: `http://127.0.0.1:8000`

---

## ☁️ Render.com (Bepul hosting) ga joylashtirish

1. Loyihani GitHub repozitoriysiga yuklang (`git init`, `git add .`, `git commit`, `git push`).
2. [Render.com](https://render.com) saytiga kiring va **New → Web Service** tugmasini bosing.
3. GitHub repozitoriyingizni tanlang va quyidagi sozlamalarni kiriting:
   - **Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Instance Type:** `Free`
4. **Create Web Service** tugmasini bosing — bir necha daqiqada saytingiz `https://<nomi>.onrender.com` manzilida ishga tushadi!
