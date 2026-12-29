"use strict";

let currentReadme = "";
let currentTarget = "report";
let selectedFile = null;
let currentMode = "passive";
const verifiedTokens = {}; // domain -> signed verification proof
let lastVerifyData = null;
let lastResult = null; // kept so results can be redrawn when the language changes

// Localized finding field (title_ru, why_en, ...), falling back to English, then Uzbek.
function pick(obj, name, lang) {
  return obj[`${name}_${lang}`] || obj[`${name}_en`] || obj[`${name}_uz`] || "";
}

const I18N = {
  uz: {
    subtitle: "Passiv Xavfsizlik va Tarmoq Diagnostikasi",
    heroTitle: "Xavfsiz va Passiv CloudSec Diagnostika",
    heroDesc:
      "Veb-saytingiz (DNS, SSL/TLS, HTTP Security Headers, 80/443 portlar) yoki mobil/konfiguratsiya fayllaringizni xavfsiz tekshiring va 1 tugma bilan tayyor <code>README.md</code> hisobotini yuklab oling.",
    tabWeb: "🌐 Veb-sayt / URL Tekshiruvi",
    tabFile: "📱 Mobil / Fayl Statik Tahlili",
    modeLabel: "Tekshiruv rejimi:",
    modePassive: "Passiv",
    modeActive: "🔐 Aktiv (egalik tasdiqlangan)",
    verifyTitle: "🔐 Domen egaligini tasdiqlash (Aktiv rejim)",
    verifyDesc:
      "Aktiv tekshiruvlar (ochiq fayllar, directory listing, CORS, OPTIONS, eski TLS) faqat egaligi tasdiqlangan domenlarda ishlaydi.",
    verifyStartBtn: "🔑 Token olish",
    verifyCheckBtn: "✅ Tekshirish",
    verifyDnsTitle: "1-usul: DNS TXT yozuvi",
    verifyFileTitle: "2-usul: .well-known fayli",
    copySm: "📋 Nusxalash",
    webBtn: "🔍 Tekshirishni boshlash",
    fileBtn: "🔎 Faylni tahlil qilish",
    demoBtn: "🧪 Namuna AndroidManifest sinovi",
    findingsHead: "🔍 Aniqlangan kamchiliklar va tuzatish yo'riqnomasi",
    passedHead: "✅ Muvaffaqiyatli tekshiruvlar",
    whyLabel: "Nima uchun xavfli?",
    fixLabel: "Qanday tuzatish kerak?",
    evidenceLabel: "Dalil (Evidence):",
    noIssues: "🎉 Ajoyib! Ushbu tekshiruvda jiddiy kamchiliklar aniqlanmadi.",
    sevHigh: "Yuqori",
    sevMed: "O'rta",
    sevLow: "Past",
    sevInfo: "Ma'lumot",
    passedLabel: "Muvaffaqiyatli",
    copyBtn: "📋 Markdown nusxalash",
    pdfBtn: "📄 PDF hisobot",
    gradeTitle: "Xavfsizlik bahosi",
    gradeVerdict: {"A": "A'lo: jiddiy muammo yo'q", "B": "Yaxshi: bir nechta kichik kamchilik", "C": "O'rtacha: tuzatish kerak", "D": "Yomon: xavfli kamchiliklar bor", "F": "Juda xavfli: zudlik bilan tuzating"},
    copied: "✅ Nusxalandi!",
    previewSummary: "📄 Generatsiya qilingan README.md ko'rinishini ochish",
    needVerify: "Aktiv rejim uchun avval yuqorida domen egaligini tasdiqlang.",
    verifiedOk: "✅ Domen egaligi tasdiqlandi! Endi Aktiv tekshiruvni boshlashingiz mumkin (24 soat amal qiladi).",
    placeholder: "Masalan: example.com yoki https://github.com",
    quickLabel: "Tezkor sinov:",
    dropTitle: "Faylni bu yerga tashlang yoki tanlash uchun bosing",
    dropSub: "Qo'llab-quvvatlanadi: AndroidManifest.xml, package.json, .json, .txt, .env, .xml, .yaml, .log (maks. 20 MB)",
    selectedFile: "Tanlangan fayl:",
    loadingTitle: "Passiv xavfsizlik diagnostikasi bajarilmoqda...",
    loadPassive: "DNS (A, MX, SPF, DMARC, CAA), SSL/TLS, HTTP Headers, Cookie va HTML tekshirilmoqda...",
    loadActive: "Passiv + Aktiv tekshiruvlar (Soft-404, ochiq fayllar, CORS, OPTIONS, TLS) bajarilmoqda...",
    loadFile: "Fayl statik xavfsizlik qoidalari bo'yicha tahlil qilinmoqda...",
    errNeedDomain: "Avval domen nomini kiriting (masalan: example.com).",
    errToken: "Token olishda xatolik yuz berdi.",
    errVerify: "Tasdiqlashda xatolik yuz berdi.",
    errScan: "Tekshiruvda xatolik yuz berdi.",
    errFile: "Fayl tahlilida xatolik yuz berdi.",
    errClipboard: "Clipboard-ga nusxalab bo'lmadi.",
    tDns: "🌐 DNS Yozuvlari", tSsl: "🔒 SSL/TLS Sertifikat", tPorts: "🔌 Asosiy Veb-Portlar", tFile: "📄 Fayl Ma'lumotlari",
    present: "✅ Mavjud", absent: "❌ Yo'q", valid: "✅ Yaroqli", problem: "❌ Muammo", issuer: "Emitent",
    daysLeft: "Qolgan muddat", days: "kun", protocol: "Protokol", open: "🟢 Ochiq", closed: "⚪ Yopiq",
    redirects: "✅ Yo'naltiradi", noRedirect: "⚠️ Yo'q", count: "ta", noData: "Ma'lumot olinmadi",
    fileName: "Fayl nomi", fileType: "Turi", fileSize: "Hajmi", bytes: "bayt", lines: "qator",
    explainBtn: "📍 Bu qayerda? Tinglash 🔊",
    readmeLangNote: "README.md tekshiruv vaqtida tanlangan tilda. Yangi tilda olish uchun qayta tekshiring.",
  },
  en: {
    subtitle: "Passive Security & Network Diagnostics",
    heroTitle: "Safe & Passive CloudSec Diagnostics",
    heroDesc:
      "Safely audit your website (DNS, SSL/TLS, HTTP Security Headers, Ports 80/443) or mobile/config files and download a ready-to-use <code>README.md</code> remediation report in 1 click.",
    tabWeb: "🌐 Website / URL Audit",
    tabFile: "📱 Mobile / File Static Analysis",
    modeLabel: "Scan Mode:",
    modePassive: "Passive",
    modeActive: "🔐 Active (Ownership Verified)",
    verifyTitle: "🔐 Domain Ownership Verification (Active Mode)",
    verifyDesc:
      "Active checks (exposed files, directory listing, CORS, OPTIONS, legacy TLS) run strictly on ownership-verified domains.",
    verifyStartBtn: "🔑 Get Token",
    verifyCheckBtn: "✅ Verify",
    verifyDnsTitle: "Method 1: DNS TXT Record",
    verifyFileTitle: "Method 2: .well-known File",
    copySm: "📋 Copy",
    webBtn: "🔍 Start Scan",
    fileBtn: "🔎 Analyze File",
    demoBtn: "🧪 Try Sample AndroidManifest",
    findingsHead: "🔍 Security Findings & Remediation Guide",
    passedHead: "✅ Passed Security Controls",
    whyLabel: "Why is it dangerous?",
    fixLabel: "How to fix:",
    evidenceLabel: "Evidence:",
    noIssues: "🎉 Great job! No security issues were detected in this scan.",
    sevHigh: "High",
    sevMed: "Medium",
    sevLow: "Low",
    sevInfo: "Info",
    passedLabel: "Passed",
    copyBtn: "📋 Copy Markdown",
    pdfBtn: "📄 PDF report",
    gradeTitle: "Security grade",
    gradeVerdict: {"A": "Excellent: no serious issues", "B": "Good: a few small issues", "C": "Fair: needs fixing", "D": "Poor: dangerous issues found", "F": "Critical: fix right away"},
    copied: "✅ Copied!",
    previewSummary: "📄 Preview generated README.md",
    needVerify: "Please verify domain ownership above before starting an Active scan.",
    verifiedOk: "✅ Domain ownership verified! You can now run an Active scan (valid for 24 hours).",
    placeholder: "e.g. example.com or https://github.com",
    quickLabel: "Quick test:",
    dropTitle: "Drop a file here or click to choose",
    dropSub: "Supported: AndroidManifest.xml, package.json, .json, .txt, .env, .xml, .yaml, .log (max 20 MB)",
    selectedFile: "Selected file:",
    loadingTitle: "Running passive security diagnostics...",
    loadPassive: "Checking DNS (A, MX, SPF, DMARC, CAA), SSL/TLS, HTTP headers, cookies and HTML...",
    loadActive: "Running passive + active checks (Soft-404, exposed files, CORS, OPTIONS, TLS)...",
    loadFile: "Analyzing the file against static security rules...",
    errNeedDomain: "Enter a domain first (e.g. example.com).",
    errToken: "Could not get a token.",
    errVerify: "Verification failed.",
    errScan: "The scan failed.",
    errFile: "File analysis failed.",
    errClipboard: "Could not copy to clipboard.",
    tDns: "🌐 DNS Records", tSsl: "🔒 SSL/TLS Certificate", tPorts: "🔌 Main Web Ports", tFile: "📄 File Details",
    present: "✅ Present", absent: "❌ Missing", valid: "✅ Valid", problem: "❌ Problem", issuer: "Issuer",
    daysLeft: "Days left", days: "days", protocol: "Protocol", open: "🟢 Open", closed: "⚪ Closed",
    redirects: "✅ Redirects", noRedirect: "⚠️ No", count: "", noData: "No data",
    fileName: "File name", fileType: "Type", fileSize: "Size", bytes: "bytes", lines: "lines",
    explainBtn: "📍 Where is this? Listen 🔊",
    readmeLangNote: "README.md is in the language chosen at scan time. Scan again to get it in the new language.",
  },
  ru: {
    subtitle: "Пассивная диагностика безопасности и сети",
    heroTitle: "Безопасная и пассивная диагностика CloudSec",
    heroDesc:
      "Безопасно проверьте свой сайт (DNS, SSL/TLS, HTTP Security Headers, порты 80/443) или мобильные/конфигурационные файлы и скачайте готовый отчёт <code>README.md</code> в 1 клик.",
    tabWeb: "🌐 Проверка сайта / URL",
    tabFile: "📱 Статический анализ файла",
    modeLabel: "Режим проверки:",
    modePassive: "Пассивный",
    modeActive: "🔐 Активный (владение подтверждено)",
    verifyTitle: "🔐 Подтверждение владения доменом (активный режим)",
    verifyDesc:
      "Активные проверки (открытые файлы, листинг каталогов, CORS, OPTIONS, устаревший TLS) работают только на доменах с подтверждённым владением.",
    verifyStartBtn: "🔑 Получить токен",
    verifyCheckBtn: "✅ Проверить",
    verifyDnsTitle: "Способ 1: TXT-запись DNS",
    verifyFileTitle: "Способ 2: файл .well-known",
    copySm: "📋 Копировать",
    webBtn: "🔍 Начать проверку",
    fileBtn: "🔎 Анализировать файл",
    demoBtn: "🧪 Пример AndroidManifest",
    findingsHead: "🔍 Найденные проблемы и инструкции по исправлению",
    passedHead: "✅ Успешные проверки",
    whyLabel: "Почему это опасно?",
    fixLabel: "Как исправить?",
    evidenceLabel: "Доказательство (Evidence):",
    noIssues: "🎉 Отлично! Серьёзных проблем в этой проверке не обнаружено.",
    sevHigh: "Высокий",
    sevMed: "Средний",
    sevLow: "Низкий",
    sevInfo: "Инфо",
    passedLabel: "Успешно",
    copyBtn: "📋 Копировать Markdown",
    pdfBtn: "📄 PDF-отчёт",
    gradeTitle: "Оценка безопасности",
    gradeVerdict: {"A": "Отлично: серьёзных проблем нет", "B": "Хорошо: несколько мелких недочётов", "C": "Средне: нужно исправить", "D": "Плохо: есть опасные проблемы", "F": "Критично: исправьте срочно"},
    copied: "✅ Скопировано!",
    previewSummary: "📄 Показать сгенерированный README.md",
    needVerify: "Для активного режима сначала подтвердите владение доменом выше.",
    verifiedOk: "✅ Владение доменом подтверждено! Теперь можно запустить активную проверку (действует 24 часа).",
    placeholder: "Например: example.com или https://github.com",
    quickLabel: "Быстрый тест:",
    dropTitle: "Перетащите файл сюда или нажмите, чтобы выбрать",
    dropSub: "Поддерживаются: AndroidManifest.xml, package.json, .json, .txt, .env, .xml, .yaml, .log (макс. 20 МБ)",
    selectedFile: "Выбранный файл:",
    loadingTitle: "Выполняется пассивная диагностика безопасности...",
    loadPassive: "Проверяются DNS (A, MX, SPF, DMARC, CAA), SSL/TLS, HTTP-заголовки, cookie и HTML...",
    loadActive: "Выполняются пассивные и активные проверки (Soft-404, открытые файлы, CORS, OPTIONS, TLS)...",
    loadFile: "Файл анализируется по статическим правилам безопасности...",
    errNeedDomain: "Сначала введите домен (например: example.com).",
    errToken: "Не удалось получить токен.",
    errVerify: "Ошибка при подтверждении.",
    errScan: "Ошибка при проверке.",
    errFile: "Ошибка при анализе файла.",
    errClipboard: "Не удалось скопировать в буфер обмена.",
    tDns: "🌐 DNS-записи", tSsl: "🔒 SSL/TLS-сертификат", tPorts: "🔌 Основные веб-порты", tFile: "📄 Данные файла",
    present: "✅ Есть", absent: "❌ Нет", valid: "✅ Действителен", problem: "❌ Проблема", issuer: "Издатель",
    daysLeft: "Осталось", days: "дн.", protocol: "Протокол", open: "🟢 Открыт", closed: "⚪ Закрыт",
    redirects: "✅ Перенаправляет", noRedirect: "⚠️ Нет", count: "шт.", noData: "Нет данных",
    fileName: "Имя файла", fileType: "Тип", fileSize: "Размер", bytes: "байт", lines: "строк",
    explainBtn: "📍 Где это? Слушать 🔊",
    readmeLangNote: "README.md составлен на языке, выбранном при проверке. Чтобы получить его на новом языке, проверьте ещё раз.",
  },
};

function getLang() {
  return document.getElementById("langSelect").value || "uz";
}

function updateLanguageUI() {
  const t = I18N[getLang()];
  document.getElementById("subtitleText").textContent = t.subtitle;
  document.getElementById("heroTitle").textContent = t.heroTitle;
  document.getElementById("heroDesc").innerHTML = t.heroDesc;
  document.getElementById("tabWeb").textContent = t.tabWeb;
  document.getElementById("tabFile").textContent = t.tabFile;
  document.getElementById("modeLabel").textContent = t.modeLabel;
  document.getElementById("modePassiveText").textContent = t.modePassive;
  document.getElementById("modeActiveBtn").textContent = t.modeActive;
  document.getElementById("verifyTitle").textContent = t.verifyTitle;
  document.getElementById("verifyDesc").textContent = t.verifyDesc;
  document.getElementById("verifyStartBtn").textContent = t.verifyStartBtn;
  document.getElementById("verifyCheckBtn").textContent = t.verifyCheckBtn;
  document.getElementById("verifyDnsTitle").textContent = t.verifyDnsTitle;
  document.getElementById("verifyFileTitle").textContent = t.verifyFileTitle;
  document.getElementById("copyDnsBtn").textContent = t.copySm;
  document.getElementById("copyFileBtn").textContent = t.copySm;
  document.getElementById("webScanBtn").textContent = t.webBtn;
  document.getElementById("fileScanBtn").textContent = t.fileBtn;
  document.getElementById("demoFileBtn").textContent = t.demoBtn;
  document.getElementById("findingsHeading").textContent = t.findingsHead;
  document.getElementById("passedHeading").textContent = t.passedHead;
  document.getElementById("copyBtn").textContent = t.copyBtn;
  document.getElementById("pdfBtn").textContent = t.pdfBtn;
  document.getElementById("gradeTitle").textContent = t.gradeTitle;
  document.getElementById("previewSummary").textContent = t.previewSummary;
  document.getElementById("domainInput").placeholder = t.placeholder;
  document.getElementById("quickSampleLabel").textContent = t.quickLabel;
  document.getElementById("dropTitle").textContent = t.dropTitle;
  document.getElementById("dropSub").textContent = t.dropSub;
  document.getElementById("selectedFileLabel").textContent = t.selectedFile;
  document.getElementById("loadingText").textContent = t.loadingTitle;
  if (lastResult) renderResults(lastResult, currentReadme, { scroll: false, langChanged: true });
}

function switchTab(tab) {
  document.getElementById("tabWeb").classList.toggle("active", tab === "web");
  document.getElementById("tabFile").classList.toggle("active", tab === "file");
  document.getElementById("panelWeb").classList.toggle("hidden", tab !== "web");
  document.getElementById("panelFile").classList.toggle("hidden", tab !== "file");
  hideError();
}

function setMode(mode) {
  currentMode = mode === "active" ? "active" : "passive";
  document.getElementById("modePassiveBtn").classList.toggle("active", currentMode === "passive");
  document.getElementById("modeActiveBtn").classList.toggle("active", currentMode === "active");
  document.getElementById("verifyBox").classList.toggle("hidden", currentMode !== "active");
  hideError();
}

function fillDomain(domain) {
  document.getElementById("domainInput").value = domain;
}

function showError(msg) {
  const box = document.getElementById("errorBox");
  box.textContent = "⚠️ " + msg;
  box.classList.remove("hidden");
}

function hideError() {
  document.getElementById("errorBox").classList.add("hidden");
}

function showVerifyStatus(msg, isOk) {
  const el = document.getElementById("verifyStatus");
  el.textContent = msg;
  el.classList.remove("hidden", "status-ok", "status-fail");
  el.classList.add(isOk ? "status-ok" : "status-fail");
}

function setLoading(isLoading, subtitle) {
  document.getElementById("loadingBox").classList.toggle("hidden", !isLoading);
  if (subtitle) {
    document.getElementById("loadingSub").textContent = subtitle;
  }
  document.getElementById("webScanBtn").disabled = isLoading;
  if (isLoading) {
    document.getElementById("resultsSection").classList.add("hidden");
  }
}

function handleFileSelect(file) {
  if (!file) return;
  selectedFile = file;
  document.getElementById("selectedFileName").textContent = `${file.name} (${Math.ceil(file.size / 1024)} KB)`;
  document.getElementById("fileScanBtn").disabled = false;
  hideError();
}

async function startVerification() {
  hideError();
  const target = document.getElementById("domainInput").value.trim();
  if (!target) {
    showError(I18N[getLang()].errNeedDomain);
    return;
  }
  try {
    const resp = await fetch("/api/verify/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || I18N[getLang()].errToken);

    lastVerifyData = data;
    document.getElementById("verifyDnsHost").textContent = `Host: ${data.dns_record.host} (Type: TXT)`;
    document.getElementById("verifyDnsValue").textContent = data.dns_record.value;
    document.getElementById("verifyFileUrl").textContent = `URL: ${data.file_check.url}`;
    document.getElementById("verifyFileContent").textContent = data.file_check.content;
    document.getElementById("verifyMethods").classList.remove("hidden");
    document.getElementById("verifyCheckBtn").disabled = false;
    document.getElementById("verifyStatus").classList.add("hidden");
  } catch (err) {
    showError(err.message);
  }
}

async function checkVerification() {
  hideError();
  const target = document.getElementById("domainInput").value.trim();
  if (!target) return;
  const lang = getLang();
  const t = I18N[lang];
  try {
    const resp = await fetch("/api/verify/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || t.errVerify);

    if (data.verified && data.verification) {
      verifiedTokens[data.domain] = data.verification;
      showVerifyStatus(`${t.verifiedOk} (${data.method})`, true);
    } else {
      showVerifyStatus(pick(data, "detail", lang), false);
    }
  } catch (err) {
    showError(err.message);
  }
}

async function runWebScan(e) {
  e.preventDefault();
  hideError();
  const target = document.getElementById("domainInput").value.trim();
  if (!target) return;

  const cleanHost = target.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].toLowerCase().trim();
  const proof = verifiedTokens[cleanHost] || null;
  if (currentMode === "active" && !proof) {
    showError(I18N[getLang()].needVerify);
    return;
  }

  const loadMsg = currentMode === "active" ? I18N[getLang()].loadActive : I18N[getLang()].loadPassive;

  setLoading(true, loadMsg);
  try {
    const resp = await fetch("/api/scan-web", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target,
        lang: getLang(),
        mode: currentMode,
        verification: currentMode === "active" ? proof : null,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || I18N[getLang()].errScan);
    renderResults(data.result, data.readme_md);
  } catch (err) {
    showError(err.message);
  } finally {
    setLoading(false);
  }
}

async function runFileScan() {
  if (!selectedFile) return;
  hideError();
  setLoading(true, I18N[getLang()].loadFile);
  const formData = new FormData();
  formData.append("file", selectedFile);
  formData.append("lang", getLang());
  try {
    const resp = await fetch("/api/scan-file", {
      method: "POST",
      body: formData,
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || I18N[getLang()].errFile);
    renderResults(data.result, data.readme_md);
  } catch (err) {
    showError(err.message);
  } finally {
    setLoading(false);
  }
}

async function runDemoManifestScan() {
  const sampleXml = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.cloudsec">
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.READ_SMS" />
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
  <application
      android:debuggable="true"
      android:usesCleartextTraffic="true"
      android:allowBackup="true">
      <meta-data android:name="api_key" android:value="AKIAIOSFODNN7EXAMPLE" />
  </application>
</manifest>`;
  const demoFile = new File([sampleXml], "AndroidManifest.xml", { type: "application/xml" });
  handleFileSelect(demoFile);
  await runFileScan();
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderResults(result, readmeMd, opts) {
  const lang = getLang();
  const t = I18N[lang];
  lastResult = result;
  window.CloudSecLastResult = result; // read by explain.js
  currentReadme = readmeMd;
  currentTarget = result.target || "audit";

  const { score, grade, counts } = result.summary;
  document.getElementById("scoreNum").textContent = score;
  document.getElementById("scoreGrade").textContent = `Grade ${grade}`;

  const badge = document.getElementById("gradeBadge");
  badge.className = "grade-badge grade-" + String(grade).toLowerCase();
  document.getElementById("gradeLetter").textContent = grade;
  document.getElementById("gradeTitle").textContent = t.gradeTitle;
  document.getElementById("gradeVerdict").textContent = t.gradeVerdict[grade] || "";
  document.querySelectorAll("#gradeScale span").forEach((el) => el.classList.toggle("on", el.textContent === grade));

  const circle = document.getElementById("scoreCircle");
  circle.classList.remove("score-good", "score-warn", "score-bad");
  circle.classList.add(score >= 80 ? "score-good" : score >= 55 ? "score-warn" : "score-bad");

  const modeTag = result.mode === "active" ? " [AKTIV]" : " [PASSIV]";
  document.getElementById("resTarget").textContent = result.target + modeTag;
  document.getElementById("resTimestamp").textContent = `⏱️ ${result.timestamp}`;

  document.getElementById("statPills").innerHTML = `
    <span class="pill pill-high">🔴 ${t.sevHigh}: ${counts.high || 0}</span>
    <span class="pill pill-med">🟠 ${t.sevMed}: ${counts.medium || 0}</span>
    <span class="pill pill-low">🟡 ${t.sevLow}: ${counts.low || 0}</span>
    <span class="pill pill-info">🔵 ${t.sevInfo}: ${counts.info || 0}</span>
    <span class="pill pill-pass">✅ ${t.passedLabel}: ${(result.passed || []).length}</span>
  `;

  const techBox = document.getElementById("techDetailsContainer");
  if (result.scan_type === "website") {
    const d = result.details;
    const headersRows = Object.entries(d.http.headers || {})
      .map(
        ([k, v]) => `
      <li>
        <span class="kv-key kv-key-sm mono">${escapeHtml(k)}</span>
        <span class="kv-val">${v.present ? "✅" : "❌"}</span>
      </li>
    `
      )
      .join("");

    techBox.innerHTML = `
      <div class="tech-grid">
        <div class="tech-card">
          <h3>${t.tDns}</h3>
          <ul class="kv-list">
            <li><span class="kv-key">A (IP)</span><span class="kv-val mono">${escapeHtml((d.dns.a_records || []).slice(0, 2).join(", ") || "—")}</span></li>
            <li><span class="kv-key">MX</span><span class="kv-val">${(d.dns.mx_records || []).length > 0 ? "✅ " + d.dns.mx_records.length + " " + t.count : "—"}</span></li>
            <li><span class="kv-key">SPF (TXT)</span><span class="kv-val">${d.dns.spf_present ? t.present : t.absent}</span></li>
            <li><span class="kv-key">DMARC</span><span class="kv-val">${d.dns.dmarc_present ? t.present : t.absent}</span></li>
          </ul>
        </div>
        <div class="tech-card">
          <h3>${t.tSsl}</h3>
          <ul class="kv-list">
            <li><span class="kv-key">HTTPS</span><span class="kv-val">${d.ssl.valid ? t.valid : t.problem}</span></li>
            <li><span class="kv-key">${t.issuer}</span><span class="kv-val">${escapeHtml(d.ssl.issuer || "—")}</span></li>
            <li><span class="kv-key">${t.daysLeft}</span><span class="kv-val">${d.ssl.days_remaining != null ? d.ssl.days_remaining + " " + t.days : "—"}</span></li>
            <li><span class="kv-key">${t.protocol}</span><span class="kv-val mono">${escapeHtml(d.ssl.protocol || "—")}</span></li>
          </ul>
        </div>
        <div class="tech-card">
          <h3>${t.tPorts}</h3>
          <ul class="kv-list">
            <li><span class="kv-key">Port 80 (HTTP)</span><span class="kv-val">${d.ports["80"]?.open ? t.open : t.closed}</span></li>
            <li><span class="kv-key">Port 443 (HTTPS)</span><span class="kv-val">${d.ports["443"]?.open ? t.open : t.closed}</span></li>
            <li><span class="kv-key">HTTP → HTTPS</span><span class="kv-val">${d.http.http_to_https_redirect ? t.redirects : t.noRedirect}</span></li>
            <li><span class="kv-key">HTTP Status</span><span class="kv-val mono">${escapeHtml(d.http.status_code || "—")}</span></li>
          </ul>
        </div>
        <div class="tech-card">
          <h3>🛡️ HTTP Security Headers</h3>
          <ul class="kv-list">${headersRows || `<li><span class='kv-key'>${t.noData}</span></li>`}</ul>
        </div>
      </div>
    `;
  } else {
    const m = result.details;
    techBox.innerHTML = `
      <div class="tech-grid">
        <div class="tech-card">
          <h3>${t.tFile}</h3>
          <ul class="kv-list">
            <li><span class="kv-key">${t.fileName}</span><span class="kv-val mono">${escapeHtml(m.filename)}</span></li>
            <li><span class="kv-key">${t.fileType}</span><span class="kv-val">${escapeHtml(m.detected_type)}</span></li>
            <li><span class="kv-key">${t.fileSize}</span><span class="kv-val">${m.size_bytes} ${t.bytes} (${m.line_count} ${t.lines})</span></li>
          </ul>
        </div>
      </div>
    `;
  }

  const findingsEl = document.getElementById("findingsList");
  const findings = result.findings || [];
  if (!findings.length) {
    findingsEl.innerHTML = `<div class="passed-card">${t.noIssues}</div>`;
  } else {
    findingsEl.innerHTML = findings
      .map((f, idx) => {
        const sev = f.severity || "low";
        const sevText =
          sev === "high"
            ? `🔴 ${t.sevHigh}`
            : sev === "medium"
              ? `🟠 ${t.sevMed}`
              : sev === "info"
                ? `🔵 ${t.sevInfo}`
                : `🟡 ${t.sevLow}`;
        const pillCls =
          sev === "high" ? "pill-high" : sev === "medium" ? "pill-med" : sev === "info" ? "pill-info" : "pill-low";
        const title = pick(f, "title", lang);
        const why = pick(f, "why", lang);
        const fix = pick(f, "fix", lang);
        const owaspHtml = f.owasp ? `<div class="owasp-badge">${escapeHtml(f.owasp)}</div>` : "";
        let evHtml = "";
        if (f.evidence) {
          const evReq = typeof f.evidence === "object" ? f.evidence.request || "" : "";
          let evResp = typeof f.evidence === "object" ? f.evidence.response || "" : String(f.evidence);
          if (f.title_uz && evResp === String(f.title_uz).slice(0, 200)) evResp = pick(f, "title", lang);
          evHtml = `<div class="evidence-box mono"><strong>${t.evidenceLabel}</strong> ${escapeHtml(evReq)} → ${escapeHtml(evResp)}</div>`;
        }
        return `
        <article class="finding-card sev-${sev}" data-idx="${idx}">
          <div class="finding-head">
            <div>
              <div class="finding-cat">${escapeHtml(f.category)}</div>
              <div class="finding-title">${escapeHtml(title)}</div>
              ${owaspHtml}
            </div>
            <span class="pill ${pillCls}">${sevText}</span>
          </div>
          <div class="finding-body">
            ${evHtml}
            <p><strong>${t.whyLabel}</strong> ${escapeHtml(why)}</p>
            <p><strong>${t.fixLabel}</strong> ${escapeHtml(fix)}</p>
            ${f.fix_code ? `<pre class="code-block">${escapeHtml(f.fix_code)}</pre>` : ""}
            <button type="button" class="explain-btn" aria-expanded="false">${t.explainBtn}</button>
            <div class="explain-panel hidden"></div>
          </div>
        </article>
      `;
      })
      .join("");
  }

  const passedEl = document.getElementById("passedList");
  const passed = result.passed || [];
  passedEl.innerHTML = passed.length
    ? passed.map((p) => `<li>✅ ${escapeHtml(p[lang] || p.en || p.uz)}</li>`).join("")
    : `<li>—</li>`;

  document.getElementById("readmeRaw").textContent = readmeMd;
  const note = document.getElementById("readmeLangNote");
  if (note) {
    note.textContent = t.readmeLangNote;
    note.classList.toggle("hidden", !(opts && opts.langChanged));
  }
  if (window.CloudSecCompare) window.CloudSecCompare.render(result, lang);
  const resultsEl = document.getElementById("resultsSection");
  resultsEl.classList.remove("hidden");
  if (!opts || opts.scroll !== false) resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
}

function downloadReadme() {
  if (!currentReadme) return;
  const blob = new Blob([currentReadme], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "README.md";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function copyText(text, btnEl, resetLabel) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    btnEl.textContent = I18N[getLang()].copied;
    setTimeout(() => {
      btnEl.textContent = resetLabel;
    }, 1800);
  } catch {
    showError(I18N[getLang()].errClipboard);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("langSelect").addEventListener("change", updateLanguageUI);
  document.getElementById("tabWeb").addEventListener("click", () => switchTab("web"));
  document.getElementById("tabFile").addEventListener("click", () => switchTab("file"));
  document.getElementById("modePassiveBtn").addEventListener("click", () => setMode("passive"));
  document.getElementById("modeActiveBtn").addEventListener("click", () => setMode("active"));
  document.getElementById("verifyStartBtn").addEventListener("click", startVerification);
  document.getElementById("verifyCheckBtn").addEventListener("click", checkVerification);

  document.getElementById("copyDnsBtn").addEventListener("click", (e) => {
    if (lastVerifyData) copyText(lastVerifyData.dns_record.value, e.currentTarget, I18N[getLang()].copySm);
  });
  document.getElementById("copyFileBtn").addEventListener("click", (e) => {
    if (lastVerifyData) copyText(lastVerifyData.file_check.content, e.currentTarget, I18N[getLang()].copySm);
  });

  document.getElementById("webScanForm").addEventListener("submit", runWebScan);

  document.querySelectorAll(".chip[data-domain]").forEach((chip) => {
    chip.addEventListener("click", () => fillDomain(chip.dataset.domain));
  });

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("fileInput");

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length) handleFileSelect(e.dataTransfer.files[0]);
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) handleFileSelect(fileInput.files[0]);
  });

  document.getElementById("demoFileBtn").addEventListener("click", runDemoManifestScan);
  document.getElementById("fileScanBtn").addEventListener("click", runFileScan);
  document.getElementById("downloadBtn").addEventListener("click", downloadReadme);
  document.getElementById("copyBtn").addEventListener("click", (e) => {
    copyText(currentReadme, e.currentTarget, I18N[getLang()].copyBtn);
  });
});
