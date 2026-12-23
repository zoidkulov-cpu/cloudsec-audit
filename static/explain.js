// "Where is this?" explanations for findings, in the page's current language (uz / en / ru).
// Clicking a finding card's button opens a panel that says, in plain words:
//   where the problem was found, what it means, where it is fixed, and what the OWASP code means.
(function () {
  "use strict";

  var L = {
    uz: { where: "📍 Qayerda topildi", plain: "💡 Oddiy tilda", fixWhere: "🛠 Qayerda tuzatiladi", owasp: "🏷 OWASP kodi", request: "Tekshirilgan so'rov:", answer: "Javob:", hide: "✖ Yopish" },
    en: { where: "📍 Where it was found", plain: "💡 In plain words", fixWhere: "🛠 Where to fix it", owasp: "🏷 OWASP code", request: "Request checked:", answer: "Response:", hide: "✖ Close" },
    ru: { where: "📍 Где обнаружено", plain: "💡 Простыми словами", fixWhere: "🛠 Где исправлять", owasp: "🏷 Код OWASP", request: "Проверенный запрос:", answer: "Ответ:", hide: "✖ Закрыть" },
  };

  // Plain-language text per group of findings.
  var G = {
    header: {
      where: {
        uz: "Saytingiz brauzerga yuboradigan HTTP javob sarlavhalarida (headers). Ular sahifada ko'rinmaydi, lekin har bir javob bilan birga keladi.",
        en: "In the HTTP response headers your site sends to the browser. They are not visible on the page but come with every response.",
        ru: "В HTTP-заголовках ответа, которые сайт отправляет браузеру. На странице их не видно, но они приходят с каждым ответом.",
      },
      fixWhere: {
        uz: "Veb-server sozlamalarida (Nginx: `add_header`, Apache: `Header set`), hosting/CDN panelida (Cloudflare, AWS CloudFront «Response headers policy», Render) yoki ilova kodidagi middleware'da.",
        en: "In the web server config (Nginx `add_header`, Apache `Header set`), in your hosting/CDN panel (Cloudflare, AWS CloudFront response headers policy, Render), or in an app middleware.",
        ru: "В настройках веб-сервера (Nginx `add_header`, Apache `Header set`), в панели хостинга/CDN (Cloudflare, AWS CloudFront response headers policy, Render) или в middleware приложения.",
      },
    },
    ssl: {
      where: {
        uz: "443-portdagi SSL/TLS sertifikatda, ya'ni brauzer manzil satridagi qulf belgisi ortidagi sertifikatda.",
        en: "In the SSL/TLS certificate on port 443, the one behind the padlock in the browser's address bar.",
        ru: "В SSL/TLS-сертификате на порту 443 — том, что стоит за значком замка в адресной строке.",
      },
      fixWhere: {
        uz: "Sertifikat o'rnatilgan joyda: hosting paneli, CDN (Cloudflare, CloudFront + AWS ACM) yoki serverda Certbot (Let's Encrypt).",
        en: "Where the certificate is installed: your hosting panel, CDN (Cloudflare, CloudFront + AWS ACM) or Certbot (Let's Encrypt) on the server.",
        ru: "Там, где установлен сертификат: панель хостинга, CDN (Cloudflare, CloudFront + AWS ACM) или Certbot (Let's Encrypt) на сервере.",
      },
    },
    redirect: {
      where: {
        uz: "Saytning `http://` (80-port) manzilida: u foydalanuvchini `https://` ga avtomatik o'tkazmayapti.",
        en: "At the site's `http://` address (port 80): it does not send visitors on to `https://`.",
        ru: "По адресу сайта `http://` (порт 80): он не перенаправляет посетителей на `https://`.",
      },
      fixWhere: {
        uz: "Veb-server sozlamasida (80-port uchun 301 redirect) yoki hosting/CDN'da «Always use HTTPS» / «Redirect HTTP to HTTPS» tugmasida.",
        en: "In the web server config (a 301 redirect for port 80) or the hosting/CDN switch called \"Always use HTTPS\" / \"Redirect HTTP to HTTPS\".",
        ru: "В настройках веб-сервера (редирект 301 для порта 80) или в переключателе хостинга/CDN «Always use HTTPS» / «Redirect HTTP to HTTPS».",
      },
    },
    dns: {
      where: {
        uz: "Domeningizning DNS yozuvlarida (internetdagi «telefon kitobi»). Bu sayt kodida emas, domen sozlamalarida.",
        en: "In your domain's DNS records (the internet's \"phone book\"). This is not in the site's code but in the domain settings.",
        ru: "В DNS-записях домена («телефонной книге» интернета). Это не в коде сайта, а в настройках домена.",
      },
      fixWhere: {
        uz: "Domen sotib olingan joyda (registrator) yoki DNS provayder panelida: Cloudflare, AWS Route 53 va hokazo.",
        en: "Where you bought the domain (registrar) or in your DNS provider's panel: Cloudflare, AWS Route 53 and so on.",
        ru: "Там, где куплен домен (регистратор), или в панели DNS-провайдера: Cloudflare, AWS Route 53 и т. д.",
      },
    },
    cookie: {
      where: {
        uz: "Sayt brauzerga yuboradigan `Set-Cookie` sarlavhasida: cookie fayllarda himoya bayroqlari yo'q.",
        en: "In the `Set-Cookie` header the site sends: the cookies are missing protection flags.",
        ru: "В заголовке `Set-Cookie`, который отправляет сайт: у cookie нет защитных флагов.",
      },
      fixWhere: {
        uz: "Ilova kodida, cookie o'rnatiladigan joyda (login, sessiya), yoki freymvork sozlamasida (masalan, `SESSION_COOKIE_SECURE`).",
        en: "In the app code where the cookie is set (login, session), or in the framework settings (for example `SESSION_COOKIE_SECURE`).",
        ru: "В коде приложения, где устанавливается cookie (вход, сессия), или в настройках фреймворка (например, `SESSION_COOKIE_SECURE`).",
      },
    },
    securitytxt: {
      where: {
        uz: "Saytda `/.well-known/security.txt` manzilida fayl yo'q.",
        en: "There is no file at `/.well-known/security.txt` on the site.",
        ru: "На сайте нет файла по адресу `/.well-known/security.txt`.",
      },
      fixWhere: {
        uz: "Sayt fayllari ichida `.well-known` papkasini ochib, `security.txt` faylini qo'ying (Contact va Expires qatorlari bilan).",
        en: "Add a `.well-known` folder to your site files and put a `security.txt` file in it (with Contact and Expires lines).",
        ru: "Создайте в файлах сайта папку `.well-known` и положите в неё `security.txt` (со строками Contact и Expires).",
      },
    },
    html: {
      where: {
        uz: "Sahifaning HTML kodida: `<script>` yoki `src=\"http://...\"` qatorlarida.",
        en: "In the page's HTML: in `<script>` tags or `src=\"http://...\"` attributes.",
        ru: "В HTML-коде страницы: в тегах `<script>` или атрибутах `src=\"http://...\"`.",
      },
      fixWhere: {
        uz: "Sayt shablonlarida (HTML fayllar) yoki kutubxonalar ro'yxatida (package.json, CDN havolalari).",
        en: "In the site templates (HTML files) or the list of libraries (package.json, CDN links).",
        ru: "В шаблонах сайта (HTML-файлы) или в списке библиотек (package.json, ссылки на CDN).",
      },
    },
    exposed: {
      where: {
        uz: "Saytda hamma ochib yuklab olishi mumkin bo'lgan maxfiy fayl yoki papka bor (manzil pastdagi so'rovda).",
        en: "The site has a private file or folder that anyone can open or download (the address is in the request below).",
        ru: "На сайте есть закрытый файл или папка, которые может открыть или скачать любой (адрес — в запросе ниже).",
      },
      fixWhere: {
        uz: "Serverdagi sayt papkasidan (webroot) o'sha faylni o'chiring va veb-server sozlamasida `.git`, `.env`, zaxira fayllarga kirishni yoping.",
        en: "Delete that file from the site folder on the server (webroot) and block access to `.git`, `.env` and backup files in the web server config.",
        ru: "Удалите этот файл из папки сайта на сервере (webroot) и закройте доступ к `.git`, `.env` и бэкапам в настройках веб-сервера.",
      },
    },
    dirlisting: {
      where: {
        uz: "Papka manzili ochilganda server ichidagi barcha fayllar ro'yxatini ko'rsatyapti.",
        en: "Opening the folder's address shows a list of every file inside it.",
        ru: "При открытии адреса папки сервер показывает список всех файлов в ней.",
      },
      fixWhere: {
        uz: "Veb-server sozlamasida: Nginx'da `autoindex off;`, Apache'da `Options -Indexes`.",
        en: "In the web server config: `autoindex off;` in Nginx, `Options -Indexes` in Apache.",
        ru: "В настройках веб-сервера: `autoindex off;` в Nginx, `Options -Indexes` в Apache.",
      },
    },
    cors: {
      where: {
        uz: "Sayt javobidagi `Access-Control-Allow-Origin` sarlavhasida: u begona saytlarga ma'lumot o'qishga ruxsat beryapti.",
        en: "In the `Access-Control-Allow-Origin` response header: it lets other websites read your data.",
        ru: "В заголовке ответа `Access-Control-Allow-Origin`: он разрешает чужим сайтам читать ваши данные.",
      },
      fixWhere: {
        uz: "Ilova kodidagi CORS sozlamasida (masalan, FastAPI `CORSMiddleware`, Express `cors()`): faqat ishonchli manzillarni ro'yxatga yozing.",
        en: "In the app's CORS settings (for example FastAPI `CORSMiddleware`, Express `cors()`): list only trusted origins.",
        ru: "В настройках CORS приложения (например, FastAPI `CORSMiddleware`, Express `cors()`): укажите только доверенные адреса.",
      },
    },
    methods: {
      where: {
        uz: "Server `OPTIONS` so'roviga javobida xavfli metodlarni (`PUT`, `DELETE`, `TRACE`) ruxsat etilgan deb ko'rsatyapti.",
        en: "The server's reply to an `OPTIONS` request lists risky methods (`PUT`, `DELETE`, `TRACE`) as allowed.",
        ru: "В ответе на запрос `OPTIONS` сервер указывает опасные методы (`PUT`, `DELETE`, `TRACE`) как разрешённые.",
      },
      fixWhere: {
        uz: "Veb-server yoki ilova marshrutlarida keraksiz metodlarni o'chiring.",
        en: "Turn off the unneeded methods in the web server or the app's routes.",
        ru: "Отключите ненужные методы в веб-сервере или в маршрутах приложения.",
      },
    },
    tls: {
      where: {
        uz: "443-portdagi shifrlash sozlamasida: server eski TLS 1.0/1.1 protokollarini qabul qilyapti.",
        en: "In the encryption settings on port 443: the server accepts old TLS 1.0/1.1.",
        ru: "В настройках шифрования на порту 443: сервер принимает устаревшие TLS 1.0/1.1.",
      },
      fixWhere: {
        uz: "Veb-server (`ssl_protocols TLSv1.2 TLSv1.3;`) yoki CDN sozlamasida «Minimum TLS version = 1.2».",
        en: "In the web server (`ssl_protocols TLSv1.2 TLSv1.3;`) or the CDN setting \"Minimum TLS version = 1.2\".",
        ru: "В веб-сервере (`ssl_protocols TLSv1.2 TLSv1.3;`) или в настройке CDN «Minimum TLS version = 1.2».",
      },
    },
    android: {
      where: {
        uz: "Yuklangan `AndroidManifest.xml` faylida: `<application>` tegida yoki `<uses-permission>` qatorlarida.",
        en: "In the uploaded `AndroidManifest.xml`: in the `<application>` tag or the `<uses-permission>` lines.",
        ru: "В загруженном `AndroidManifest.xml`: в теге `<application>` или в строках `<uses-permission>`.",
      },
      fixWhere: {
        uz: "Android loyihasida `app/src/main/AndroidManifest.xml` faylini tahrirlab, ilovani qayta yig'ing (build).",
        en: "Edit `app/src/main/AndroidManifest.xml` in the Android project and rebuild the app.",
        ru: "Отредактируйте `app/src/main/AndroidManifest.xml` в Android-проекте и пересоберите приложение.",
      },
    },
    deps: {
      where: {
        uz: "Yuklangan `package.json` faylidagi `dependencies` bo'limida: versiya o'rnida `*` yoki `latest` yozilgan.",
        en: "In the `dependencies` section of the uploaded `package.json`: the version is `*` or `latest`.",
        ru: "В разделе `dependencies` загруженного `package.json`: вместо версии указано `*` или `latest`.",
      },
      fixWhere: {
        uz: "`package.json` da aniq versiyalarni yozing va `package-lock.json` faylini repoga qo'shing.",
        en: "Write exact versions in `package.json` and commit `package-lock.json`.",
        ru: "Укажите точные версии в `package.json` и добавьте `package-lock.json` в репозиторий.",
      },
    },
    secret: {
      where: {
        uz: "Yuklangan fayl matnining ichida: kalit, parol yoki token ochiq yozilgan (namuna yashirilgan holda «Nima uchun xavfli?» qatorida).",
        en: "Inside the uploaded file's text: a key, password or token is written in plain text (a masked sample is in the \"Why\" line).",
        ru: "Внутри текста загруженного файла: ключ, пароль или токен записан открытым текстом (замаскированный пример — в строке «Почему»).",
      },
      fixWhere: {
        uz: "Avval kalitni o'sha xizmat panelida bekor qiling (AWS IAM, Google Cloud), keyin uni koddan olib, muhit o'zgaruvchisi yoki AWS Secrets Manager'ga o'tkazing.",
        en: "First revoke the key in that service's console (AWS IAM, Google Cloud), then move it out of the code into an environment variable or AWS Secrets Manager.",
        ru: "Сначала отзовите ключ в консоли сервиса (AWS IAM, Google Cloud), затем уберите его из кода в переменную окружения или AWS Secrets Manager.",
      },
    },
    httpurls: {
      where: {
        uz: "Yuklangan fayl ichidagi `http://` bilan boshlanadigan havolalarda.",
        en: "In links inside the uploaded file that start with `http://`.",
        ru: "В ссылках внутри загруженного файла, начинающихся с `http://`.",
      },
      fixWhere: {
        uz: "O'sha fayldagi barcha `http://` havolalarni `https://` ga almashtiring.",
        en: "Change every `http://` link in that file to `https://`.",
        ru: "Замените все ссылки `http://` в этом файле на `https://`.",
      },
    },
    other: {
      where: {
        uz: "Pastdagi so'rov va javobda ko'rsatilgan joyda.",
        en: "At the place shown in the request and response below.",
        ru: "В месте, указанном в запросе и ответе ниже.",
      },
      fixWhere: {
        uz: "«Qanday tuzatish kerak?» qatoridagi yo'riqnoma bo'yicha.",
        en: "Follow the \"How to fix\" line above.",
        ru: "Следуйте строке «Как исправить?» выше.",
      },
    },
  };

  // What each problem means, in everyday words. Keyed by finding id (or its prefix).
  var PLAIN = {
    missing_header_strict_transport_security: {
      uz: "HSTS brauzerga «bu saytni doim faqat HTTPS orqali och» deb aytadi. Usiz kimdir umumiy Wi-Fi'da ulanishni shifrlanmagan HTTP'ga tushirib, ma'lumotni ko'rishi mumkin.",
      en: "HSTS tells the browser \"always open this site over HTTPS only\". Without it, someone on public Wi-Fi can downgrade the connection to plain HTTP and read data.",
      ru: "HSTS говорит браузеру «всегда открывай этот сайт только по HTTPS». Без него в общественном Wi-Fi соединение можно понизить до HTTP и прочитать данные.",
    },
    missing_header_content_security_policy: {
      uz: "CSP — sahifada qaysi skriptlar ishlashi mumkinligi ro'yxati. Usiz xaker sahifaga o'z skriptini qo'shsa (XSS), u bemalol ishlaydi.",
      en: "CSP is a list of which scripts may run on the page. Without it, if an attacker injects a script (XSS), it simply runs.",
      ru: "CSP — это список скриптов, которым разрешено работать на странице. Без него внедрённый злоумышленником скрипт (XSS) просто выполнится.",
    },
    missing_header_x_frame_options: {
      uz: "Bu sarlavha saytingizni boshqa sayt ichiga (iframe) yashirincha qo'yishni taqiqlaydi. Usiz foydalanuvchini ko'rinmas tugmani bosishga aldash mumkin (clickjacking).",
      en: "This header stops other sites from hiding your site inside an iframe. Without it, users can be tricked into clicking invisible buttons (clickjacking).",
      ru: "Этот заголовок запрещает встраивать ваш сайт в чужой (iframe). Без него пользователя можно обманом заставить нажать невидимую кнопку (clickjacking).",
    },
    missing_header_x_content_type_options: {
      uz: "Brauzerga fayl turini «taxmin qilma» deydi. Usiz rasm deb yuklangan fayl skript sifatida ishga tushib ketishi mumkin.",
      en: "Tells the browser not to \"guess\" file types. Without it, a file uploaded as an image could end up running as a script.",
      ru: "Запрещает браузеру «угадывать» тип файла. Без него файл, загруженный как картинка, может выполниться как скрипт.",
    },
    missing_header_referrer_policy: {
      uz: "Foydalanuvchi boshqa saytga o'tganda, sizning sahifa manzilingiz (ichidagi tokenlar bilan) o'sha saytga yuboriladi. Bu sarlavha buni cheklaydi.",
      en: "When a user follows a link elsewhere, your page address (with any tokens in it) is sent to that site. This header limits that.",
      ru: "Когда пользователь переходит на другой сайт, туда отправляется адрес вашей страницы (с токенами в нём). Этот заголовок это ограничивает.",
    },
    missing_permissions_policy: {
      uz: "Sahifadagi begona skriptlarga kamera, mikrofon va joylashuvdan foydalanishni taqiqlaydi.",
      en: "Stops third-party scripts on the page from using the camera, microphone or location.",
      ru: "Запрещает сторонним скриптам на странице использовать камеру, микрофон и геолокацию.",
    },
    hsts_short_max_age: {
      uz: "HSTS bor, lekin juda qisqa muddatga. Muddat tugagach brauzer yana HTTP'ga ruxsat beradi.",
      en: "HSTS is there, but for too short a time. Once it runs out the browser allows HTTP again.",
      ru: "HSTS есть, но на слишком короткий срок. Когда он истекает, браузер снова допускает HTTP.",
    },
    csp_unsafe_directives: {
      uz: "CSP bor, lekin `unsafe-inline` yoki `*` kabi «hammasiga ruxsat» so'zlari uni deyarli foydasiz qiladi.",
      en: "CSP is there, but words like `unsafe-inline` or `*` (\"allow everything\") make it almost useless.",
      ru: "CSP есть, но слова вроде `unsafe-inline` или `*` («разрешить всё») делают его почти бесполезным.",
    },
    csp_missing_default_src: {
      uz: "CSP'da «qolgan hamma narsa uchun qoida» (`default-src`) yo'q, shuning uchun ko'rsatilmagan resurslar cheklanmaydi.",
      en: "CSP has no catch-all rule (`default-src`), so anything not listed is unrestricted.",
      ru: "В CSP нет общего правила (`default-src`), поэтому всё неуказанное не ограничено.",
    },
    server_version_disclosure: {
      uz: "Server o'zining aniq dasturi va versiyasini aytib qo'yyapti. Xaker shu versiyaning ma'lum zaifliklarini darhol qidiradi.",
      en: "The server announces its exact software and version. Attackers look up known flaws for that version right away.",
      ru: "Сервер сообщает точное ПО и версию. Злоумышленник сразу ищет известные уязвимости этой версии.",
    },
    ssl_: {
      uz: "Sertifikat sayt bilan brauzer orasidagi aloqani shifrlaydi. U yo'q yoki muddati o'tgan bo'lsa, brauzer «xavfli sayt» deb ogohlantiradi.",
      en: "The certificate encrypts traffic between the site and the browser. If it is missing or expired, browsers show a \"not secure\" warning.",
      ru: "Сертификат шифрует связь между сайтом и браузером. Если его нет или он истёк, браузер покажет «небезопасный сайт».",
    },
    no_https_redirect: {
      uz: "Kimdir manzilni `http://` bilan yozsa, sayt shifrlanmagan holda ochiladi. Avtomatik `https://` ga o'tkazish buni oldini oladi.",
      en: "If someone types the address with `http://`, the site opens unencrypted. An automatic redirect to `https://` prevents this.",
      ru: "Если ввести адрес с `http://`, сайт откроется без шифрования. Автоматический переход на `https://` это предотвращает.",
    },
    dns_missing_spf: {
      uz: "SPF — domeningiz nomidan qaysi serverlar email yubora olishi ro'yxati. Usiz firibgarlar sizning nomingizdan soxta xat yuborishi osonroq.",
      en: "SPF lists which servers may send email for your domain. Without it, scammers can more easily send fake mail in your name.",
      ru: "SPF — список серверов, которым разрешено отправлять почту от вашего домена. Без него мошенникам проще слать письма от вашего имени.",
    },
    dns_missing_dmarc: {
      uz: "DMARC pochta serverlariga soxta xatlarni nima qilishni (rad etish yoki spamga tashlash) aytadi.",
      en: "DMARC tells mail servers what to do with fake mail from your domain (reject it or send it to spam).",
      ru: "DMARC говорит почтовым серверам, что делать с поддельными письмами от вашего домена (отклонить или в спам).",
    },
    dns_missing_caa: {
      uz: "CAA qaysi sertifikat markazlari domeningizga sertifikat bera olishini belgilaydi.",
      en: "CAA sets which certificate authorities may issue certificates for your domain.",
      ru: "CAA определяет, какие центры сертификации могут выпускать сертификаты для вашего домена.",
    },
    dns_no_dnssec: {
      uz: "DNSSEC DNS javoblarini raqamli imzolaydi, shunda hech kim foydalanuvchini soxta IP manzilga yo'naltira olmaydi.",
      en: "DNSSEC digitally signs DNS answers so nobody can send users to a fake IP address.",
      ru: "DNSSEC подписывает DNS-ответы, чтобы никто не мог отправить пользователей на поддельный IP-адрес.",
    },
    insecure_cookie_flags: {
      uz: "Cookie — foydalanuvchi kirganini eslab qoladigan kalit. Himoya bayroqlarisiz uni o'g'irlash yoki boshqa saytdan ishlatish mumkin.",
      en: "A cookie is the key that remembers a user is logged in. Without protection flags it can be stolen or used from another site.",
      ru: "Cookie — это ключ, который помнит, что пользователь вошёл. Без защитных флагов его можно украсть или использовать с другого сайта.",
    },
    missing_security_txt: {
      uz: "Bu fayl xavfsizlik bo'yicha kim bilan bog'lanishni aytadi, shunda zaiflik topgan odam sizga xabar bera oladi.",
      en: "This file says who to contact about security, so someone who finds a flaw can tell you.",
      ru: "Этот файл сообщает, к кому обращаться по безопасности, чтобы нашедший уязвимость мог вам написать.",
    },
    mixed_content_http_src: {
      uz: "Sahifa o'zi HTTPS, lekin ichidagi rasm yoki skript `http://` orqali yuklanyapti. O'sha qismni yo'lda almashtirish mumkin.",
      en: "The page is HTTPS, but an image or script inside it loads over `http://`. That part can be swapped on the way.",
      ru: "Страница работает по HTTPS, но картинка или скрипт в ней грузятся по `http://`. Эту часть можно подменить по пути.",
    },
    outdated_js_: {
      uz: "Saytda zaifligi ma'lum bo'lgan eski JavaScript kutubxonasi ishlatilyapti.",
      en: "The site uses an old JavaScript library with known security flaws.",
      ru: "Сайт использует старую JavaScript-библиотеку с известными уязвимостями.",
    },
    active_exposed_: {
      uz: "Bu fayl faqat dasturchilar uchun edi, lekin internetda ochiq turibdi. Ichida parollar yoki kod bo'lishi mumkin.",
      en: "This file was meant only for developers but is open on the internet. It may hold passwords or code.",
      ru: "Этот файл предназначался только для разработчиков, но открыт в интернете. В нём могут быть пароли или код.",
    },
    active_dir_listing_: {
      uz: "Papka ichidagi hamma fayllar ro'yxati ko'rinib turibdi, xuddi qulfsiz shkaf kabi.",
      en: "The list of every file in the folder is visible, like an unlocked cabinet.",
      ru: "Виден список всех файлов в папке — как незапертый шкаф.",
    },
    active_cors_: {
      uz: "CORS qaysi boshqa saytlar sizning API'ingizdan ma'lumot o'qishi mumkinligini belgilaydi. Hozir bu juda keng ochiq.",
      en: "CORS sets which other sites may read data from your API. Right now it is open too widely.",
      ru: "CORS определяет, каким другим сайтам можно читать данные вашего API. Сейчас доступ открыт слишком широко.",
    },
    active_risky_http_methods: {
      uz: "Server ma'lumotni o'zgartirish yoki o'chirish metodlarini ochiq ko'rsatyapti.",
      en: "The server openly offers methods that change or delete data.",
      ru: "Сервер открыто предлагает методы, которые меняют или удаляют данные.",
    },
    active_legacy_tls_: {
      uz: "TLS 1.0/1.1 eskirgan shifrlash usullari, ularni buzish usullari ma'lum.",
      en: "TLS 1.0/1.1 are old encryption versions with known ways to break them.",
      ru: "TLS 1.0/1.1 — устаревшие версии шифрования с известными способами взлома.",
    },
    android_cleartext: {
      uz: "Ilova internetga shifrlanmagan HTTP orqali ulanishi mumkin, ma'lumot yo'lda o'qiladi.",
      en: "The app may connect over unencrypted HTTP, so data can be read on the way.",
      ru: "Приложение может подключаться по незашифрованному HTTP, данные можно прочитать по пути.",
    },
    android_allow_backup: {
      uz: "Telefon kompyuterga ulanganda ilovaning shaxsiy ma'lumotlarini zaxira nusxa orqali tortib olish mumkin.",
      en: "When the phone is plugged into a computer, the app's private data can be pulled out through a backup.",
      ru: "При подключении телефона к компьютеру личные данные приложения можно вытащить через резервную копию.",
    },
    android_perm_: {
      uz: "Ilova foydalanuvchidan xavfli ruxsat so'rayapti. Agar u ilova ishlashi uchun shart bo'lmasa, olib tashlang.",
      en: "The app asks the user for a risky permission. If the app does not truly need it, remove it.",
      ru: "Приложение запрашивает опасное разрешение. Если оно не нужно для работы, уберите его.",
    },
    npm_wildcard_versions: {
      uz: "Kutubxona versiyasi qotirilmagan, shuning uchun keyingi o'rnatishda kutilmagan (hatto zararli) yangi versiya tushishi mumkin.",
      en: "The library version is not pinned, so the next install may pull an unexpected (even malicious) new version.",
      ru: "Версия библиотеки не зафиксирована, поэтому при следующей установке может прийти неожиданная (даже вредоносная) версия.",
    },
    insecure_http_urls: {
      uz: "Fayl tashqi manzillarga shifrlanmagan `http://` orqali murojaat qilyapti.",
      en: "The file calls outside addresses over unencrypted `http://`.",
      ru: "Файл обращается к внешним адресам по незашифрованному `http://`.",
    },
    debug_enabled: {
      uz: "Debug rejimi dasturchilar uchun. Ishlab turgan ilovada u ichki xatolar va yo'llarni hammaga ko'rsatadi.",
      en: "Debug mode is for developers. In a live app it shows internal errors and paths to everyone.",
      ru: "Режим отладки — для разработчиков. В рабочем приложении он показывает всем внутренние ошибки и пути.",
    },
    secret: {
      uz: "Bu kalit yoki parol kimning qo'liga tushsa, sizning hisobingizdan foydalanishi mumkin (masalan, AWS'da pul sarflashi).",
      en: "Whoever gets this key or password can use your account (for example, run up an AWS bill).",
      ru: "Тот, кто получит этот ключ или пароль, сможет пользоваться вашим аккаунтом (например, тратить деньги в AWS).",
    },
  };

  var OWASP = {
    A01: { uz: "Kirish nazorati buzilishi: foydalanuvchi o'ziga ruxsat berilmagan narsaga kira oladi.", en: "Broken Access Control: users can reach things they should not.", ru: "Нарушение контроля доступа: пользователь получает доступ к тому, к чему не должен." },
    A02: { uz: "Kriptografik xatolar: ma'lumot shifrlanmagan yoki zaif shifrlangan.", en: "Cryptographic Failures: data is not encrypted, or weakly encrypted.", ru: "Криптографические ошибки: данные не зашифрованы или зашифрованы слабо." },
    A03: { uz: "Injection: begona kod (SQL, skript) ilovaga kiritilishi mumkin.", en: "Injection: outside code (SQL, script) can be slipped into the app.", ru: "Внедрение: в приложение можно подсунуть чужой код (SQL, скрипт)." },
    A04: { uz: "Xavfsiz bo'lmagan dizayn: xavfsizlik loyihalashda hisobga olinmagan.", en: "Insecure Design: security was not planned into the design.", ru: "Небезопасный дизайн: безопасность не заложена при проектировании." },
    A05: { uz: "Noto'g'ri sozlash: server yoki ilova sozlamalarida himoya yoqilmagan.", en: "Security Misconfiguration: protection is not switched on in server or app settings.", ru: "Неверная настройка: защита не включена в настройках сервера или приложения." },
    A06: { uz: "Eskirgan komponentlar: zaifligi ma'lum eski kutubxona yoki dastur ishlatilyapti.", en: "Vulnerable and Outdated Components: old libraries or software with known flaws.", ru: "Устаревшие компоненты: старые библиотеки или ПО с известными уязвимостями." },
    A07: { uz: "Autentifikatsiya xatolari: login va sessiya yetarlicha himoyalanmagan.", en: "Identification and Authentication Failures: login and sessions are not well protected.", ru: "Ошибки аутентификации: вход и сессии защищены недостаточно." },
    A08: { uz: "Dasturiy ta'minot va ma'lumot yaxlitligi: tekshirilmagan yangilanish yoki kod ishlatiladi.", en: "Software and Data Integrity Failures: unverified updates or code are trusted.", ru: "Нарушение целостности ПО и данных: доверие непроверенным обновлениям или коду." },
    A09: { uz: "Log va monitoring yetishmasligi: hujum bo'lsa, buni hech kim sezmaydi.", en: "Security Logging and Monitoring Failures: attacks go unnoticed.", ru: "Недостаток логирования и мониторинга: атаки остаются незамеченными." },
    A10: { uz: "SSRF: server begona ichki manzillarga so'rov yuborishga majbur qilinadi.", en: "Server-Side Request Forgery: the server is tricked into calling internal addresses.", ru: "SSRF: сервер вынуждают обращаться к внутренним адресам." },
  };

  var SECRET_IDS = ["aws_access_key", "private_key", "google_api_key", "generic_secret"];

  function startsWith(s, p) {
    return s.slice(0, p.length) === p;
  }

  function groupOf(id) {
    if (startsWith(id, "missing_header_") || startsWith(id, "csp_") || id === "hsts_short_max_age" ||
        id === "missing_permissions_policy" || id === "server_version_disclosure") return "header";
    if (startsWith(id, "ssl_")) return "ssl";
    if (id === "no_https_redirect") return "redirect";
    if (startsWith(id, "dns_")) return "dns";
    if (id === "insecure_cookie_flags") return "cookie";
    if (id === "missing_security_txt") return "securitytxt";
    if (id === "mixed_content_http_src" || startsWith(id, "outdated_js_")) return "html";
    if (startsWith(id, "active_exposed_")) return "exposed";
    if (startsWith(id, "active_dir_listing_")) return "dirlisting";
    if (startsWith(id, "active_cors_")) return "cors";
    if (id === "active_risky_http_methods") return "methods";
    if (startsWith(id, "active_legacy_tls_")) return "tls";
    if (startsWith(id, "android_")) return "android";
    if (id === "npm_wildcard_versions") return "deps";
    if (id === "insecure_http_urls") return "httpurls";
    if (SECRET_IDS.indexOf(id) !== -1 || id === "debug_enabled") return "secret";
    return "other";
  }

  function plainFor(id, lang) {
    var entry = PLAIN[id];
    if (!entry && SECRET_IDS.indexOf(id) !== -1) entry = PLAIN.secret;
    if (!entry) {
      var prefixes = ["ssl_", "outdated_js_", "active_exposed_", "active_dir_listing_", "active_cors_", "active_legacy_tls_", "android_perm_"];
      for (var i = 0; i < prefixes.length; i++) {
        if (startsWith(id, prefixes[i])) {
          entry = PLAIN[prefixes[i]];
          break;
        }
      }
    }
    return entry ? entry[lang] || entry.en : "";
  }

  // Minimal formatting: `code` spans, everything else as text (no HTML from data).
  function richText(parent, text) {
    String(text).split(/(`[^`]+`)/).forEach(function (part) {
      if (part.length > 1 && part.charAt(0) === "`" && part.charAt(part.length - 1) === "`") {
        var c = document.createElement("code");
        c.textContent = part.slice(1, -1);
        parent.appendChild(c);
      } else if (part) {
        parent.appendChild(document.createTextNode(part));
      }
    });
  }

  function section(panel, label, text) {
    if (!text) return null;
    var box = document.createElement("div");
    box.className = "explain-row";
    var h = document.createElement("div");
    h.className = "explain-label";
    h.textContent = label;
    var p = document.createElement("div");
    p.className = "explain-text";
    richText(p, text);
    box.appendChild(h);
    box.appendChild(p);
    panel.appendChild(box);
    return p;
  }

  function fillPanel(panel, f, lang) {
    var t = L[lang] || L.uz;
    var id = String(f.id || "");
    var g = G[groupOf(id)] || G.other;
    panel.textContent = "";

    var whereEl = section(panel, t.where, g.where[lang] || g.where.en);
    var ev = f.evidence;
    if (whereEl && ev && typeof ev === "object" && (ev.request || ev.response)) {
      var evBox = document.createElement("div");
      evBox.className = "explain-evidence mono";
      if (ev.request) {
        var r = document.createElement("div");
        r.textContent = t.request + " " + ev.request;
        evBox.appendChild(r);
      }
      if (ev.response) {
        var a = document.createElement("div");
        var resp = String(ev.response);
        if (f.title_uz && resp === String(f.title_uz).slice(0, 200)) {
          resp = f["title_" + lang] || f.title_en || resp;
        }
        a.textContent = t.answer + " " + resp.slice(0, 300);
        evBox.appendChild(a);
      }
      whereEl.appendChild(evBox);
    }
    section(panel, t.plain, plainFor(id, lang));

    var FS = window.CloudSecFixSteps;
    if (FS) {
      var key = FS.keyFor(id, groupOf(id));
      var fl = FS.labels[lang] || FS.labels.en;
      var risk = FS.risk[key] || FS.risk[groupOf(id)] || FS.risk.other;
      var riskEl = section(panel, fl.risk, risk[lang] || risk.en);
      if (riskEl) riskEl.parentNode.classList.add("explain-risk");
      var st = FS.steps[key] || FS.steps[groupOf(id)] || FS.steps.other;
      var list = st[lang] || st.en;
      if (list && list.length) {
        var box = document.createElement("div");
        box.className = "explain-row explain-steps";
        var h = document.createElement("div");
        h.className = "explain-label";
        h.textContent = fl.steps;
        var ol = document.createElement("ol");
        ol.className = "explain-text";
        list.forEach(function (step) {
          var li = document.createElement("li");
          richText(li, step);
          ol.appendChild(li);
        });
        box.appendChild(h);
        box.appendChild(ol);
        panel.appendChild(box);
      }
    }

    section(panel, t.fixWhere, g.fixWhere[lang] || g.fixWhere.en);

    var code = String(f.owasp || "").slice(0, 3);
    if (OWASP[code]) section(panel, t.owasp, f.owasp + " — " + (OWASP[code][lang] || OWASP[code].en));
  }

  function currentLang() {
    var sel = document.getElementById("langSelect");
    var v = sel ? sel.value : "uz";
    return L[v] ? v : "uz";
  }

  // Used by pdf.js to open every panel before printing.
  window.CloudSecExplain = {
    fill: function (panel, f) { fillPanel(panel, f, currentLang()); },
  };

  document.addEventListener("click", function (e) {
    var btn = e.target.closest ? e.target.closest(".explain-btn") : null;
    if (!btn) return;
    var card = btn.closest(".finding-card");
    var panel = card && card.querySelector(".explain-panel");
    var result = window.CloudSecLastResult;
    if (!panel || !result) return;
    var f = (result.findings || [])[parseInt(card.getAttribute("data-idx"), 10)];
    if (!f) return;

    var opening = panel.classList.contains("hidden");
    if (opening) fillPanel(panel, f, currentLang());
    panel.classList.toggle("hidden", !opening);
    card.classList.toggle("explained", opening);
    btn.setAttribute("aria-expanded", opening ? "true" : "false");
  });
})();
