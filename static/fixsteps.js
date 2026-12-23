// Plain-language risk ("what can a bad actor do?") and step-by-step fixes for each kind of finding,
// in uz / en / ru. Read by explain.js. Keys are the groups from explain.js groupOf(), plus a few
// finer keys for exposed files (exposed_git, exposed_env, exposed_backup, exposed_info).
window.CloudSecFixSteps = {
  labels: {
    uz: { risk: "🚨 Bu nimaga olib kelishi mumkin", steps: "✅ Qadamma-qadam tuzatish" },
    en: { risk: "🚨 What could happen", steps: "✅ Step-by-step fix" },
    ru: { risk: "🚨 К чему это может привести", steps: "✅ Как исправить по шагам" },
  },

  risk: {
    header: {
      uz: "Brauzer saytingizni himoya qila olmaydi: begona sayt sahifangizni yashirin ramkaga solib, foydalanuvchini aldab tugma bostirishi yoki zararli skript ishga tushishi osonlashadi.",
      en: "The browser can't protect your site: another site could hide your page in a frame and trick users into clicking, and malicious scripts run more easily.",
      ru: "Браузер не может защитить сайт: чужой сайт может спрятать вашу страницу в рамке и обманом заставить нажать кнопку, а вредные скрипты запускаются легче.",
    },
    ssl: {
      uz: "Brauzer «xavfli sayt» deb ogohlantiradi, foydalanuvchilar ketib qoladi, yomon holatda esa ma'lumotlarni yo'lda o'qish mumkin bo'ladi.",
      en: "Browsers show a \"not secure\" warning, visitors leave, and in the worst case data can be read on the way.",
      ru: "Браузер показывает предупреждение «небезопасно», посетители уходят, а в худшем случае данные можно перехватить по пути.",
    },
    redirect: {
      uz: "Kimdir manzilni http:// bilan ochsa, parol va cookie'lar shifrsiz yuboriladi va bitta Wi-Fi tarmog'idagi odam ularni ko'rishi mumkin.",
      en: "If someone opens the http:// address, passwords and cookies travel unencrypted, and anyone on the same Wi-Fi can see them.",
      ru: "Если открыть адрес с http://, пароли и cookie идут без шифрования, и их может увидеть любой в той же сети Wi-Fi.",
    },
    dns: {
      uz: "Kimdir saytingiz nomidan soxta xat yuborishi yoki noto'g'ri tashkilot saytingiz uchun SSL sertifikat chiqarishi osonroq bo'ladi.",
      en: "It is easier to send fake emails in your site's name or to get an SSL certificate for your domain from the wrong authority.",
      ru: "Легче отправлять поддельные письма от имени сайта или выпустить SSL-сертификат для вашего домена у постороннего центра.",
    },
    cookie: {
      uz: "Sessiya cookie'si o'g'irlansa, buzg'unchi parolsiz foydalanuvchi hisobiga kirib olishi mumkin.",
      en: "If a session cookie is stolen, an attacker can get into the user's account without the password.",
      ru: "Если украсть сессионный cookie, злоумышленник войдёт в аккаунт пользователя без пароля.",
    },
    securitytxt: {
      uz: "Xatoni topgan yaxshi niyatli odam kimga xabar berishni bilmaydi va muammo uzoq vaqt ochiq qoladi.",
      en: "A well-meaning person who finds a bug doesn't know whom to tell, so problems stay open longer.",
      ru: "Человек, нашедший уязвимость, не знает, куда сообщить, и проблема остаётся открытой дольше.",
    },
    html: {
      uz: "Eski kutubxonalardagi ma'lum teshiklardan foydalanib sahifaga zararli kod qo'shish mumkin. HTTP orqali yuklangan fayl esa yo'lda almashtirilishi mumkin.",
      en: "Known holes in old libraries can be used to inject harmful code, and a file loaded over HTTP can be swapped on the way.",
      ru: "Через известные дыры в старых библиотеках можно внедрить вредный код, а файл, загруженный по HTTP, могут подменить по пути.",
    },
    exposed: {
      uz: "Bu fayl internetda ochiq turibdi: istalgan odam uni yuklab olib, ichidagi sozlamalar, kod yoki parollarni ko'rishi mumkin.",
      en: "This file is open on the internet: anyone can download it and see the settings, code or passwords inside.",
      ru: "Этот файл открыт в интернете: любой может скачать его и увидеть настройки, код или пароли внутри.",
    },
    exposed_git: {
      uz: "Butun manba kodingizni, uning tarixini va kod ichida qolib ketgan parollarni yuklab olish mumkin.",
      en: "Your whole source code, its history and any passwords left in it can be downloaded.",
      ru: "Можно скачать весь исходный код, его историю и пароли, оставшиеся в коде.",
    },
    exposed_env: {
      uz: "Ichida baza paroli, API kalitlari va pochta paroli bo'ladi. Buzg'unchi ular bilan bazangizga kirishi va hisobingiz nomidan pul sarflashi mumkin.",
      en: "It holds the database password, API keys and mail password. An attacker can enter your database or spend money on your accounts.",
      ru: "Там пароль базы, API-ключи и пароль почты. Злоумышленник может зайти в базу или тратить деньги с ваших аккаунтов.",
    },
    exposed_backup: {
      uz: "Bu ma'lumotlar bazasi yoki sayt nusxasi. Ichidagi foydalanuvchilar, email va parol xeshlari bir zumda o'g'irlanadi.",
      en: "It is a copy of the database or site: users, emails and password hashes can be taken in one download.",
      ru: "Это копия базы или сайта: пользователей, email и хеши паролей можно забрать одним скачиванием.",
    },
    exposed_info: {
      uz: "Server versiyasi, yo'llar va sozlamalar ochiladi. Buzg'unchi shu ma'lumot bilan qaysi teshikdan kirishni oson tanlaydi.",
      en: "Server versions, paths and settings are revealed, which helps an attacker pick a way in.",
      ru: "Раскрываются версии, пути и настройки сервера — злоумышленнику проще выбрать, как атаковать.",
    },
    dirlisting: {
      uz: "Papkadagi barcha fayllar ro'yxati ko'rinadi, shu jumladan unutilgan nusxalar va hujjatlar ham.",
      en: "Every file in the folder is listed, including forgotten backups and documents.",
      ru: "Виден список всех файлов в папке, включая забытые бэкапы и документы.",
    },
    cors: {
      uz: "Istalgan begona sayt foydalanuvchi nomidan saytingizga so'rov yuborib, uning shaxsiy ma'lumotlarini o'qib olishi mumkin.",
      en: "Any other website can send requests to your site as the logged-in user and read their private data.",
      ru: "Любой чужой сайт может отправлять запросы от имени пользователя и читать его личные данные.",
    },
    methods: {
      uz: "Server noto'g'ri sozlangan bo'lsa, PUT/DELETE orqali fayllarni o'zgartirish yoki o'chirish, TRACE orqali esa cookie'ni ko'rish mumkin.",
      en: "If the server is misconfigured, PUT/DELETE can change or delete files and TRACE can leak cookies.",
      ru: "При неверной настройке через PUT/DELETE можно менять или удалять файлы, а через TRACE — увидеть cookie.",
    },
    tls: {
      uz: "Eski TLS versiyalarida ma'lum zaifliklar bor, ular orqali shifrlangan trafikni ochish mumkin.",
      en: "Old TLS versions have known weaknesses that can be used to break encrypted traffic.",
      ru: "В старых версиях TLS есть известные слабости, через которые можно вскрыть шифрованный трафик.",
    },
    android: {
      uz: "Ilova ma'lumotlari boshqa ilovalar yoki telefonga ulangan kompyuter orqali o'qilishi, trafik esa yo'lda ushlanishi mumkin.",
      en: "App data can be read by other apps or a connected computer, and traffic can be intercepted.",
      ru: "Данные приложения могут прочитать другие приложения или подключённый компьютер, а трафик — перехватить.",
    },
    deps: {
      uz: "Kutubxonaning keyingi versiyasi buzilgan yoki zararli bo'lsa, u avtomatik ravishda loyihangizga tushadi.",
      en: "If a future version of a library is broken or malicious, it gets pulled into your project automatically.",
      ru: "Если будущая версия библиотеки окажется сломанной или вредной, она автоматически попадёт в проект.",
    },
    secret: {
      uz: "Kod ichidagi parol yoki kalitni ko'rgan har kim u bilan sizning hisobingizdan foydalanishi mumkin.",
      en: "Anyone who sees the password or key in the code can use your account with it.",
      ru: "Любой, кто увидит пароль или ключ в коде, сможет пользоваться вашим аккаунтом.",
    },
    httpurls: {
      uz: "Bu manzillarga yuborilgan ma'lumotlar shifrlanmaydi va yo'lda o'qilishi yoki o'zgartirilishi mumkin.",
      en: "Data sent to these addresses is not encrypted and can be read or changed on the way.",
      ru: "Данные к этим адресам идут без шифрования, их могут прочитать или изменить по пути.",
    },
    other: {
      uz: "Bu sozlama xavfsizlikni zaiflashtiradi va hujum uchun qo'shimcha imkon beradi.",
      en: "This setting weakens security and gives an attacker an extra opening.",
      ru: "Эта настройка ослабляет защиту и даёт атакующему дополнительную лазейку.",
    },
  },

  steps: {
    header: {
      uz: ["Sarlavhalar qayerda qo'shilishini aniqlang: Nginx/Apache sozlamasi, hosting yoki CDN paneli, yoki ilova kodi (middleware).", "Kartadagi «Qanday tuzatish kerak?» ostidagi kodni shu joyga qo'shing.", "Serverni qayta ishga tushiring yoki saytni qayta deploy qiling.", "CloudSec Audit bilan qayta tekshiring: kamchilik yo'qolishi kerak."],
      en: ["Find where headers are set: Nginx/Apache config, your hosting or CDN panel, or app code (middleware).", "Add the code shown under \"How to fix\" on the card there.", "Reload the server or redeploy the site.", "Scan again with CloudSec Audit: the finding should be gone."],
      ru: ["Найдите, где задаются заголовки: конфиг Nginx/Apache, панель хостинга или CDN, либо код приложения (middleware).", "Добавьте туда код из блока «Как исправить» на карточке.", "Перезапустите сервер или заново задеплойте сайт.", "Проверьте снова в CloudSec Audit: проблема должна исчезнуть."],
    },
    ssl: {
      uz: ["Hosting panelida SSL bo'limini oching.", "Bepul Let's Encrypt sertifikatini yoqing yoki muddati tugaganini yangilang.", "Sertifikat to'g'ri domen nomiga chiqarilganini tekshiring.", "Avtomatik yangilanishni yoqib qo'ying."],
      en: ["Open the SSL section in your hosting panel.", "Turn on a free Let's Encrypt certificate or renew the expired one.", "Check it is issued for the exact domain name.", "Turn on automatic renewal."],
      ru: ["Откройте раздел SSL в панели хостинга.", "Включите бесплатный сертификат Let's Encrypt или продлите истёкший.", "Проверьте, что он выпущен на точное имя домена.", "Включите автопродление."],
    },
    redirect: {
      uz: ["Hosting yoki CDN panelida «Always use HTTPS» (yoki shunga o'xshash) sozlamani yoqing.", "Yoki serverga 80-portdagi so'rovlarni https:// ga 301 bilan yo'naltirish qoidasini qo'shing.", "http:// manzilni ochib ko'ring: u avtomatik https:// ga o'tishi kerak."],
      en: ["Turn on \"Always use HTTPS\" (or similar) in your hosting or CDN panel.", "Or add a server rule that sends port-80 requests to https:// with a 301.", "Open the http:// address: it should switch to https:// by itself."],
      ru: ["Включите «Always use HTTPS» (или похожее) в панели хостинга или CDN.", "Или добавьте на сервере правило 301-редиректа с порта 80 на https://.", "Откройте адрес с http://: он должен сам перейти на https://."],
    },
    dns: {
      uz: ["Domen sotib olingan joydagi DNS boshqaruv paneliga kiring.", "Kartada ko'rsatilgan TXT yoki CAA yozuvni qo'shing.", "1–24 soat kuting: DNS o'zgarishlari asta-sekin tarqaladi.", "Qayta tekshiring."],
      en: ["Open the DNS panel where you bought the domain.", "Add the TXT or CAA record shown on the card.", "Wait 1–24 hours for DNS to spread.", "Scan again."],
      ru: ["Откройте панель DNS там, где куплен домен.", "Добавьте TXT- или CAA-запись с карточки.", "Подождите 1–24 часа, пока DNS обновится.", "Проверьте снова."],
    },
    cookie: {
      uz: ["Cookie o'rnatiladigan joyni toping: ilova kodi yoki freymvork sozlamasi.", "Har bir cookie'ga Secure, HttpOnly va SameSite=Lax (yoki Strict) belgilarini qo'shing.", "Saytga qayta kiring va brauzerning DevTools → Application → Cookies bo'limida belgilarni tekshiring."],
      en: ["Find where cookies are set: app code or framework settings.", "Add Secure, HttpOnly and SameSite=Lax (or Strict) to every cookie.", "Log in again and check the flags in DevTools → Application → Cookies."],
      ru: ["Найдите, где ставятся cookie: код приложения или настройки фреймворка.", "Добавьте каждому cookie флаги Secure, HttpOnly и SameSite=Lax (или Strict).", "Войдите заново и проверьте флаги в DevTools → Application → Cookies."],
    },
    securitytxt: {
      uz: ["Sayt ildizida .well-known papkasini yarating.", "Ichiga security.txt faylini qo'ying: Contact: mailto:sizning@email va Expires: sana.", "https://saytingiz/.well-known/security.txt ochilishini tekshiring."],
      en: ["Create a .well-known folder in the site root.", "Put a security.txt file there with Contact: mailto:your@email and Expires: date.", "Check that https://your-site/.well-known/security.txt opens."],
      ru: ["Создайте папку .well-known в корне сайта.", "Положите туда security.txt со строками Contact: mailto:ваш@email и Expires: дата.", "Проверьте, что открывается https://ваш-сайт/.well-known/security.txt."],
    },
    html: {
      uz: ["Kartada ko'rsatilgan kutubxonani eng so'nggi versiyaga yangilang (npm yoki CDN havolasidagi versiya).", "http:// bilan yuklanayotgan rasm va skriptlarni https:// ga almashtiring.", "Sahifani ochib, hammasi ishlashini tekshiring va qayta skanerlang."],
      en: ["Update the library on the card to its latest version (in npm or the CDN link).", "Change images and scripts loaded with http:// to https://.", "Open the page, check it works and scan again."],
      ru: ["Обновите библиотеку с карточки до последней версии (в npm или ссылке CDN).", "Замените http:// на https:// у картинок и скриптов.", "Откройте страницу, проверьте работу и просканируйте снова."],
    },
    exposed: {
      uz: ["Bu faylni sayt papkasidan (webroot) darhol o'chiring yoki undan tashqariga ko'chiring.", "Veb-serverda yashirin (.) va zaxira (.bak, .sql, .zip) fayllarga kirishni taqiqlang (kartadagi Nginx kodi).", "Ichida parol bo'lgan bo'lsa, o'sha parol va kalitlarni almashtiring.", "Faylni brauzerda ochib ko'ring: 404 chiqishi kerak."],
      en: ["Delete the file from the web folder (webroot) now, or move it outside.", "Block hidden (.) and backup (.bak, .sql, .zip) files in the web server (Nginx code on the card).", "If it held passwords, change those passwords and keys.", "Open the file in a browser: it should return 404."],
      ru: ["Сразу удалите файл из папки сайта (webroot) или перенесите его за её пределы.", "Запретите на веб-сервере доступ к скрытым (.) и резервным (.bak, .sql, .zip) файлам (код Nginx на карточке).", "Если внутри были пароли — смените эти пароли и ключи.", "Откройте файл в браузере: должна быть ошибка 404."],
    },
    exposed_git: {
      uz: [".git papkasini sayt papkasidan o'chiring: saytni git clone emas, faqat kerakli fayllar bilan joylang.", "Nginx'da `location ~ /\\.git { deny all; }` qoidasini qo'shing.", "Kodda qolib ketgan parol yoki kalit bo'lsa, ularni almashtiring.", "/.git/HEAD ni ochib ko'ring: 404 chiqishi kerak."],
      en: ["Remove the .git folder from the web folder: deploy only the needed files, not a git clone.", "Add `location ~ /\\.git { deny all; }` to Nginx.", "Change any passwords or keys that were in the code.", "Open /.git/HEAD: it should return 404."],
      ru: ["Удалите папку .git из папки сайта: выкладывайте только нужные файлы, а не git clone.", "Добавьте в Nginx `location ~ /\\.git { deny all; }`.", "Смените пароли и ключи, которые были в коде.", "Откройте /.git/HEAD: должна быть ошибка 404."],
    },
    exposed_env: {
      uz: [".env faylini sayt papkasidan tashqariga ko'chiring (masalan, loyiha ildiziga, public papkaga emas).", "Undagi BARCHA parol va kalitlarni darhol almashtiring: baza paroli, API kalitlar, pochta paroli.", "Nginx'da `location ~ /\\.env { deny all; }` qoidasini qo'shing.", "Hosting loglarida begona kirishlar bo'lganini tekshiring."],
      en: ["Move .env out of the web folder (e.g. to the project root, not the public folder).", "Change ALL passwords and keys in it right away: database, API keys, mail.", "Add `location ~ /\\.env { deny all; }` to Nginx.", "Check your hosting logs for unknown access."],
      ru: ["Перенесите .env из папки сайта (например, в корень проекта, а не в public).", "Сразу смените ВСЕ пароли и ключи из него: база, API-ключи, почта.", "Добавьте в Nginx `location ~ /\\.env { deny all; }`.", "Проверьте логи хостинга на чужие обращения."],
    },
    exposed_backup: {
      uz: ["Zaxira faylni sayt papkasidan o'chiring.", "Zaxiralarni faqat yopiq joyda saqlang: masalan, maxfiy AWS S3 bucket yoki serverning tashqi papkasi.", "Foydalanuvchilarga parolni almashtirishni taklif qiling, chunki parol xeshlari oshkor bo'lgan bo'lishi mumkin.", "Faylni brauzerda ochib ko'ring: 404 chiqishi kerak."],
      en: ["Delete the backup from the web folder.", "Keep backups only in private storage, e.g. a private AWS S3 bucket or a folder outside the site.", "Ask users to change passwords, since hashes may have leaked.", "Open the file in a browser: it should return 404."],
      ru: ["Удалите бэкап из папки сайта.", "Храните бэкапы только в закрытом месте, например в приватном бакете AWS S3 или вне папки сайта.", "Предложите пользователям сменить пароли — хеши могли утечь.", "Откройте файл в браузере: должна быть ошибка 404."],
    },
    exposed_info: {
      uz: ["phpinfo.php kabi sinov fayllarini o'chiring.", "Apache'da server-status sahifasini faqat 127.0.0.1 uchun ruxsat bering yoki o'chiring.", "Qayta tekshiring."],
      en: ["Delete test files like phpinfo.php.", "In Apache, allow server-status only from 127.0.0.1 or turn it off.", "Scan again."],
      ru: ["Удалите тестовые файлы вроде phpinfo.php.", "В Apache разрешите server-status только для 127.0.0.1 или отключите его.", "Проверьте снова."],
    },
    dirlisting: {
      uz: ["Veb-serverda papka ro'yxatini o'chiring: Nginx'da `autoindex off;`, Apache'da `Options -Indexes`.", "Yoki har bir papkaga bo'sh index.html qo'ying.", "Papkada keraksiz fayl qolmaganini tekshiring.", "Papka manzilini ochib ko'ring: ro'yxat chiqmasligi kerak."],
      en: ["Turn off folder listing: `autoindex off;` in Nginx, `Options -Indexes` in Apache.", "Or put an empty index.html in each folder.", "Make sure no unneeded files remain in the folder.", "Open the folder address: no list should appear."],
      ru: ["Отключите листинг папок: `autoindex off;` в Nginx, `Options -Indexes` в Apache.", "Или положите в каждую папку пустой index.html.", "Убедитесь, что в папке нет лишних файлов.", "Откройте адрес папки: списка быть не должно."],
    },
    cors: {
      uz: ["CORS sozlamasini toping (masalan, FastAPI'da CORSMiddleware, Express'da cors()).", "allow_origins'ga faqat o'zingizning ishonchli domenlaringizni yozing, «*» yoki istalgan Origin'ni qaytarmang.", "Credentials kerak bo'lmasa, allow_credentials'ni o'chiring.", "Qayta tekshiring."],
      en: ["Find the CORS setting (e.g. CORSMiddleware in FastAPI, cors() in Express).", "List only your own trusted domains in allow_origins; never \"*\" or echo any Origin.", "Turn off allow_credentials if you don't need it.", "Scan again."],
      ru: ["Найдите настройку CORS (например, CORSMiddleware в FastAPI, cors() в Express).", "Укажите в allow_origins только свои доверенные домены; не «*» и не любой Origin.", "Отключите allow_credentials, если он не нужен.", "Проверьте снова."],
    },
    methods: {
      uz: ["Veb-serverda faqat kerakli metodlarga ruxsat bering (odatda GET, POST, HEAD).", "Nginx'da: `if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }`.", "Apache'da TRACE'ni o'chiring: `TraceEnable off`.", "Qayta tekshiring."],
      en: ["Allow only needed methods in the web server (usually GET, POST, HEAD).", "Nginx: `if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }`.", "Apache: turn off TRACE with `TraceEnable off`.", "Scan again."],
      ru: ["Разрешите на веб-сервере только нужные методы (обычно GET, POST, HEAD).", "Nginx: `if ($request_method !~ ^(GET|POST|HEAD)$) { return 405; }`.", "Apache: отключите TRACE через `TraceEnable off`.", "Проверьте снова."],
    },
    tls: {
      uz: ["Server yoki CDN sozlamasida eng past TLS versiyasini 1.2 qilib qo'ying.", "Nginx'da: `ssl_protocols TLSv1.2 TLSv1.3;`.", "Serverni qayta yuklang va qayta tekshiring."],
      en: ["Set the minimum TLS version to 1.2 in the server or CDN settings.", "Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`.", "Reload the server and scan again."],
      ru: ["Поставьте минимальную версию TLS 1.2 в настройках сервера или CDN.", "Nginx: `ssl_protocols TLSv1.2 TLSv1.3;`.", "Перезагрузите сервер и проверьте снова."],
    },
    android: {
      uz: ["Android Studio'da app/src/main/AndroidManifest.xml faylini oching.", "Kartada ko'rsatilgan atributni xavfsiz qiymatga o'zgartiring.", "Ilovani qayta yig'ing va telefonda sinab ko'ring.", "Yangi AndroidManifest.xml ni qayta tekshiring."],
      en: ["Open app/src/main/AndroidManifest.xml in Android Studio.", "Change the attribute on the card to the safe value.", "Rebuild the app and test it on a phone.", "Scan the new AndroidManifest.xml again."],
      ru: ["Откройте app/src/main/AndroidManifest.xml в Android Studio.", "Поменяйте атрибут с карточки на безопасное значение.", "Пересоберите приложение и проверьте на телефоне.", "Проверьте новый AndroidManifest.xml снова."],
    },
    deps: {
      uz: ["package.json dagi «*» yoki «latest» versiyalarni aniq versiyaga almashtiring.", "npm install qiling va package-lock.json faylini repoga qo'shing.", "npm audit bilan ma'lum zaifliklarni tekshiring."],
      en: ["Replace \"*\" or \"latest\" versions in package.json with exact versions.", "Run npm install and commit package-lock.json.", "Run npm audit to check known issues."],
      ru: ["Замените версии «*» или «latest» в package.json на точные.", "Выполните npm install и добавьте package-lock.json в репозиторий.", "Запустите npm audit для проверки известных уязвимостей."],
    },
    secret: {
      uz: ["Topilgan parol yoki kalitni xizmat panelida darhol bekor qiling va yangisini yarating.", "Yangi kalitni kodga emas, muhit o'zgaruvchisiga (Environment) yoki .env fayliga qo'ying.", ".env ni .gitignore ga qo'shing.", "Eski kalit git tarixida qolgan bo'lsa, uni tarixdan ham tozalang."],
      en: ["Revoke the found password or key in the service's panel and create a new one.", "Put the new key in an environment variable or .env, not in the code.", "Add .env to .gitignore.", "If the old key is in git history, clean it from history too."],
      ru: ["Отзовите найденный пароль или ключ в панели сервиса и создайте новый.", "Храните новый ключ в переменной окружения или .env, а не в коде.", "Добавьте .env в .gitignore.", "Если старый ключ остался в истории git — удалите его и оттуда."],
    },
    httpurls: {
      uz: ["Fayldagi http:// manzillarni https:// ga almashtiring.", "Xizmat https'ni qo'llamasa, uni qo'llaydigan muqobilini toping.", "Ilovani qayta yig'ib, ishlashini tekshiring."],
      en: ["Change http:// addresses in the file to https://.", "If a service has no https, find one that does.", "Rebuild and check it works."],
      ru: ["Замените в файле адреса http:// на https://.", "Если сервис не поддерживает https — найдите альтернативу.", "Пересоберите и проверьте работу."],
    },
    other: {
      uz: ["Kartadagi «Qanday tuzatish kerak?» ko'rsatmasini bajaring.", "O'zgarishni saqlab, saytni qayta deploy qiling.", "CloudSec Audit bilan qayta tekshiring."],
      en: ["Follow \"How to fix\" on the card.", "Save the change and redeploy the site.", "Scan again with CloudSec Audit."],
      ru: ["Выполните указания из «Как исправить» на карточке.", "Сохраните изменения и заново задеплойте сайт.", "Проверьте снова в CloudSec Audit."],
    },
  },

  // Finer key for exposed files, by finding id.
  keyFor: function (id, group) {
    if (group !== "exposed") return group;
    if (/git_/.test(id)) return "exposed_git";
    if (/env_file/.test(id)) return "exposed_env";
    if (/backup|db_sql|config_bak|wp_config/.test(id)) return "exposed_backup";
    if (/phpinfo|server_status|ds_store/.test(id)) return "exposed_info";
    return "exposed";
  },
};
