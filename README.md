# Vercel XHTTP V2Ray Generator

### 🇮🇷 راهنمای کامل فارسی راه‌اندازی

یک رله‌ی XHTTP روی **Vercel Edge Functions** + یک **مولد کانفیگ V2Ray (VLESS + XHTTP + TLS)** که برای گرفتن کانفیگ، اول باید با **اکانت فایرفاکس** احراز هویت کنید.

- رله: ترافیک XHTTP کلاینت (v2rayN / Hiddify / …) را بدون بافر به سرور Xray خودتان فوروارد می‌کند و IP سرور پشت شبکه‌ی لبه Vercel پنهان می‌ماند.
- مولد کانفیگ: با لاگین فایرفاکس (همان منطق پکیج `fxa` پروژه‌ی [`arman-vpn-client`](https://github.com/armanlife/arman-vpn-client)) یک UUID، لینک اشتراک VLESS و فایل کامل `config.json` برای کلاینت تولید می‌کند.

> معماری رله بر اساس [`hbikhish/Vercel-XHTTP`](https://github.com/hbikhish/Vercel-XHTTP) و منطق احراز هویت بر اساس پکیج
> [`core/internal/fxa`](https://github.com/armanlife/arman-vpn-client/tree/main/core/internal/fxa) نوشته شده است.

---

## فهرست

- [نحوه‌ی کار (معماری)](#نحوه-کار-معماری)
- [ساختار پروژه](#ساختار-پروژه)
- [پیش‌نیازها](#پیش-نیازها)
- [بدون VPS — بک‌اند رایگان روی Render](#بدون-vps--بک-اند-رایگان-روی-render)
- [مرحله ۱ — سرور بک‌اند Xray (VPS)](#مرحله-۱--سرور-بک-اند-xray-vps)
- [مرحله ۲ — دیپلوی روی Vercel](#مرحله-۲--دیپلوی-روی-vercel)
- [مرحله ۳ — تولید کانفیگ با احراز هویت فایرفاکس](#مرحله-۳--تولید-کانفیگ-با-احراز-هویت-فایرفاکس)
- [مرحله ۴ — استفاده در v2rayN / Hiddify](#مرحله-۴--استفاده-در-v2rayn--hiddify)
- [تست محلی قبل از دیپلوی](#تست-محلی-قبل-از-دیپلوی)
- [عیب‌یابی](#عیب-یابی)
- [محدودیت‌های Vercel](#محدودیت‌های-vercel)
- [نکات امنیتی](#نکات-امنیتی)
- [سپاس‌گزاری](#سپاس‌گزاری)

---

## نحوه‌ی کار (معماری)

```
┌──────────────────┐  TLS، SNI=vercel.com   ┌────────────────┐  HTTP/2   ┌─────────────────┐
│ کلاینت            │ ─────────────────────► │ Vercel Edge    │ ───────► │ سرور Xray شما   │
│ (v2rayN/Hiddify) │   VLESS + XHTTP        │ /api/proxy     │  فوروارد │ (VPS + دامنه)   │
└──────────────────┘   Host=project.vercel.app  (رله)        └─────────────────┘

        ▲                                                                │
        │                  POST /api/generate-config                      │
        │  { "email": "اکانت فایرفاکس", "password": "…" }                 │
        └────────────────── کانفیگ + لینک VLESS ◄──────────────┘
```

1. کلاینت با `SNI=vercel.com` (استتار با دامنه‌ی خود Vercel) وصل می‌شود و با هدر `Host` به دیپلوی شما (project.vercel.app) مسیر‌یابی می‌شود — همان روشی که پروژه‌ی Vercel-XHTTP توصیه می‌کند.
2. تابع Edge در `api/proxy.js` درخواست و پاسخ را **بدون بافر** (استریم) به سرور Xray شما فوروارد می‌کند.
3. برای گرفتن کانفیگ، به `api/generate-config` ایمیل و رمز اکانت فایرفاکس را POST می‌کنید؛ سرور با همان جریان `arman-vpn-client` (لاگین با authPW، توکن OAuth و تأیید نشست با HAWK) احراز هویت می‌کند و کانفیگ را برمی‌گرداند.

## ساختار پروژه

| مسیر | توضیح |
|---|---|
| `api/proxy.js` | تابع Edge رله‌ی XHTTP (`runtime: 'edge'`) — فوروارد استریم به بک‌اند |
| `api/generate-config.js` | مسیر API مولد کانفیگ با احراز هویت فایرفاکس |
| `lib/fxa.js` | لاگین اکانت فایرفاکس (پورت JS پکیج fxa پروژه‌ی arman-vpn-client) + حل چالش Fastly |
| `vercel.json` | روتینگ: همه‌ی مسیرها به‌جز `/api/*` به رله می‌روند |
| `backend/` + `render.yaml` | بک‌اند Xray به‌صورت کانتینر Docker (پلن رایگان Render، بدون VPS) |
| `test/` | تست‌های خودکار (`npm test`)، سرور محلی (`npm run dev`) و تست لاگین واقعی (`npm run test:fxa`) |

## پیش‌نیازها

| مورد | توضیح |
|---|---|
| **بک‌اند** | یا VPS (مرحله ۱) یا **رایگان بدون VPS** روی Render (بخش بعدی) |
| **اکانت Vercel** | رایگان از [vercel.com](https://vercel.com) |
| **اکانت Render** | برای روش بدون VPS — رایگان با ورود با GitHub ([render.com](https://render.com)) |
| **اکانت فایرفاکس** | برای احراز هویت مولد کانفیگ ([accounts.firefox.com](https://accounts.firefox.com)) |
| **کلاینت** | v2rayN نسخه‌ی جدید (حداقل v6.45، هسته‌ی Xray به‌روز) یا Hiddify |

---

## بدون VPS — بک‌اند رایگان روی Render

> **چرا بک‌اند لازم است؟** تابع‌های Edge در Vercel اتصال TCP خام ندارند؛ یعنی Vercel به‌تنهایی نمی‌تواند نقطه‌ی خروج ترافیک باشد. راه‌حل رایگان: بک‌اند Xray را روی **پلن Free سایت Render** اجرا کنید — بدون خرید سرور، بدون کارت بانکی (۷۵۰ ساعت در ماه). این مخزن همه‌چیز را دارد: `render.yaml` + پوشه‌ی `backend/` یک کانتینر Xray (نسخه‌ی ۲۶.۱۱.۹) با همان ساختار VLESS+XHTTP بالا می‌سازد و TLS را خود لبه‌ی Render خاتمه می‌دهد، پس گواهی و دامنه هم لازم نیست.

**معماری نهایی (کاملاً رایگان):**

```
کلاینت ──TLS، SNI=vercel.com──► Vercel Edge (رله) ──HTTPS──► Render Free (Xray) ──► اینترنت
```

### مراحل (حدود ۱۰ دقیقه)

۱) یک UUID نسخه‌ی ۴ بسازید و نگه دارید: [uuidgenerator.net](https://www.uuidgenerator.net)

۲) در [dashboard.render.com](https://dashboard.render.com) با GitHub وارد شوید → **New + → Blueprint** → مخزن `vercel-xhttp-v2ray-generator` را انتخاب کنید. Render فایل `render.yaml` را می‌خواند و فقط `XRAY_UUID` را از شما می‌پرسد (همان UUID مرحله ۱ را بدهید؛ `XRAY_SECRET_PATH` پیش‌فرض `/your-secret-path` است) → **Apply**.

۳) بعد از اتمام دیپلوی (چند دقیقه)، آدرس سرویس را بردارید:
```
https://xray-xhttp-backend.onrender.com/your-secret-path
```

۴) در Vercel → Settings → Environment Variables این سه مقدار را اضافه کنید و پروژه را **Redeploy** کنید:

| متغیر | مقدار |
|---|---|
| `XRAY_BACKEND_URL` | `https://xray-xhttp-backend.onrender.com/your-secret-path` |
| `XRAY_UUID` | همان UUID مرحله ۱ |
| `XHTTP_SECRET_PATH` | `/your-secret-path` |

۵) تست رله: `curl -I https://<project>.vercel.app/your-secret-path` → باید **404** ببینید (پاسخ خود Xray). سپس سراغ مرحله ۳ (تولید کانفیگ) بروید.

۶) همیشه‌بیدار: سرویس Free بعد از ۱۵ دقیقه بی‌ترافیک می‌خوابد و بیدارشدنش ~۱ دقیقه طول می‌کشد. یک پینگر رایگان ([UptimeRobot](https://uptimerobot.com) یا [cron-job.org](https://cron-job.org)) هر ۱۰ دقیقه به آدرس مرحله ۳ درخواست بزند تا بک‌اند گرم بماند.

### نکته‌ها و محدودیت‌های Render Free

- پلن Free فقط ۷۵۰ ساعت در ماه و ~۱۰۰ گیگابایت پهنای باند دارد؛ برای چت، مرور و موزیک کافی است، برای استریم سنگین نه.
- استفاده‌ی شخصی و سبق داشته باشید؛ ترافیک سنگین/مصرف ناعادلانه ریسک تعلیق سرویس رایگان را بالا می‌برد.
- جایگزین: [Koyeb](https://koyeb.com) هم پلن رایگان دارد — همان `backend/Dockerfile` را دیپلوی کنید (env همان `XRAY_UUID` و `XRAY_SECRET_PATH`؛ پورت از `PORT` خوانده می‌شود) و فقط `XRAY_BACKEND_URL` را در Vercel عوض کنید.
- این بک‌اند با تست واقعی سرتاسری تأیید شده: کل زنجیره (کلاینت Xray → رله → بک‌اند این مخزن → اینترنت) در تست خودکار اجرا و تأیید شده است.

---

## مرحله ۱ — سرور بک‌اند Xray (VPS)

> اگر سرور نمی‌خواهید، **این مرحله را رد کنید** و به‌جای آن از بخش [بدون VPS — بک‌اند رایگان روی Render](#بدون-vps--بک-اند-رایگان-روی-render) استفاده کنید؛ بعد مستقیم سراغ مرحله ۲ بروید.

این پروژه فقط سمت Vercel را می‌سازد؛ سرور Xray باید جداگانه آماده باشد. راهنمای کامل و تصویری گام‌به‌گام خرید VPS، دامنه، نصب Xray و گرفتن گواهی TLS در [hbikhish/Vercel-XHTTP](https://github.com/hbikhish/Vercel-XHTTP) است — مراحل ۱ تا ۵ آن را دنبال کنید. خلاصه‌ی کانفیگ بک‌اند:

۱) نصب Xray (حداقل نسخه‌ی ۲۴.x؛ XHTTP از v1.8.16 به بعد موجود است، جدیدتر بهتر):

```bash
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
```

۲) گرفتن UUID (این مقدار را نگه دارید — هم در بک‌اند لازم است هم به مولد کانفیگ می‌دهید):

```bash
xray uuid
```

۳) گرفتن گواهی TLS با acme.sh (مثال standalone برای `xray.yourdomain.com`):

```bash
~/.acme.sh/acme.sh --issue -d xray.yourdomain.com --standalone -k ec-256
mkdir -p /etc/xray
~/.acme.sh/acme.sh --install-cert -d xray.yourdomain.com --ecc \
  --fullchain-file /etc/xray/cert.pem --key-file /etc/xray/key.pem
```

۴) نوشتن کانفیگ Xray در `/usr/local/etc/xray/config.json`:

```json
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "xhttp-in",
      "listen": "0.0.0.0",
      "port": 2096,
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "UUID-ای-که-گرفتید" }],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            { "certificateFile": "/etc/xray/cert.pem", "keyFile": "/etc/xray/key.pem" }
          ]
        },
        "xhttpSettings": { "path": "/your-secret-path", "host": "xray.yourdomain.com", "mode": "auto" }
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ]
}
```

۵) تست و اجرا:

```bash
xray -test -config /usr/local/etc/xray/config.json   # باید Configuration OK بدهد
systemctl restart xray
curl -vk https://127.0.0.1:2096/your-secret-path     # پاسخ 404 یعنی Xray بالا است ✓
```

> **نکته:** گواهی TLS بک‌اند باید از یک مرجع معتبر (Let's Encrypt و…) باشد؛ سرور Vercel گواهی self-signed را قبول نمی‌کند.

---

## مرحله ۲ — دیپلوی روی Vercel

### روش A — داشبورد (ساده‌تر)

1. این مخزن را Fork کنید (یا به‌صورت zip آپلود کنید).
2. در [vercel.com](https://vercel.com) → **Add New → Project** → مخزن را انتخاب کنید.
3. قبل از دیپلوی، در بخش **Environment Variables** مقادیر را اضافه کنید (جدول پایین).
4. **Deploy** را بزنید. آدرس پروژه می‌شود `https://<project-name>.vercel.app`.

### روش B — CLI

```bash
git clone https://github.com/YOUR-USERNAME/vercel-xhttp-v2ray-generator.git
cd vercel-xhttp-v2ray-generator
npm i -g vercel
vercel login
vercel            # دیپلوی preview
# متغیرها را اضافه کنید:
vercel env add XRAY_BACKEND_URL production
vercel env add XHTTP_SECRET_PATH production
# (برای بقیه متغیرها هم همین‌طور)
vercel --prod     # دیپلوی نهایی
```

### متغیرهای محیطی

| متغیر | اجباری؟ | توضیح |
|---|---|---|
| `XRAY_BACKEND_URL` | ✅ | آدرس inbound بک‌اند. فرم پیشنهادی (با path): `https://xray.yourdomain.com:2096/your-secret-path` — در این حالت مسیر بک‌اند ملاک است. اگر فقط origin بدهید (`https://xray.yourdomain.com:2096`)، همان path درخواست کلاینت عیناً پاس می‌شود. |
| `RELAY_PUBLIC_HOST` | — | دامنه‌ی دیپلوی شما یا دامنه‌ی اختصاصی؛ در لینک VLESS به‌عنوان `host` می‌نشیند. اگر خالی باشد، از خود درخواست حدس زده می‌شود (`<project>.vercel.app`). |
| `RELAY_FRONT_DOMAIN` | — | دامنه‌ی TLS/SNI؛ پیش‌فرض `vercel.com` (استتار). اگر نمی‌خواهید استتار کنید، همان دامنه‌ی خودتان را بگذارید. |
| `XHTTP_SECRET_PATH` | — | مسیر کانفیگ تولیدشده؛ پیش‌فرض `/your-secret-path`. **باید با path بک‌اند یکسان باشد.** |
| `XRAY_UUID` | — | اگر UUID بک‌اندتان را اینجا بگذارید، کانفیگ همان UUID را می‌گیرد (پیشنهادی). وگرنه هر بار UUID جدید تولید می‌شود که باید به‌صورت دستی به clients بک‌اند اضافه کنید. |
| `CONFIG_API_SECRET` | — | اگر تنظیم شود، مسیر `/api/generate-config` هدر `x-api-secret` با همین مقدار می‌خواهد (پیشنهاد می‌شود). |
| `FIREFOX_EMAIL` / `FIREFOX_PASSWORD` | — | ایمیل و رمز اکانت فایرفاکس؛ اگر ست کنید، می‌توانید بدون body هم درخواست بزنید. **هرگز در repo عمومی commit نکنید — فقط در Vercel env بگذارید.** |
| `FXA_AUTH_MODE` | — | `real` (پیش‌فرض) = لاگین واقعی اکانت فایرفاکس؛ `mock` = فقط برای تست، هر اعتباری را قبول می‌کند. |
| `FXA_AUTH_SERVER_URL` | — | پیش‌فرض `https://api.accounts.firefox.com/v1` (نیازی به تغییر نیست). |

### تست بعد از دیپلوی

```bash
curl -I https://your-project.vercel.app/your-secret-path
```

| خروجی | معنی |
|---|---|
| `HTTP/2 404` | ✅ رله درست کار می‌کند (404 از خود Xray می‌آید چون UUID نفرستاده‌اید) |
| `HTTP/2 500` | `XRAY_BACKEND_URL` ست نشده |
| `HTTP/2 502` | بک‌اند در دسترس نیست (دامنه/پورت/گواهی را چک کنید) |
| `HTTP/2 401` + صفحه‌ی HTML | Vercel Deployment Protection روشن است؛ در Settings خاموشش کنید |

---

## مرحله ۳ — تولید کانفیگ با احراز هویت فایرفاکس

### درخواست

```bash
curl -s -X POST https://your-project.vercel.app/api/generate-config \
  -H "Content-Type: application/json" \
  -H "x-api-secret: YOUR-SECRET" \
  -d '{"email": "your-firefox-account@example.com", "password": "your-password"}'
```

اگر `FIREFOX_EMAIL`/`FIREFOX_PASSWORD` را در env ست کرده‌اید، `email` و `password` در body اختیاری‌اند. اگر UUID بک‌اند را می‌خواهید ثابت بماند، آن را هم بفرستید: `"uuid": "..."` (یا `XRAY_UUID` را در env بگذارید).

### پاسخ

```json
{
  "authMode": "real",
  "uuid": "3b8f2c9e-…",
  "vlessLink": "vless://3b8f2c9e-…@vercel.com:443?encryption=none&security=tls&sni=vercel.com&alpn=h2&fp=chrome&type=xhttp&path=%2Fyour-secret-path&host=your-project.vercel.app&mode=auto#MyVercelRelay",
  "v2rayConfig": { "log": {}, "inbounds": [], "outbounds": [], "routing": {} }
}
```

- `vlessLink` — لینک اشتراک آماده‌ی import در v2rayN/Hiddify
- `v2rayConfig` — فایل کامل `config.json` هسته‌ی Xray (همان ساختار پوشه‌ی `v2rayN/bin/xray/config.json`)
- `uuid` — شناسه‌ای که در بک‌اند هم باید وجود داشته باشد

> **مهم — هماهنگی UUID:** کانفیگ تولیدشده فقط وقتی کار می‌کند که همان UUID در `clients` بک‌اند باشد. ساده‌ترین راه: UUID بک‌اند را در env با نام `XRAY_UUID` بگذارید تا مولد همان را برگرداند.

### جریان احراز هویت چیست؟

`lib/fxa.js` همان جریان پکیج `fxa` پروژه‌ی arman-vpn-client را با Web Crypto پیاده کرده است:

1. **لاگین** — رمز با PBKDF2 و HKDF (پروتکل onepw موزیلا) به `authPW` کشیده می‌شود و به `POST /v1/account/login` می‌رود.
2. **توکن OAuth** — با HAWK و grant نوع `fxa-credentials` توکن می‌گیرد (فقط به‌عنوان اثبات اعتبار نشست؛ توکن هیچ‌جا ذخیره یا برگردانده نمی‌شود).
3. **تأیید نشست** — با هدر HAWK از `GET /v1/account/profile` پروفایل را می‌گیرد.

این کد با تست‌های برد-برد (تقاطع با `node:crypto`) صحت‌سنجی شده و کلیدهای HAWK دقیقاً مطابق پیاده‌سازی مرجع ساخته می‌شود. اعتبارنامه‌ها فقط در همان لحظه‌ی درخواست استفاده می‌شوند و هرگز ذخیره یا لاگ نمی‌شوند.

### اگر خطای 406 گرفتید (چالش Fastly)

لبه‌ی حساب موزیلا (Fastly) برای IPهای مشکوک (دیتاسنترها) یک چالش ضدربات برمی‌گرداند و اسکریپت چالش را فقط به کلاینت‌های با اثرانگشت TLS مرورگرمانند می‌دهد — `arman-vpn-client` این را با پشته‌ی TLS فایرفاکس (uTLS) حل می‌کند که در توابع Edge قابل بازتولید نیست. `lib/fxa.js` حل‌کننده‌ی چالش (PoW/PAT/clientmetrics) را هم دارد و در محیط‌هایی که Fastly اسکریپت را تحویل بدهد خودکار انجامش می‌دهد.

راه‌حل‌ها به ترتیب:

1. **ساختن لینک دستی (سریع‌ترین راه):** به مولد اصلاً نیازی نیست — سه مقدار (UUID، مسیر مخفی و آدرس دیپلوی خودتان) را در این قالب بگذارید:
   ```text
   vless://YOUR-UUID@vercel.com:443?encryption=none&security=tls&sni=vercel.com&alpn=h2&fp=chrome&type=xhttp&path=%2Fyour-secret-path&host=your-project.vercel.app&mode=auto#MyVercelRelay
   ```
   (فقط `YOUR-UUID` و `host=your-project.vercel.app` و `path=` را با مقادیر خودتان عوض کنید.) مرحله ۴ را برای import ببینید.
2. **تولید محلی از IP خانگی:** چالش اصلاً برای IPهای معمولی فعال نمی‌شود؛ همان دقایق اول جواب می‌گیرید:
   ```bash
   FIREFOX_EMAIL=you@example.com FIREFOX_PASSWORD='…' npm run test:fxa
   # یا با سرور محلی:
   npm run dev
   curl -s -X POST http://localhost:3000/api/generate-config \
     -H 'Content-Type: application/json' \
     -d '{"email":"you@example.com","password":"…"}'
   ```
   کانفیگ را کپی کنید و در v2rayN بگذارید — مولد کانفیگ برای کار کردن به Vercel نیاز ندارد.
3. اگر روی دیپلوی Vercel هم 406 گرفتید، ممکن است از IPهای Vercel چالش بیاید؛ در این حالت از روش ۱ یا ۲ استفاده کنید و رله را جدا از مولد به کار بگیرید.
4. `FXA_AUTH_MODE=mock` فقط برای تست زیرساخت (بدون احراز هویت واقعی).

---

## مرحله ۴ — استفاده در v2rayN / Hiddify

### v2rayN (ویندوز)

1. کانفیگ تولیدشده را ذخیره کنید: خروجی `v2rayConfig` را با نام `config.json` جایگزین `v2rayN\bin\xray\config.json` کنید (یا از لینک VLESS استفاده کنید — ساده‌تر).
2. روش لینک: در v2rayن گزینه‌ی **Servers → Import from clipboard** با لینک `vless://…`.
3. هسته باید **Xray-core** باشد (V2Ray-core ساپورت XHTTP ندارد). Mux را خاموش کنید.
4. بعد از اتصال، در مرورگر `https://ifconfig.me` را باز کنید — باید IP سرور VPS شما را نشان دهد.

### Hiddify (اندروید/iOS/مک/ویندوز)

1. `+` → **از کلیپ‌بورد** لینک `vless://…` را بچسبانید.
2. نوع باید **XHTTP** نشان داده شود؛ در صورت نیاز مقادیر دستی (جدول پایین) را وارد کنید.

### مقادیر دستی (اگر خواستید خودتان وارد کنید)

| فیلد | مقدار |
|---|---|
| Address | `vercel.com` (یا دامنه‌ی اختصاصی) |
| Port | `443` |
| UUID | UUID تولیدشده (همان که در بک‌اند است) |
| TLS | on |
| SNI | `vercel.com` |
| Fingerprint | `chrome` |
| ALPN | `h2` |
| Type (transport) | `xhttp` |
| Path | `/your-secret-path` |
| Host | `your-project.vercel.app` |
| Mode | `auto` |

---

## تست محلی قبل از دیپلوی

```bash
npm test     # ۲۰ تست: رمزنگاری FxA، ساختار کانفیگ، فوروارد رله (شامل مسیرهای نشست XHTTP)، استریم، هدرها
npm run dev  # سرور محلی روی localhost:3000 (روتینگ مثل vercel.json)
FIREFOX_EMAIL=… FIREFOX_PASSWORD=… npm run test:fxa   # لاگین واقعی فایرفاکس
```

تست `npm test` به شبکه یا اعتبارنامه نیاز ندارد و کلیدسازی (HKDF/PBKDF2/HAWK) را با `node:crypto` مقایسه می‌کند.

---

## عیب‌یابی

| مشکل | علت / راه‌حل |
|---|---|
| `500 XRAY_BACKEND_URL is not set` | متغیر ست نشده یا بعد از ست‌کردن redeploy نشده |
| `502 Bad Gateway: Tunnel Failed` | بک‌اند پایین است، پورت/دامنه اشتباه است، گواهی نامعتبر است، یا فایروال بسته |
| اولین اتصال بعد از چند دقیقه کند است (بک‌اند Render) | سرویس Free خوابیده؛ ~۱ دقیقه تا بیدارشدن. پینگر هر ۱۰ دقیقه بگذارید (بخش بدون VPS، گام ۶) |
| کلاینت وصل نمی‌شود | UUID کلاینت و بک‌اند یکسان نیست؛ `path` یکسان نیست؛ هسته‌ی کلاینت XHTTP ندارد (Xray-core را به‌روز کنید)؛ Mux خاموش باشد |
| سرعت پایین / قطع‌ووصلی | محدودیت ۳۰۰ ثانیه‌ی استریم Vercel (جدول پایین)؛ mode=auto نشست‌ها را بازمی‌سازد. مصرف زیاد دارید؟ پلن Pro یا چند دیپلوی Hobby |
| `401 authentication_failed` | ایمیل/رمز فایرفاکس اشتباه است (errno 103) یا اکانت وجود ندارد (errno 102) |
| `406` از مولد کانفیگ | چالش Fastly — بخش [مرحله ۳](#اگر-خطای-406-گرفتید-چالش-fastly) را ببینید (سریع‌ترین راه: لینک دستی) |
| صفحه‌ی HTML به‌جای پاسخ رله | Vercel Deployment Protection روشن است؛ خاموشش کنید |

---

## محدودیت‌های Vercel

اعداد از مستندات رسمی Vercel در زمان نوشتن این راهنما هستند؛ برای آخرین مقادیر [vercel.com/docs/limits](https://vercel.com/docs/limits) را ببینید.

| محدودیت | پلن Hobby (رایگان) |
|---|---|
| شروع پاسخ (Edge) | ۲۵ ثانیه |
| حداکثر مدت استریم پاسخ | ۳۰۰ ثانیه |
| Fast Data Transfer (کلاینت ↔ Vercel) | ۱۰۰ GB / ماه |
| **Fast Origin Transfer (Vercel ↔ سرور شما)** | محدود — برای رله بحرانی است |

**مهم:** هر بایت ترافیک پروکسی **دو بار** حساب می‌شود (کلاینت↔Vercel و Vercel↔بک‌اند). برای چت و مرور و موزیک کافی است؛ برای ویدیو 4K یا دانلود سنگین مناسب نیست و در صورت پر شدن سهمیه، حساب Hobby تا ۳۰ روز pause می‌شود. مصرف را در Dashboard → Usage مراقب باشید.

---

## نکات امنیتی

- رمز اکانت فایرفاکس را فقط در env های Vercel یا در body درخواست HTTPS بفرستید؛ هرگز در کد یا git نگذارید (فایل `.env` در `.gitignore` است).
- `CONFIG_API_SECRET` را فعال کنید تا غریبه‌ها نتوانند از مولد کانفیگ شما استفاده کنند.
- `FXA_AUTH_MODE=mock` را روی دیپلوی عمومی روشن نگذارید.
- رله هر path و query را به بک‌اند فوروارد می‌کند؛ امنیت شما UUID قوی + مسیر مخفی + TLS معتبر بک‌اند است. در فایروال VPS فقط ترافیک لازم را باز بگذارید.

جزئیات بیشتر در [SECURITY.md](./SECURITY.md).

---

## سپاس‌گزاری

- [hbikhish/Vercel-XHTTP](https://github.com/hbikhish/Vercel-XHTTP) — معماری رله‌ی XHTTP روی Vercel Edge و راهنمای فارسی آن
- [armanlife/arman-vpn-client](https://github.com/armanlife/arman-vpn-client) — منطق لاگین و HAWK اکانت فایرفاکس (پکیج `core/internal/fxa`)
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — هسته‌ی VLESS و XHTTP

## لایسنس

[MIT](./LICENSE)
