# Security Policy

## 🔐 Credentials belong in environment variables — never in client-side code

- Firefox Account credentials (`FIREFOX_EMAIL` / `FIREFOX_PASSWORD`) must be provided to
  `/api/generate-config` as a **POST JSON body over HTTPS**, or stored as **Vercel
  environment variables** — never hardcoded in source, committed to git, or sent from
  client-side JavaScript on untrusted pages.
- `.env` files are git-ignored by this repository. Only `.env.example` (placeholders) is
  committed. If you ever committed real credentials, rotate the password immediately.
- The Firefox Account password is used **only** inside the request handling: it is stretched
  to `authPW` in memory, sent once to `api.accounts.firefox.com`, and never stored, logged,
  or included in any response. No session token, OAuth token, or refresh token is ever
  returned to the caller or written to disk — the OAuth token is fetched purely as proof of
  a valid session and discarded.

## Protect the generator route

Anyone who can reach `/api/generate-config` can test credentials against Firefox Accounts
through your deployment. Set `CONFIG_API_SECRET` in Vercel → Settings → Environment Variables
and send it with every call (`x-api-secret` header) so only you can use the generator.

## Mock mode is for testing only

`FXA_AUTH_MODE=mock` accepts any credentials. Never leave it enabled on a public
deployment — it lets anyone generate a client config for your backend.

## Relay exposure

`/api/proxy` forwards any path and query string to your backend Xray server. Your security
there is the VLESS UUID and TLS — use a strong UUID, a long random secret path, and keep the
origin's firewall closed to everything except Vercel (see the Vercel docs on restricting an
origin to Vercel traffic). Do not reuse a UUID from another service.

## Reporting a vulnerability

Please open a GitHub issue or contact the repository owner. Do not open public issues for
credential leaks — rotate first.

---

## 🔐 سیاست امنیتی (فارسی)

- رمز اکانت فایرفاکس را فقط با HTTPS و در بدنه‌ی درخواست POST، یا از طریق Environment
  Variableهای Vercel ارسال کنید؛ هرگز آن را در کد، گیت یا صفحه‌های عمومی قرار ندهید.
- متغیر `CONFIG_API_SECRET` را تنظیم کنید تا فقط شما بتوانید از مسیر `/api/generate-config`
  کانفیگ بگیرید.
- حالت `FXA_AUTH_MODE=mock` فقط برای تست است؛ روی دیپلوی عمومی فعالش نگذارید.
- امنیت بک‌اند شما به UUID و مسیر مخفی بستگی دارد؛ UUID قوی و path طولانی تصادفی انتخاب کنید.
