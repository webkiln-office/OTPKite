<div align="center">
  <img src="./assets/logo.jpg" alt="OTPKite Logo" width="80" height="80" />
  <h1>OTPKite</h1>
  <p>
    <strong>Self-hosted, open-source WhatsApp OTP API &amp; React Console.</strong>
  </p>
  <p>
    <img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT License" />
    <img src="https://img.shields.io/badge/React-19-0f172a?style=flat-square&logo=react&logoColor=61DAFB" alt="React 19" />
    <img src="https://img.shields.io/badge/TypeScript-Ready-0f172a?style=flat-square&logo=typescript&logoColor=3178C6" alt="TypeScript" />
    <img src="https://img.shields.io/badge/Node.js-20+-0f172a?style=flat-square&logo=node.js&logoColor=22c55e" alt="Node.js" />
  </p>
</div>

<p align="center">
  <img src="./assets/poster-1-hero.jpg" alt="OTPKite Hero Banner" width="100%" />
</p>

> [!WARNING]
> **Baileys** uses the unofficial WhatsApp Web protocol — use a **dedicated secondary number** to avoid bans. For production, switch to `WHATSAPP_PROVIDER=meta` (Official Meta Cloud API). Never expose `wa_live_...` keys in frontend apps or APKs.

---

## Features

- **8-Digit Pairing Auth** — link WhatsApp directly in the dashboard (no QR scan)
- **Custom Endpoints** — isolated `/api/v1/apps/<slug>` routes per app
- **SHA-256 API Keys** — shown once, timing-safe OTP verification, rate limited
- **Live Message Designer** — custom spacing, bold OTP & real-time WhatsApp preview
- **Built-in API Docs** — copyable snippets for cURL, JavaScript, Node.js & Python
- **Dual Provider** — Baileys (free/self-hosted) or Official Meta Cloud API
- **SQLite-Backed Storage** — crash-safe database (`data/otpkite.sqlite`), auto-migrates old `db.json` installs
- **Automatic Retries** — transient send failures are retried with backoff before failing over or giving up
- **2FA for Admin Login** — optional TOTP (Google Authenticator / Authy / 1Password) on top of the admin password
- **Scheduled Backups** — periodic DB + WhatsApp session snapshots, downloadable from the dashboard

<p align="center">
  <img src="./assets/poster-2-dashboard.jpg" alt="React Dashboard" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-3-pairing.jpg" alt="8-Digit Pairing Auth" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-4-security.jpg" alt="API Key Protection" width="100%" />
</p>

<p align="center">
  <img src="./assets/poster-5-templates.jpg" alt="Custom Templates" width="100%" />
</p>

---

## Quick Start

Requires **Node.js 20+** and **`pnpm`**.

```bash
git clone https://github.com/webkiln-office/OTPKite.git
cd OTPKite
pnpm install
cp .env.example .env
pnpm build && pnpm start
```

Open **`http://localhost:3000`**, link a sender in **Auth**, create an app in **Apps**, and test in **Test**.

---

## API Usage

Pass your app key in `x-api-key: wa_live_...` (or `Authorization: Bearer ...`).

```bash
# Send OTP
curl -X POST "http://localhost:3000/api/v1/apps/my-app/send-otp" \
  -H "Content-Type: application/json" \
  -H "x-api-key: wa_live_YOUR_KEY" \
  -d '{"phone": "919876543210"}'

# Verify OTP
curl -X POST "http://localhost:3000/api/v1/apps/my-app/verify-otp" \
  -H "Content-Type: application/json" \
  -H "x-api-key: wa_live_YOUR_KEY" \
  -d '{"phone": "919876543210", "otp": "482915"}'
```

Full **JavaScript**, **Node.js**, and **Python** examples are built right into the dashboard's **Docs** tab.

---

## Deploy

<p align="center">
  <img src="./assets/poster-6-deploy.jpg" alt="Deploy Anywhere" width="100%" />
</p>

- **Render:** `render.yaml` included (`pnpm install && pnpm build` → `pnpm start`). Set `ADMIN_PASSWORD` and attach a Persistent Disk for `auth_info/` & `data/` (the SQLite database and all backups live under `data/`, so this one disk covers both).
- **Meta Cloud API:** Set `WHATSAPP_PROVIDER=meta`, `WHATSAPP_PHONE_NUMBER_ID`, and `WHATSAPP_ACCESS_TOKEN` in `.env`.
- **2FA:** Go to the **Security** tab in the dashboard → *Set Up 2FA* → scan/enter the secret in your authenticator app → confirm the 6-digit code.
- **Backups:** Automatic every `BACKUP_INTERVAL_HOURS` (default 6), keeping the last `BACKUP_RETENTION_COUNT` (default 14) of each type. Download any snapshot from the **Security** tab, or copy the whole `data/backups/` folder off the server yourself for offsite safekeeping.

---

## License

[MIT](./LICENSE)

---

<p align="center"><sub>Made by Webkiln</sub></p>
