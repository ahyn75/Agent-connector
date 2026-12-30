# AgentBridge (`SSH+ v2`)

**ارتباط امن‌تر از SSH با هاست‌های اشتراکی بدون SSH و Git — در قالب یک اسکیل + MCP Server + یک پوشهٔ آمادهٔ آپلود.**

> Universal, zero-dependency SSH+ v2 bridge for shared hosting (cPanel, DirectAdmin, Plesk, FTP). One command generates a drop-in PHP folder + `.zip` ready to upload, with mutual Host Key authentication, ECDH P-256 PFS, AES-256-GCM, DEFLATE compression, per-packet dual signatures, chunked/turbo ZIP deployment, atomic releases, auto-discovering SQL Studio, smart Shell/PHP runtime, and tamper-evident audit logs.

---

## شروع سریع (کمتر از ۶۰ ثانیه)

### ۱. ساخت پوشه و فایل ZIP آمادهٔ آپلود روی سرور

```bash
node bin/agent-bridge.mjs pack --url=https://example.com/agent-bridge --stealth
```

این دستور به‌صورت خودکار:
- جفت‌کلید نامتقارن کلاینت (`p256`) می‌سازد (کلید خصوصی **هرگز** آپلود نمی‌شود).
- جفت‌کلید میزبان سرور (`_vault/host_key.json`) می‌سازد و اثرانگشت آن را در `.agent-bridge/known_hosts.json` پین می‌کند (ضد حملهٔ MITM).
- توکن مخفی‌سازی (`X-Agent-Knock` با پاسخ جعلی **Apache 404**) و راز وب‌هوک را تولید می‌کند.
- یک پوشهٔ آماده و یک فایل **`.zip`** داخل `dist/` تحویل می‌دهد.

*(اختیاری: با `--totp` احراز هویت دومرحله‌ای RFC 6238، با `--jail=subdir` محدودیت پوشه، با `--scopes=...` محدودیت دسترسی و با `--from=IP/CIDR` محدودیت IP فعال کنید.)*

### ۲. آپلود روی هاست اشتراکی

فایل `dist/<folder>.zip` را در File Manager هاست (مثلاً `public_html/`) آپلود و Extract کنید. **هیچ تنظیم دستی یا ویرایش `.env` روی سرور لازم نیست.**

### ۳. تست اتصال و استفاده

```bash
node bin/agent-bridge.mjs health
node bin/agent-bridge.mjs shell
```

---

## نصب روی ایجنت‌ها

### نصب به‌عنوان اسکیل قابل‌حمل (Antigravity / Cursor / Claude Code / Codex / Windsurf)

```bash
node bin/agent-bridge.mjs install --target=/path/to/your-project
```

### نصب به‌عنوان پلاگین کامل + MCP Server در Antigravity

```bash
node bin/agent-bridge.mjs install --global-antigravity
```

پس از نصب پلاگین در Antigravity، ۱۲ ابزار بومی MCP (`bridge_pack_server`, `bridge_health`, `bridge_fs_explore`, `bridge_fs_read`, `bridge_fs_write`, `bridge_fs_patch`, `bridge_deploy_sync`, `bridge_archive`, `bridge_exec`, `bridge_sql`, `bridge_logs_ops`, `bridge_profiles`) در دسترس ایجنت قرار می‌گیرند.

---

## چرا `SSH+ v2` از خود SSH هم قوی‌تر است؟

- **احراز هویت دوطرفه + پینینگ کلید میزبان (`known_hosts.json`)**: حتی پشت CDN/Cloudflare هیچ‌کس نمی‌تواند نقش سرور را جعل کند.
- **تبادل کلید موقت ECDH P-256 + HKDF-SHA256 + AES-256-GCM (PFS)**: رمزنگاری سرتاسری با فشرده‌سازی خودکار `DEFLATE`.
- **امضای مستقل روی تک‌تک پکت‌ها (Dual Proof)**: حتی لو رفتن کلید نشست در حافظه امکان تزریق دستور نمی‌دهد.
- **لغو فوری کلید در میانهٔ نشست فعال**: با حذف خط کلید از `_vault/authorized_keys`، اولین پکت بعدی با `401 key_revoked` قطع می‌شود.
- **مخفی‌سازی Stealth 404 + Fail2Ban تصاعدی + زنجیرهٔ Audit هش‌شده (`audit-verify`)**.

---

## اجرای تست‌های خودکار End-to-End

```bash
npm test
# or:
node tests/run_all_tests.mjs
```

---

## ساختار پروژه

- `server-template/agent-bridge/` — قالب سرور مستقل PHP 8.1+ (بدون نیاز به Composer یا `ext-zip`!)
- `lib/` — کتابخانه‌های بدون وابستگی (`crypto-sshplus.mjs`, `zip.mjs`, `config-store.mjs`, `client.mjs`, `packager.mjs`)
- `bin/agent-bridge.mjs` — CLI کامل + `pack` + `install` + ترمینال تعاملی `shell`
- `bin/mcp-server.mjs` — سرور بومی MCP روی stdio (پشتیبانی از NDJSON و Content-Length)
- `skills/agent-bridge/` — اسکیل و مستندات فنی
- `plugin.json` / `mcp_config.json` / `rules/AGENTS.md` / `assets/logo.svg` — بستهٔ کامل پلاگین Antigravity
- `tests/run_all_tests.mjs` — مجموعهٔ تست‌های یکپارچه روی سرور PHP واقعی
