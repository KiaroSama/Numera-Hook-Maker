<div align="center">

<img src="assets/logo.png" alt="لوگوی Numera Hook Maker" width="240" />

# Numera Hook Maker

‏⁧**ابزار تک‌فایلیِ Rust برای ساخت، نصب، پل‌زدن و مدیریت هوک‌های عامل‌های کدنویسی در ویندوز و لینوکس.**⁩

[![CI](https://img.shields.io/github/actions/workflow/status/KiaroSama/Numera-Hook-Maker/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/ci.yml)
[![coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/KiaroSama/bb7ed37c2b10e456d74adf58f6bc934a/raw/coverage.json&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/coverage.yml)
[![Gitleaks](https://img.shields.io/github/actions/workflow/status/KiaroSama/Numera-Hook-Maker/gitleaks.yml?branch=main&event=push&label=Gitleaks&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/gitleaks.yml)
[![مجوز اختصاصی نرم‌افزار](https://img.shields.io/badge/license-Proprietary-2563eb)](LICENSE)
[![آخرین تگ Git](https://img.shields.io/github/v/tag/KiaroSama/Numera-Hook-Maker?style=flat-square&color=c2415b&label=tag)](#releases-and-tags)
[![آخرین نسخه امضاشده](https://img.shields.io/github/v/release/KiaroSama/Numera-Hook-Maker?style=flat-square&color=e11d48&label=release)](https://github.com/KiaroSama/Numera-Hook-Maker/releases)
[![ساخته‌شده با Rust 1.100.1](https://img.shields.io/badge/Rust-1.100.1-8b5cf6)](rust-toolchain.toml)
[![پشتیبانی از ویندوز و لینوکس ۶۴بیتی](https://img.shields.io/badge/platform-Windows%20x64%2Farm64%20%7C%20Linux%20x64%2Farm64-0891b2)](.github/workflows/release.yml)
[![نصب باینری امضاشده و لانچر](https://img.shields.io/badge/install-Signed%20binary%20%2B%20launcher-4f46e5)](#شروع-کار)
[![مرجع هوک‌ها](https://img.shields.io/badge/docs-Hook%20reference-0284c7)](docs/HOOKS-FA.md)
[![اندازه زنده مخزن](https://img.shields.io/github/repo-size/KiaroSama/Numera-Hook-Maker?style=flat-square&color=ca8a04)](https://github.com/KiaroSama/Numera-Hook-Maker)
[![کلاینت‌های پشتیبانی‌شده](https://img.shields.io/badge/clients-Claude%20%7C%20Codex%20%7C%20Antigravity%20%7C%20OpenCode-b45309)](docs/HOOKS-FA.md)
[![۳۱ هوک آماده داخلی](https://img.shields.io/badge/hooks-31%20built--in-15803d)](docs/HOOKS-FA.md)
[![امضای Authenticode و RSA SHA-256](https://img.shields.io/badge/signing-Authenticode%20%2B%20SHA--256-475569)](docs/signing/publisher.json)
[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)

‏⁧[English](README.md) · [مرجع هوک‌ها](docs/HOOKS-FA.md) · [راهنمای مدیریت](docs/OPERATIONS-FA.md) · [تغییرات](CHANGELOG.md)⁩

</div>

## Numera Hook Maker چه کاری انجام می‌دهد؟

‏⁧این ابزار همهٔ ۳۱ هوک داخلی و کل مجموعهٔ مدیریت را درون یک فایل اجراییِ مستقل به زبان Rust (`bin/Numera Hook Maker.exe` در ویندوز و `bin/Numera Hook Maker` در لینوکس) جمع می‌کند. هوک‌ها را برای Claude Code و Codex CLI نصب و به‌روز می‌کند، برای هر پروژه‌ای که هوک Claude دارد به‌صورت خودکار پل‌های هم‌سو را در Antigravity و OpenCode می‌گذارد و دیگر برای اجرای هوک‌ها نیازی به اسکریپت‌های PowerShell نیست.⁩

## شروع کار

‏⁧بستهٔ امضاشدهٔ متناسب با سیستم ۶۴بیتی خود (`windows-x64`، `windows-arm64`، `linux-x64` یا `linux-arm64`) را از صفحهٔ [نسخه‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/releases) بگیرید و طوری استخراج کنید که فایل اجرایی در `bin/Numera Hook Maker.exe` (ویندوز) یا `bin/Numera Hook Maker` (لینوکس) قرار بگیرد.⁩

‏⁧برای باز کردن منوی ابزار می‌توانید لانچر سبک را در پوشهٔ پروژه اجرا کنید:⁩

- **ویندوز:** `.\run.ps1`
- **لینوکس:** `./run.sh`

‏⁧این دو لانچر منطق مستقلی ندارند؛ فقط وجود باینری را بررسی می‌کنند و بدون آرگومان منوی اصلی (`wizard`) را با همان گزینه‌های قبلی باز می‌کنند یا هر زیرفرمانی را مستقیم به باینری می‌سپارند.⁩

1. ‏⁧گزینهٔ `1` را برای ساخت یا نصب هوک و بعد `1` را برای «نصب هوک موجود» بزنید.⁩
2. ‏⁧می‌توانید یک هوک، گزینهٔ `2` برای گروه همگام‌سازی یا گزینهٔ `1` برای نصب گروه و همهٔ ۳۱ هوک را انتخاب کنید؛ انتخاب با فهرست و بازه مانند `3-8,20` هم پشتیبانی می‌شود. اگر چند هوک انتخاب کنید، نام و تعدادشان را می‌بینید. برای استفاده از رویدادهای پیشنهادی هر هوک و انتخاب یک‌بارهٔ کلاینت‌ها و پروژه‌ها، `Enter` بزنید. برای تنظیم جداگانهٔ هر هوک، `2` را بزنید.⁩
3. ‏⁧کلاینت‌های هدف را از فهرست مستقل چهار کلاینت انتخاب کنید: `1. All` (پیش‌فرض)، `2. Claude`، `3. Codex`، `4. Antigravity` یا `5. OpenCode` (انتخاب چندتایی با `,` و بازه با `-` مانند `2,4` یا `3-5` هم کار می‌کند). در هر گام ویزارد، وارد کردن `0` (`back=0`) دقیقاً یک مرحله به عقب برمی‌گردد. اگر هوک Claude روی پروژه‌ای نصب شود، پل‌های Antigravity (`.agents/hooks.json`) و OpenCode (`.opencode/plugins/numera-hook-maker-bridge/`) نیز خودکار ساخته می‌شوند.⁩
4. ‏⁧کلاینت را ببندید و دوباره باز کنید؛ در Codex با دستور `/hooks` فرمان ثبت‌شده را تایید کنید.⁩

## پل‌های خودکار Antigravity و OpenCode

‏⁧به جای نگهداری نسخهٔ جداگانهٔ هر هوک برای هر کلاینت، هر پروژه‌ای که هوک Claude دارد به‌صورت خودکار دو پل سبک دریافت می‌کند:⁩

- ‏⁧**Antigravity:** فایل `.agents/hooks.json` زیرفرمان `"<binary>" bridge antigravity` را صدا می‌زند و رویدادها را به هوک‌های همان پروژه می‌فرستد.⁩
- ‏⁧**OpenCode:** افزونهٔ `.opencode/plugins/numera-hook-maker-bridge/` زیرفرمان `"<binary>" bridge opencode` را اجرا می‌کند.⁩

‏⁧هر وقت این پل‌های محلی روی پروژه باشند، دیسپچرهای سراسری خودکار کنار می‌روند تا هوکی دو بار اجرا نشود و هنگام حذف آخرین هوک Claude، پل‌های خالی نیز پاک می‌شوند.⁩

## مدیریت موازی و بازآدرس‌دهی پروژه‌ها

- ‏⁧**آپدیت موازی (`update-fleet`):** در حالت پیش‌فرض وضعیت پروژه‌ها و جابه‌جایی‌های پیشنهادی را نشان می‌دهد. با `--only-project` پروژه را انتخاب کنید و با `--marker` و `--compare` نصب را بررسی کنید؛ با `--apply` رکوردهای کهنه و در انتظار و پل‌های Antigravity و OpenCode به‌روزرسانی می‌شوند (گزینهٔ `--config-path` مسیر کانفیگ سینک اختیاری را تعیین می‌کند).⁩
- ‏⁧**اصلاح پروژه‌های تغییرنام‌یافته (`relocate`):** مسیرهای قدیمی را قبل از اعتبارسنجی بازنویسی می‌کند و انتخاب چندتایی را با کاما و خط تیره (`2,4` یا `3-6`) و مقدار پیش‌فرض `All` (با زدن Enter) می‌پذیرد.⁩

## بنچمارک مقایسه (PowerShell در برابر Rust)

‏⁧اندازه‌گیری‌شده روی ویندوز ۶۴بیتی (میانهٔ ۵ اجرا پس از warmup برای نسخهٔ `--release` راست `1.100.1` در مقایسه با `pwsh 7.6.11`):⁩

| سناریو | نسخهٔ قبلی (`pwsh`) ms | نسخهٔ Rust ms | افزایش سرعت | کاهش اوج مصرف رم |
| --- | ---: | ---: | ---: | ---: |
| `Hook: Secrets-Check` | ۳۱۷۳٫۳ | ۱۹۶۸٫۰ | ۱٫۶۱ برابر سریع‌تر | ۹۴٫۳٪ کاهش (`176.2` -> `10.1 MB`) |
| `Hook: Writing-Voice-Check` | ۱۲۳۶٫۸ | ۶۵٫۱ | ۱۹٫۰۰ برابر سریع‌تر | ۹۰٫۵٪ کاهش (`98.3` -> `9.4 MB`) |
| `Hook: Ci-Status-Check` | ۱۴۸۳٫۵ | ۴۶٫۵ | ۳۱٫۹۰ برابر سریع‌تر | ۹۱٫۷٪ کاهش (`107.0` -> `8.9 MB`) |
| `CLI: Validate-Config` | ۱۰۶۸٫۰ | ۴۲٫۹ | ۲۴٫۹۰ برابر سریع‌تر | ۹۱٫۷٪ کاهش (`97.9` -> `8.1 MB`) |
| `CLI: Report-HookCost` | ۱۰۷۵٫۷ | ۵۳٫۲ | ۲۰٫۲۲ برابر سریع‌تر | ۹۱٫۰٪ کاهش (`106.9` -> `9.7 MB`) |
| `CLI: Status scan` | ۹۲۰۷٫۰ | ۹۴٫۰ | ۹۷٫۹۵ برابر سریع‌تر | ۹۶٫۳٪ کاهش (`315.1` -> `11.8 MB`) |
| `CLI: Update-Fleet` (۱۰ پروژه) | ۲۲۱۹٫۱ | ۳۶۸٫۶ | ۶٫۰۲ برابر سریع‌تر | ۸۹٫۲٪ کاهش (`181.8` -> `19.7 MB`) |

‏⁧حجم کل فایل‌های اجرایی قبلی ۴۶۰ اسکریپت (`6.87 MB` نیازمند PowerShell) بود که اکنون به یک باینری مستقل (`11.45 MB` روی ویندوز با لوگوی داخلی و بدون وابستگی بیرونی) به همراه دو لانچر سبک کاهش یافته است.⁩

<a name="releases-and-tags"></a>

## نسخه‌ها و تگ‌ها

‏⁧همهٔ نسخه‌های ۶۴بیتی ویندوز و لینوکس در محیط محافظت‌شدهٔ `numera-signing` داخل GitHub Actions ساخته و با گواهی Authenticode (به همراه تایم‌استمپ RFC 3161) و امضای RSA-3072 (`SHA256SUMS.sig`) و attestation منتشر می‌شوند. برای بررسی اصالت دانلود از فایل [docs/signing/publisher.json](docs/signing/publisher.json) استفاده کنید؛ فهرست کامل را در [تگ‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/tags)، [نسخه‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/releases) و [تغییرات](CHANGELOG.md) ببینید.⁩

## منابع و عیب‌یابی

- ‏⁧[مرجع هوک‌ها](docs/HOOKS-FA.md): رویدادها، تنظیمات و شیوهٔ گزارش هر ۳۱ هوک.⁩
- ‏⁧[راهنمای مدیریت](docs/OPERATIONS-FA.md): آپدیت گروهی، بازآدرس‌دهی، حذف، گزارش‌ها و قرارداد ذخیره‌سازی.⁩
- ‏⁧[بازیابی آزمون و به‌روزرسانی](docs/TEST-HOOK-RECOVERY.md) · [شواهد ورودی CI](docs/ci-input-evidence.md) · [تراکنش‌های ذخیره‌سازی](docs/STORAGE-TRANSACTIONS.md)⁩

## نویسنده

‏⁧[KiaroSama](https://github.com/KiaroSama) ([Kiaro.Sama.Dev@gmail.com](mailto:Kiaro.Sama.Dev@gmail.com))⁩

## مجوز

‏⁧تمام حقوق این نرم‌افزار اختصاصی برای KiaroSama محفوظ است؛ متن کامل در [LICENSE](LICENSE) آمده است.⁩

<a name="donate"></a>

## حمایت مالی

| ارز | شبکه | آدرس |
| --- | --- | --- |
| Bitcoin (BTC) | Bitcoin | `bc1qmth5m03pu5hujw5xw5jmywam3jj3sqwqupesdt` |
| USDT, BNB, USDC, etc. | BEP20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| USDT, TRX, USDC, etc. | TRC20 | `TWBA3xFTqgZAeAYMxqo85xWnzvty3DcAhw` |
| Ethereum (ETH) | ERC20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| TON | TON | `UQCN8Umo_OfOWqImZetQsrNStPcmLkMAKajFyiCOhso23NDb` |
| Litecoin (LTC) | LTC | `ltc1qntqnnrunadurnw4cshv3qgspywrueyyeyngwuy` |
| Solana (SOL) | Solana | `7B2wkczUjmkDhETwQuknBL8sUsbuV7nErxc317TmQuwR` |
| Polygon (POL) | Polygon | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
