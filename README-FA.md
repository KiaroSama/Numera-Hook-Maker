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

‏⁧این ابزار همهٔ ۳۱ هوک داخلی و ابزارهای مدیریت را در یک فایل اجرایی مستقل به زبان Rust (`bin/Numera Hook Maker.exe` در ویندوز و `bin/Numera Hook Maker` در لینوکس) جمع می‌کند. هوک‌ها را برای چهار کلاینت جدول زیر نصب می‌کند و همگام‌سازی دانش، بررسی‌های ایمنی، تأیید CI و ممیزی وضعیت را بدون اسکریپت‌های PowerShell در زمان اجرای هوک انجام می‌دهد.⁩

## شروع کار

‏⁧بستهٔ امضاشدهٔ متناسب با سیستم ۶۴بیتی خود (`windows-x64`، `windows-arm64`، `linux-x64` یا `linux-arm64`) را از صفحهٔ [نسخه‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/releases) بگیرید و طوری استخراج کنید که فایل اجرایی در `bin/Numera Hook Maker.exe` (ویندوز) یا `bin/Numera Hook Maker` (لینوکس) قرار بگیرد.⁩
‏⁧در لینوکس، با `unzip` بسته را باز کنید تا مجوزهای اجرای فایل‌ها حفظ شود.⁩

‏⁧برای باز کردن منوی ابزار می‌توانید لانچر سبک را در پوشهٔ پروژه اجرا کنید:⁩

- **ویندوز:** `.\run.ps1`
- **لینوکس:** `./run.sh`

‏⁧این دو لانچر منطق مستقلی ندارند؛ فقط وجود باینری را بررسی می‌کنند و بدون آرگومان منوی اصلی (`wizard`) را با همان گزینه‌های قبلی باز می‌کنند یا هر زیرفرمانی را مستقیم به باینری می‌سپارند.⁩

1. ‏⁧گزینهٔ `1` را برای ساخت یا نصب هوک و بعد `1` را برای «نصب هوک موجود» بزنید.⁩
2. ‏⁧می‌توانید یک هوک، گزینهٔ `2` برای گروه همگام‌سازی یا گزینهٔ `1` برای نصب گروه و همهٔ ۳۱ هوک را انتخاب کنید؛ انتخاب با فهرست و بازه مانند `3-8,20` هم پشتیبانی می‌شود. اگر چند هوک انتخاب کنید، نام و تعدادشان را می‌بینید. برای استفاده از رویدادهای پیشنهادی هر هوک و انتخاب یک‌بارهٔ کلاینت‌ها و پروژه‌ها، `Enter` بزنید. برای تنظیم جداگانهٔ هر هوک، `2` را بزنید.⁩
3. ‏⁧کلاینت‌های هدف را از فهرست مستقل چهار کلاینت انتخاب کنید: `1. All` (پیش‌فرض)، `2. Claude`، `3. Codex`، `4. Antigravity` یا `5. OpenCode` (انتخاب چندتایی با `,` و بازه با `-` مانند `2,4` یا `3-5` هم کار می‌کند). در هر گام ویزارد، وارد کردن `0` (`back=0`) دقیقاً یک مرحله به عقب برمی‌گردد. اگر هوک Claude روی پروژه‌ای نصب شود، پل‌های Antigravity (`.agents/hooks.json`) و OpenCode (`.opencode/plugins/numera-hook-maker-bridge/`) نیز خودکار ساخته می‌شوند.⁩
4. ‏⁧کلاینت را ببندید و دوباره باز کنید؛ در Codex با دستور `/hooks` فرمان ثبت‌شده را تایید کنید.⁩

## روش‌های ثبت هوک در کلاینت‌ها

| شناسهٔ کلاینت | ثبت در پروژه | ثبت سراسری |
| --- | --- | --- |
| `claude` | `.claude/settings.local.json` یا `.claude/settings.json` مدیریت‌شده و موجود | `~/.claude/settings.json` |
| `codex` | `.codex/hooks.json` | `~/.codex/hooks.json` |
| `antigravity` | `.agents/numera-hooks.json` و پل `.agents/hooks.json` | `~/.agents/numera-hooks.json` (پیکربندی) |
| `opencode` | `.opencode/numera-hooks.json` و `.opencode/plugins/numera-hook-maker-bridge/` | `~/.opencode/numera-hooks.json` (پیکربندی) |

‏⁧Antigravity و OpenCode می‌توانند از طریق پل‌ها، هوک‌های Claude همان پروژه را هم اجرا کنند. ثبت مستقل با فایل پیکربندی خود کلاینت کار می‌کند و به تنظیمات Claude نیاز ندارد. تا وقتی ثبت مستقل یا ثبت Claude به پل نیاز داشته باشد، پل باقی می‌ماند و با وجود پل محلی، دیسپچر سراسری کنار می‌رود. ثبت سراسری پیکربندی این دو کلاینت به‌تنهایی پل پروژه را نصب نمی‌کند. Hermes جزو چهار مقصد نصب نیست. برای اجرای مستقیم هوک از `hook <Name> --client <id>` و یکی از چهار شناسهٔ جدول استفاده کنید.⁩

## مدیریت موازی و بازآدرس‌دهی پروژه‌ها

- ‏⁧**آپدیت موازی (`update-fleet`):** در حالت پیش‌فرض وضعیت پروژه‌ها و جابه‌جایی‌های پیشنهادی را نشان می‌دهد. با `--only-project` پروژه را انتخاب کنید و با `--marker` و `--compare` نصب را بررسی کنید؛ با `--apply` رکوردهای کهنه و در انتظار و پل‌های Antigravity و OpenCode به‌روزرسانی می‌شوند (گزینهٔ `--config-path` مسیر کانفیگ سینک اختیاری را تعیین می‌کند).⁩
- ‏⁧**اصلاح پروژه‌های تغییرنام‌یافته (`relocate`):** مسیرهای قدیمی را قبل از اعتبارسنجی بازنویسی می‌کند و انتخاب چندتایی را با کاما و خط تیره (`2,4` یا `3-6`) و مقدار پیش‌فرض `All` (با زدن Enter) می‌پذیرد.⁩

## بنچمارک تاریخی مقایسه (PowerShell در برابر Rust)

‏⁧این اعداد تاریخی در راهنمای نسخهٔ ۲٫۳٫۰ (`4ee898e`) آمده‌اند. اندازه‌گیری روی ویندوز x64، با میانهٔ ۵ اجرا پس از warmup، نسخهٔ `--release` راست `1.100.1` در برابر `pwsh 7.6.11` و ثبت اوج حافظه با Win32 `GetProcessMemoryInfo` انجام شد. نسخهٔ دقیق منبع هنگام اندازه‌گیری و تعریف واحد تاریخی MB ثبت نشده است.⁩

| سناریو | نسخهٔ قبلی (`pwsh`) ms | نسخهٔ Rust ms | افزایش سرعت | کاهش اوج مصرف رم |
| --- | ---: | ---: | ---: | ---: |
| `Hook: Secrets-Check` | ۳۱۷۳٫۳ | ۱۹۶۸٫۰ | ۱٫۶۱ برابر سریع‌تر | ۹۴٫۳٪ کاهش (`176.2` -> `10.1 MB`) |
| `Hook: Writing-Voice-Check` | ۱۲۳۶٫۸ | ۶۵٫۱ | ۱۹٫۰۰ برابر سریع‌تر | ۹۰٫۵٪ کاهش (`98.3` -> `9.4 MB`) |
| `Hook: Ci-Status-Check` | ۱۴۸۳٫۵ | ۴۶٫۵ | ۳۱٫۹۰ برابر سریع‌تر | ۹۱٫۷٪ کاهش (`107.0` -> `8.9 MB`) |
| `CLI: Validate-Config` | ۱۰۶۸٫۰ | ۴۲٫۹ | ۲۴٫۹۰ برابر سریع‌تر | ۹۱٫۷٪ کاهش (`97.9` -> `8.1 MB`) |
| `CLI: Report-HookCost` | ۱۰۷۵٫۷ | ۵۳٫۲ | ۲۰٫۲۲ برابر سریع‌تر | ۹۱٫۰٪ کاهش (`106.9` -> `9.7 MB`) |
| `CLI: Status scan` | ۹۲۰۷٫۰ | ۹۴٫۰ | ۹۷٫۹۵ برابر سریع‌تر | ۹۶٫۳٪ کاهش (`315.1` -> `11.8 MB`) |
| `CLI: Update-Fleet` (۱۰ پروژه) | ۲۲۱۹٫۱ | ۳۶۸٫۶ | ۶٫۰۲ برابر سریع‌تر | ۸۹٫۲٪ کاهش (`181.8` -> `19.7 MB`) |

‏⁧حجم تاریخی باینری ویندوز `11.45 MB` و حجم ۴۶۰ فایل قدیمی `.ps1` و `.cs` برابر `6.87 MB` گزارش شد. فایل اجرایی تأییدشدهٔ ویندوز در نسخهٔ ۲٫۳٫۰ دقیقاً ۱۴٬۲۷۶٬۸۱۶ بایت (۱۴٫۲۸ MB یا ۱۳٫۶۲ MiB) بود. پس از تأیید اصالت دانلود فعلی، در ویندوز `Get-Item 'bin/Numera Hook Maker.exe' | Select-Object Length` و در لینوکس `wc -c 'bin/Numera Hook Maker'` اندازه را بر حسب بایت نشان می‌دهد. MB یک میلیون بایت و MiB برابر ۱٬۰۴۸٬۵۷۶ بایت است.⁩

<a name="releases-and-tags"></a>

## نسخه‌ها و تگ‌ها

‏⁧بسته‌های چهار هدف ۶۴بیتی در GitHub Actions ساخته می‌شوند و امضا در محیط محافظت‌شدهٔ `numera-signing` انجام می‌شود. فایل اجرایی ویندوز امضای Authenticode و زمان‌مهر RFC 3161 دارد. هر بسته نیز امضای جداگانهٔ RSA-3072 با SHA-256 و گواهی منشأ ساخت دارد.⁩

‏⁧برای بررسی یک بستهٔ ZIP، فایل `.sig` همان بسته و `publisher-key.pem` را بگیرید. هش معتبر را مستقل از فایل‌های دانلودشده از [هویت ناشر](docs/signing/publisher.json) در نسخهٔ قابل‌اعتماد مخزن به دست آورید. هش SHA-256 کلید عمومی به قالب DER برابر `28a0652dc4ec9d157d2ebb1f8a4b77fa2efc0bb77347d727011b6f8e389f1e77` است.⁩

```sh
openssl pkey -pubin -in publisher-key.pem -outform DER | openssl dgst -sha256
```

‏⁧هش نمایش‌داده‌شده را با مقدار معتبر مقایسه کنید. اگر متفاوت بود یا فرمان خطا داد، ادامه ندهید. سپس امضای بسته را با نام واقعی فایل خود بررسی کنید.⁩

```sh
openssl dgst -sha256 -verify publisher-key.pem -signature numera-hook-maker-2.5.2-linux-x64.zip.sig numera-hook-maker-2.5.2-linux-x64.zip
```

‏⁧اگر هر چهار ZIP همراه با `SHA256SUMS` و `SHA256SUMS.sig` در دسترس است، با همان کلید معتبر، امضای فهرست و سپس هش همهٔ بسته‌ها را بررسی کنید.⁩

```sh
openssl dgst -sha256 -verify publisher-key.pem -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
```

‏⁧برای فایل اجرایی استخراج‌شدهٔ ویندوز، در PowerShell وضعیت Authenticode را ببینید و اثر انگشت امضاکننده را با مقدار معتبر `F66903A2E7AAFF06A8ED3E2446849FB21CF3EE7F` مقایسه کنید.⁩

```powershell
Get-AuthenticodeSignature -FilePath 'bin/Numera Hook Maker.exe' | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
```

‏⁧گواهی ناشر خودامضاست و ویندوز ممکن است زنجیره را بدون ثبت اعتماد محلی نامعتبر بداند. امضاکنندهٔ متفاوت، امضای مفقود یا مخدوش و ناموفق‌بودن بررسی ZIP را بررسی کنید. برای تأیید ZIP نیازی به نصب گواهی نیست. فهرست نسخه‌ها در [تگ‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/tags)، [نسخه‌ها](https://github.com/KiaroSama/Numera-Hook-Maker/releases) و [تغییرات](CHANGELOG.md) آمده است.⁩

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
