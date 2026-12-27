# کلود سیویلیزیشن (فارسی)

> **یک خط لولهٔ ترمیم خودکار و انسان‌محور برای مخازن گیت‌هاب** — به‌همراه جعبه‌ابزار پساکوانتومی (PQC) بدون وابستگی اجباری.

[English README](../../README.md) · [مستندات PQC](../PQC.md) · [Work Order](../WORK_ORDER.md) · [معماری](../ARCHITECTURE.md)

## این پروژه چه می‌کند؟

Cloud Civilization تغییرات را از روی **Work Order**های قابل‌حسابرسی اجرا می‌کند:
اعتبارسنجی مسیرها، اعمال تغییرات فقط در فایل‌های اعلام‌شده، اجرای دستورهای تست (اختیاری در sandbox یا کانتینر)، بازبینی خودکار، و ساخت Pull Request — اما **همیشه پیش از انتشار در دروازهٔ انسانی متوقف می‌شود**. هیچ مسیری در Orchestrator وجود ندارد که بدون تأیید انسان push کند یا PR بسازد.

## نصب سریع

```bash
# نصب از PyPI (بدون وابستگی اجباری)
python -m pip install cloud-civilization
python -m civilization version

# نصب editable برای توسعه
git clone https://github.com/rahimira2/cloud-civilization.git
cd cloud-civilization
python -m pip install -e ".[dev]"

# افزونه‌های اختیاری (هرگز برای هسته یا CI پیش‌فرض لازم نیستند)
python -m pip install -e ".[pqc,crypto]"
```

## شروع امن بدون گیت‌هاب

```bash
python -m civilization init                 # ساخت .civilization.toml
python -m civilization doctor               # بررسی ابزارها و محیط
python -m civilization demo --workspace /tmp/civilization-demo
python -m civilization config show
```

## گردش‌کار کوتاه

1. `civilization analyze <repo-url> --name <name>` — ساخت Blueprint
2. `civilization draft <name>` — اسکلت Work Order و context pack
3. نوشتن `workorders/<name>/workorder.json`
4. `civilization workorder lint workorders/<name>/workorder.json`
5. `civilization build workorders/<name>/workorder.json --sandbox`
6. `civilization review <name> --base auto --sandbox --test-command "pytest -q"`
7. `civilization orchestrate --repo-name <name> --sandbox` — توقف در `awaiting_human_approval`
8. `civilization publish <name> --approved --dry-run` و سپس `civilization publish <name> --approved`

## PQC در یک نگاه

```bash
python -m civilization pqc backend --json
python -m civilization pqc selftest --quick
python -m civilization pqc scan . --cbom cbom.json --sarif results.sarif --fail-on high --json
python -m civilization pqc plan . --output plan.json --markdown plan.md --json
python -m civilization pqc draft . --output workorder.json
```

> [!WARNING]
> جعبه‌ابزار مرجع در `civilization/pqcrypto.py` **صرفاً برای تست، آموزش و اسکلت مهاجرت** است:
> constant-time نیست، به‌صورت مستقل audit نشده و دارای گواهی FIPS/ACVP نیست. زیرمجموعهٔ کوچک بردارهای ACVP فقط تست رگرسیون است، نه اعتبارسنجی ACVP/CAVP. برای محافظت از دارایی‌های واقعی از آن استفاده نکنید؛ در تولید از کتابخانه‌های audit‌شده (liboqs، OpenSSL 3.5+، BoringSSL) یا HSM/KMS با پشتیبانی PQC استفاده کنید.

## محدودیت‌های صادقانه

- Reviewer یک اسکنر هیوریستیک به‌همراه تست‌های پیکربندی‌شده است؛ اثبات درستی یا امنیت نیست.
- Sandbox و کانتینر «defense-in-depth» هستند، نه VM.
- اسکنر PQC یک فهرست اولیه است؛ می‌تواند کدهای رمزنگاری سفارشی/کامپایل‌شده را از دست بدهد یا در اسناد/کامنت‌ها false positive بدهد.
- `pqc bench` فقط زمان‌سنجی wall-clock است و ارزیابی side-channel یا constant-time نیست.

فهرست کامل در [بخش Limitations در README اصلی](../../README.md#limitations-honest-and-complete) آمده است.

## مستندات بیشتر

- [راهنمای کامل PQC](../PQC.md)
- [مشخصات Work Order](../WORK_ORDER.md)
- [معماری، ماشین حالت و کدهای خروج](../ARCHITECTURE.md)
- [راهنمای ارتقا](../UPGRADE.md)
- [سیاست امنیتی](../../SECURITY.md)
- [نقشهٔ راه](../../ROADMAP.md)
- [مقایسه با ابزارهای مشابه](../COMPARISON.md)
- [سازگاری و Deprecation](../COMPATIBILITY.md)
- [مشارکت](../../CONTRIBUTING.md)
