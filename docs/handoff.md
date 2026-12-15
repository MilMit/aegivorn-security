# ادامهٔ توسعه روی سیستم دیگر

فایل `aegivorn-security-1.0.0-beta.7-source.zip` را به سیستم دیگر منتقل و استخراج کنید. این فایل سورس PHP، رابط مدیریت، ترجمه، تست، گردش کار CI، ابزارهای مستقل هوش تهدید و فایل‌های قفل را دارد. بستهٔ سورس شامل `vendor`، `node_modules` یا داده‌های سایت آزمایشی نیست. برای نصب در وردپرس، فایل `aegivorn-security-1.0.0-beta.7.zip` را منتقل کنید.

از ریشهٔ سورس با PHP 8.3 یا بالاتر، Composer، Node.js و ابزارهای خط فرمان GNU اجرا کنید. در ویندوز می‌توانید از WSL استفاده کنید.

```bash
composer install
npm ci --ignore-scripts
vendor/bin/phpunit --do-not-cache-result
vendor/bin/phpstan analyse --memory-limit=768M --no-progress
vendor/bin/phpcs --report=summary
npm run build
cd dist
sha256sum -c aegivorn-security-1.0.0-beta.7.zip.sha256
```

برای ادامه، [ماتریس پوشش](coverage.md)، [نتایج آزمون](validation.md)، [معماری](architecture.md) و [مدل تهدید](threat-model.md) را بخوانید. جزئیات نصب در [راهنمای فارسی](fa.md) آمده است. آزمون‌های یکپارچهٔ `tests/integration.php` و `tests/scans.php` فقط روی وردپرس آزمایشی و با ثابت `AEGIVORN_TEST_ENVIRONMENT` اجرا می‌شوند. نمونهٔ پیکربندی محیط آزمون در فایل `.github/workflows/validate.yml` قرار دارد.

ترتیب توسعه و معیارهای پذیرش در [ماتریس قابلیت‌ها](feature-status.md) آمده‌اند. [راهنمای فضای کار](workspace.md) اجرای ابزار نجات آفلاین و بازتولید تصاویر رابط را شرح می‌دهد.
