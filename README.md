<div dir="rtl">

# NEXORA — پلتفرم یکپارچه عملیات و مدیریت امنیت سایبری

سامانه سازمانی ماژولار برای پیوند زمینه دارایی و سرویس، تحلیل امنیت، ارزیابی، ریسک، اصلاح و شواهد. جایگزین ابزار جمع‌آوری لاگ یا اسکنر دارایی نیست. کاگنیا تنها پایگاه دانش داخلی است.

## وضعیت جاری

نسخه توسعه ۰٫۵٫۰، علاوه بر امکانات هویت و دسترسی ۰٫۴، دارای کاتالوگ پایدار دارایی و سرویس، چهار بخش شناسنامه، روابط، نگاشت منابع قابل تنظیم، ورودی ساختگی نسخه‌دار و کنترل دسترسی فیلد است. چهار ماژول تخصصی همچنان اسکلت هستند؛ فقط برای اجرای محلی با داده ساختگی.

**برای ارتقا از نسخه قبلی** [راهنمای کاتالوگ و آزمون دریافت داده](docs/development/NEXORA_CATALOG_FA.md) را دنبال کنید. پایگاه داده و محیط پایتون را دوباره نسازید. [راهنمای هویت و دسترسی](docs/development/NEXORA_ACCESS_FA.md) همچنان برای تنظیم چارت و گروه‌ها کاربرد دارد.

## اولین اجرا در ویندوز، بدون داکر

راهنمای کامل: [NEXORA_CORE_BOOTSTRAP_FA.md](docs/development/NEXORA_CORE_BOOTSTRAP_FA.md). Python، Node.js سازگار با lockfile (20.19+ در شاخه 20 یا 22.12+) و PostgreSQL محلی لازم‌اند. نخستین نصب پکیج‌ها به منبع مجاز نیاز دارد. پس از ساخت، رابط در زمان اجرای محلی از CDN یا سرویس ابری استفاده نمی‌کند.

</div>

```powershell
cd D:\Nexora\NEXORA
git pull --ff-only
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
cd frontend
npm.cmd ci
npm.cmd run build
cd ..
.\.venv\Scripts\python.exe -m src.nexora.cli
```

<div dir="rtl">

- عملیات: http://127.0.0.1:8000/
- مدیریت: http://127.0.0.1:8000/admin
- سلامت: http://127.0.0.1:8000/api/v1/health
- قرارداد ماشین‌خوان رابط برنامه‌نویسی: /openapi.json (صفحه Swagger دارای وابستگی بیرونی غیرفعال است).
- اتصال پایگاه داده موجود: گزینه --database را به دستور اجرا اضافه کنید. ارتقای ساختار به نسخه ۴ و فعال‌سازی پنل هویت با گزینه‌های --migrate و --identity-admin در محیط محلی توسعه انجام می‌شود.
- [راهنمای نصب آفلاین و مدیریت ماژول](docs/development/NEXORA_OFFLINE_MODULES_FA.md). ساخت بسته مستقل با ابزار tools/build_offline.py و انتخاب پروفایل؛ نصب مقصد با install_offline.py.
- فهرست ماژول‌ها: /api/v1/modules. مسیر نمونه مستقل: /api/v1/workspace/soc در پروفایل soc یا integrated.

## ساختار

| مسیر | کاربرد |
|---|---|
| [MASTER.md](MASTER.md) | مرجع وضعیت و تصمیم‌های جاری |
| [docs](docs/) | منشور، معماری، شناخت و راهنمای اجرا |
| [src/nexora](src/nexora/) | هسته اجرایی اولیه و مهاجرت |
| [frontend](frontend/) | رابط فارسی و پنل مدیریت |
| [src/core](src/core/) | مرز پیشنهادی توسعه هسته |
| [src/modules](src/modules/) | مرز چهار ماژول تخصصی |
| [src/integrations](src/integrations/) | قرارداد منابع و آداپتورها |
| [contracts](contracts/) | قراردادهای داده و نسخه‌ها |
| [fixtures/mock/v1](fixtures/mock/v1/) | داده کاملاً ساختگی |
| [tools](tools/) و [tests](tests/) | اعتبارسنجی و تست |
| [deploy](deploy/) | نصب بسته آفلاین |

## محرمانگی

مخزن عمومی است؛ راز، اطلاعات شبکه داخلی، مستند محرمانه یا داده مشتری منتشر نشود. هیچ اقدام واقعی امنیتی در این نسخه انجام نمی‌شود. فایل قدیمی Front/Index.py جزو معماری اجرایی نیست.

</div>
