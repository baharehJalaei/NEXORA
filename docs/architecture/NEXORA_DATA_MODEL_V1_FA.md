<div dir="rtl">

# مدل مفهومی داده و قرارداد مرجع نسخه اول

فعالیت 01.03.02 | نسخه 0.1 | ۲۰۲۶/۱۲/۱۸ | پیش‌نویس؛ قرارداد واقعی و مالکیت فیلدها تأیید نشده

مبنا: M03/M04/M05/M07/M09، کاتالوگ سرویس V1 (۱۳۲ ردیف چهار برگه در گانت خصوصی)، منشور و To-Be. شناسه‌ها و routeها پیشنهادند. جدول‌های مرجع داده در M03، نه فرم موازی. فهرست زیر طراحی پیاده‌سازی است و بعد از پذیرش به M09 ارجاع داده می‌شود.

## ۱. مدل رابطه‌ای (ERD مفهومی)

```mermaid
erDiagram
  ORGANIZATION ||--o{ OBJECT : "Scope"
  OBJECT ||--o{ EXTERNAL_KEY : "External identities"
  SOURCE ||--o{ EXTERNAL_KEY : "Identifies"
  OBJECT ||--o{ FIELD_VALUE : "Field history"
  FIELD_DEF ||--o{ FIELD_VALUE : "Defines"
  TEMPLATE_VERSION ||--o{ FIELD_DEF : "Contains"
  SOURCE ||--o{ FIELD_VALUE : "Provenance"
  OBJECT ||--o{ RELATION : "From"
  OBJECT ||--o{ RELATION : "To"
  OBJECT ||--o{ EVIDENCE_LINK : "References"
  EVIDENCE ||--o{ EVIDENCE_LINK : "Supports"
  OBJECT ||--o{ AUDIT_EVENT : "History"
  OBJECT ||--o{ HANDOFF_ITEM : "Transferred"
  HANDOFF ||--o{ HANDOFF_ITEM : "Includes"
  USER ||--o{ MEMBERSHIP : "Member"
  GROUP ||--o{ MEMBERSHIP : "Group"
  GROUP ||--o{ GROUP_POLICY : "Binds"
  POLICY ||--o{ GROUP_POLICY : "Policy"
  OBJECT ||--o{ WORKFLOW_INSTANCE : "Process"
  WORKFLOW_INSTANCE ||--o{ APPROVAL : "Decisions"
  WORKFLOW_INSTANCE ||--o{ AUTOMATION_RUN : "Runs"
```

OBJECT یک registry شناسه/نوع/نسخه و scope است، نه ذخیره عمومی تمام فیلدها. جدول رابطه‌ای اختصاصی asset، service، alert، incident، finding، risk، control، remediation، change و سایر انواع با PK/FK به registry. RELATION جهت‌دار نوع‌دار و constraint نسبت انواع دارد؛ روابط derived دارای source و زمان. اشیای مشترک باز استفاده می‌شوند، بسته‌های تخصصی جداول خود را دارند. هر ارتباط و فیلد توسط سیاست دامنه فیلتر می‌شود.

| شیء | حداقل داده/قید پیشنهادی | دلیل / مرجع |
|---|---|---|
| organization/object | uuid داخلی، type، display_id یکتا در tenant/type، owner_group، state، version، created/updated UTC، classification | scope و پیگیری؛ M03/M09؛ نسخه اول یک سازمان |
| asset | شناسه، نوع دارایی (سرور/شبکه/نرم‌افزار/DB و ... قابل تعریف)، وضعیت فعال/غیرفعال/نامعلوم، نام، owner، importance، وضعیت همگام | D-008؛ API، نه اسکن. تغییر IP هویت را تغییر نمی‌دهد |
| service | شناسه، نام، مالک، lifecycle، اهمیت، نسخه الگو؛ رابطه runs_on/depends_on/communicates_with | D-009؛ کاتالوگ و امنیت ۳۶۰ |
| identity | مرجع هویت بیرونی/محلی، نوع و وضعیت؛ بدون ذخیره رمز منبع | زمینه SOC و کنترل دسترسی |
| external_key/source | org_id + source_id + type + external_id یکتا؛ provider/capabilities/endpoint/zone/auth_ref/mapping_version/last_sync/health/freshness | M04؛ تنظیم برند مستقل، شناسه پایدار |
| template_version/field_def | template code + version، section_key، field_key پایدار، type، required، source_mode، allowed_sources، precedence، sensitivity، read/write policy ref | D-009، نسخه قبلی immutable، draft قابل ویرایش |
| field_value | object/field/definition version، value typed، origin (api/manual)، source/external ref، received/observed، status، author، mapping_version، supersedes/validity | M03/M04/M05؛ ثبت منشأ در سطح فیلد؛ null ≠ صفر |
| relation | relation_type/from_id/to_id، provenance، freshness، state | معماری سرویس/گراف ۳۶۰؛ اتصال هر جهت |
| alert/incident | alert_rule/index/query_ref/time/impact/subject؛ incident scope/decision/status/owner | SOC؛ لاگ انبوه ذخیره نشود |
| vulnerability/finding/gap | ضعف عمومی (id و مرجع)، یافته مشاهده‌شده با هدف/شدت/شاهد/assessment، شکاف پیکربندی expected/actual/baseline_version | Pentest/Hardening؛ یافته ≠ ضعف ≠ ریسک |
| requirement/control/risk | نسخه استاندارد و مرجع بند؛ کنترل owner/scope/effectiveness؛ ریسک احتمال/اثر/روش امتیاز/مالک/درمان | GRC؛ چند استاندارد با mapping چندبه‌چند؛ متن استاندارد دارای مجوز، کپی خودکار ممنوع |
| evidence / evidence_link | immutable ref/hash/path/time/source/collector/classification/retention، links به اشیای مرتبط | M05؛ دسترسی و بررسی اصل شاهد |
| assessment / remediation / change / retest | scope/criteria/version؛ owner/action/due/status؛ change version/window/approval/rollback/verification؛ retest verdict/evidence | M07؛ تصمیم مجزا از اجرا، بازآزمون جدا |
| package/lab | بسته immutable version/hash/target/plan، lab profile و test case پیش‌شرط/عمل/انتظار/واقعیت/شاهد/result، fidelity | Hardening؛ پایلوت و تولید جدا، محیط و شاهد حساس |
| approval / task / exception | درخواست، actor، owner/group، scope، version hash، دلیل، timestamp/expiry/decision؛ exception جبرانی و انقضا | M07/M11؛ prevent bypass |
| handoff / audit / run / AI recommendation | correlation_id، event_id، version، producer/consumer/state/evidence، run status/steps، AI model/prompt/knowledge/evidence/uncertainty/recommendation/status | M07/M11/M12؛ trace یکتا، تصمیم مستقل |

## ۲. نگاشت شناسنامه دارایی و کاتالوگ

چهار section مستقل: technical، business، enterprise و security. هر فیلد template دارای کلید ثابت مستقل از label فارسی، نسخه تعریف، owner group، نوع و الگوی اعتبارسنجی، حالت api/manual/hybrid و مجوز read/write، واحد، enum، منبع‌های مجاز با ترتیب و عمر داده است. هیچ‌گاه نام ابزار مشتری در موتور ثابت نیست. ۱۳۲ ردیف گانت خصوصی به عنوان ورودی طراحی نگاشت حفظ شده‌اند؛ هنوز از نوع/مرجع/مالک واقعی تأیید ندارند. شناسه فیلد پس از تطبیق به عنوان کلید ماندگار freezing شود؛ شماره ردیف اکسل کلید دائمی نیست.

| حالت | قاعده |
|---|---|
| api | فقط آداپتور با منبع مجاز مجاز است؛ فرم و import Excel سلول را read-only/رد می‌کند. مقدار قدیمی همراه زمان یا null ناموجود. |
| manual | گروه و دامنه و مجوز فیلد لازم؛ تاریخچه نویسنده/دلیل؛ API عمومی حق overwrite ندارد. |
| hybrid | API مرجع با تقدم تعیین‌شده؛ ثبت دستی fallback جداگانه و برچسب دستی فقط اگر سیاست اجازه و منبع معتبر موجود نباشد؛ سابقه حفظ. |
| AI | هیچ فیلد authoritative را مستقیم مقداردهی نمی‌کند. پیشنهاد مستقل برای انسان/آداپتور مجاز؛ منبع و عدم قطعیت جدا. |

اولویت منبع به ازای field، نه کل رکورد. منبع ضعیف‌تر مشاهده جداگانه است؛ برای دو مقدار متفاوت هم‌اولویت، تعارض، عدم overwrite بی‌صدا و صف مالک. داده کهنه فقط نمایش آخرین مقدار + stale، بدون صفرسازی/غیرفعال‌سازی خودکار. نسخه قدیمی منبع از snapshot جدید پیشی نگیرد؛ حذف در API فقط با tombstone معتبر و تصمیم سیاست. ادغام شناسه‌های چند منبع با mapping مصوب owner؛ IP یا hostname به تنهایی کلید قطعی نیست. دریافت داده‌های ناقص در quarantine؛ عدم اتصال به اینترنت. Import Excel باید preview dry-run و report per row داشته باشد؛ بدون overwrite فیلد api؛ Excel فقط واسط منبع ثبت دستی و فرآیند مهاجرت مجاز است.

## ۳. قرارداد ورودی پیشنهادی داخلی

```json
{
  "schema_version": "1.0.0",
  "event_id": "EV-SAMPLE-01",
  "correlation_id": "DEMO-SEC-001",
  "source_id": "SRC-ASSET",
  "object_type": "asset",
  "external_id": "demo-web-01",
  "observed_at": "2026-12-18T10:00:00Z",
  "received_at": "2026-12-18T10:01:00Z",
  "mapping_version": "1",
  "data": {"name": "demo-web-01.example.invalid", "status": "active"},
  "environment": "synthetic"
}
```

source_id/type/external_id در سازمان یکتا، event_id کلید پیام در منبع، hash برای تکرار با payload یکسان؛ تکرار با محتوای مختلف تعارض و ثبت خطا. received_at از سیستم دریافت‌کننده؛ observed_at از منبع، اختلاف ساعت ثبت شود. fixture قبلی schema ساده‌تری دارد و در این مرحله بازنویسی نمی‌شود؛ تبدیل آن به قرارداد production بعداً آزمون می‌شود. response شامل internal_id، created/updated/duplicate/quarantined، provenance، error code و correlation_id. ثبت snapshot تغییر و outbox در یک تراکنش. هیچ endpoint واقعی ابزار یا کاگنیا در این قرارداد حدس زده نشده.

## ۴. API داخلی (پیشنهاد MVP، نه endpoint پیاده‌شده)

| API | عملیات / کنترل | مصرف‌کننده |
|---|---|---|
| GET /api/v1/assets و /assets/{id} | جست‌وجو، فیلتر، pagination، field masking | هر ماژول |
| GET /api/v1/services و /services/{id}/security-context | کاتالوگ و روابط scope-safe، هشدار/یافته/ریسک/اصلاح، pagination | Security 360 |
| POST /api/v1/ingestions | حساب سرویس scope محدود، schema نگاشت، idempotency key، rate limit | کانکتور |
| PATCH /api/v1/objects/{id}/fields | مجوز فیلد + If-Match/نسخه؛ api-only منع | کارشناس مالک |
| POST /api/v1/handoffs و /handoffs/{id}/decision | قرارداد نسخه‌دار؛ دریافت/رد/درخواست شاهد؛ dedup | ماژول/متخصص |
| POST /api/v1/approvals/{id}/decision | actor مستقل، دلیل و scope/version/expiry | انسان مجاز |
| GET /api/v1/runs/{id} و /reports/{id} | نتیجه/خطا و شاهد؛ تفکیک اجرای واقعی و نمونه | عملیات/ممیز |
| /api/v1/admin/modules /sources /policies /templates | draft/validate/publish، محدود به ادمین مجاز، audit بدون secret | کنترل‌پلین |

خطاها: 400/422 داده، 401 احراز، 403 مجوز، 404 نبود رکورد (منع افشای وجود داده در صورت خارج scope)، 409 نسخه/تعارض، 429 سقف، 503 منبع موقتاً ناموجود. استانداردسازی error envelope code/message_fa/correlation_id؛ pagination و timeouts در spec اجرایی. هیچ API عمومی خام روی جدول یا query دلخواه. Swagger، REST و مستند محلی پس از انتخاب فناوری.

## ۵. معیار خروج

مدل، فرهنگ فیلد، نگاشت واقعی ابزار، مالک/طبقه‌بندی/نگهداری، دامنه correlation و قرارداد handoff بازبینی شود. نمونه ماشین‌خوان و آزمون‌های مثبت/منفی پیوست صرفاً PoC قواعد‌اند. قرارداد رسمی API، migration، API سرور و تست امنیت در مراحل 02 و 03 گانت. داده واقعی و قرارداد کاگنیا دریافت نشده‌اند.

</div>
