<div dir="rtl">

# تطبیق کاتالوگ سرویس ارسالی — نسخه توسعه ۰٫۶

منبع: قالب کاتالوگ سرویس نسخه یک، چهار برگه اصلی. مختصات زیر از **فایل اصلی** استخراج شده‌اند؛ مختصات نگاشت قدیمی گانت در برخی ردیف‌های فنی به علت ادغام سلول‌ها متفاوت بود. تنها عنوان فیلدها و نگاشت عمومی درج شده، نه توضیحات اختصاصی، نام افراد یا داده‌های مشتری.

طبقه‌های تأمین در هسته: دستی، سیستمی (API)، ترکیبی، وابسته به روابط. داده سیستمی در فرم قفل است. نگاشت پیشنهادی محصول باید با قرارداد منابع واقعی تأیید شود. مدل‌های تهدید و چک‌لیست‌های تخصصی هنوز آماده نیستند. روابط دستی قابل کلیک‌اند؛ نقشه مبتنی بر داده واقعی شبکه، فایل مستند و ورود اکسل توسعه بعدی هستند.

## کاتالوگ فنی سرویس

| سلول | عنوان اصلی فیلد | مقصد در نکسورا | نحوه تکمیل / وضعیت |
|---|---|---|---|
| A2 | نام و شرح سرویس | `name,description` | ترکیبی |
| A3 | نام سرویس در زیرساخت (Func) | `function_name` | سیستمی |
| A4 | نام تیم استقرار دهنده سرویس | `deployment_team` | ترکیبی |
| A5 | نام تیم مالک سرویس | `owner_group_id,owner_position_id,raci` | دستی؛ ماتریس سمت‌محور به تفکیک فعالیت |
| A6 | عمر لاگ | `log_retention_days` | سیستمی |
| A7 | زمان مورد نیاز برای راه اندازی مجدد | `restart_min` | ترکیبی |
| A8 | وابستگی به سرویس های زیرساختی برای سرویس دهی | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A9 | سرویس های موثر (داخلی و خارجی) | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A10 | سرویس های متاثر  | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| B11 | VM/Physical/ Kubber | `deployment_type` | ترکیبی |
| B12 | Service Name | `component_name,git_ref` | سیستمی |
| B13 | Firewall Policy | `firewall_policy` | سیستمی |
| B14 | Internet Access | `internet_access` | سیستمی |
| B15 | Load Balancer | `load_balancer` | سیستمی |
| B16 | WAF | `waf` | سیستمی |
| B17 | CDN | `cdn` | سیستمی |
| B18 | DataCenter | `datacenter` | سیستمی |
| B19 | Language Develop | `language` | سیستمی |
| B20 | DB | `database` | سیستمی |
| B21 | NOSQL | `nosql` | سیستمی |
| B22 | Sandbox | `sandbox` | سیستمی |
| B23 | Beta | `beta` | سیستمی |
| B24 | Git | `git_ref` | سیستمی |
| B25 | CI/CD Pipeline | `pipeline_ref` | سیستمی |
| B26 | Zookeeper | `zookeeper` | سیستمی |
| B27 | Latest version | `service_version` | سیستمی |
| B28 | وضعیت پابلیش اینترنت | `public_exposure` | سیستمی |
| B29 | آدرس مستند نصب، نگهداری و پشتیبانی | `installation_doc` | ترکیبی |
| A30 | رویه Backup گیری | `backup_policy` | ترکیبی |
| A31 | دوره تست بک آپ | `backup_test_period` | ترکیبی |
| A32 | مدت زمان بازگردانی بک آپ | `backup_restore_min` | ترکیبی |
| A33 | توپولوژی سرویس | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A34 | نوع سرویس  | `service_type` | ترکیبی |
| A35 | کانال ارائه | `delivery_channel` | ترکیبی |
| A36 | API Endpoint | `api_endpoint` | سیستمی |
| A37 | تعداد مصرف‌کننده | `consumer_count,consumers` | سیستمی |
| A38 | مدل تعامل | `interaction_model` | ترکیبی |
| A39 | حجم درخواست | `request_volume` | سیستمی |
| A40 | سطح محرمانگی داده | `classification` | ترکیبی |
| A41 | Service Dependency Map | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A42 | Service Relationship Map | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A43 | Service Topology Map | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A44 | Data Flow Diagram (DFD) | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A45 | Physical Data Model (PDM) | `data_model_ref` | ترکیبی |
| A46 | Data Integration Flow | `integration_flow_ref` | ترکیبی |
| A47 | آخرین ارزیابی امنیتی | `assessment_ref` | ترکیبی |
| A48 | Alert Alarm | `infra_alerts,app_alerts` | سیستمی |
| A49 | Log Source | `log_source` | سیستمی |
| A50 | Alert Rule | `technical_alert_rules` | سیستمی |
| E2 | مشخصات زیرساخت – IP | `دارایی: ip` | سیستمی |
| F2 | مشخصات زیرساخت – HostName / PODName | `دارایی: hostname` | سیستمی |
| G2 | مشخصات زیرساخت – CPU(Core) | `دارایی: cpu_cores` | سیستمی |
| H2 | مشخصات زیرساخت – Disk(GB) | `دارایی: disk_gb` | سیستمی |
| I2 | مشخصات زیرساخت – Ram(GB) | `دارایی: ram_gb` | سیستمی |
| J2 | مشخصات زیرساخت – OS / Ver | `دارایی: os` | سیستمی |
| K2 | مصرف / آزاد – CPU(Core) | `دارایی: cpu_used_cores,cpu_free_cores` | سیستمی |
| L2 | مصرف / آزاد – Disk(GB) | `دارایی: disk_used_gb,disk_free_gb` | سیستمی |
| M2 | مصرف / آزاد – Ram(GB) | `دارایی: ram_used_gb,ram_free_gb` | سیستمی |
| N2 | اوج مصرف – CPU(Core) | `دارایی: cpu_peak_cores` | سیستمی |
| O2 | اوج مصرف – Disk(GB) | `دارایی: disk_peak_gb` | سیستمی |
| P2 | اوج مصرف – Ram(GB) | `دارایی: ram_peak_gb` | سیستمی |

## کاتالوگ کسب و کاری سرویس

| سلول | عنوان اصلی فیلد | مقصد در نکسورا | نحوه تکمیل / وضعیت |
|---|---|---|---|
| A2 | Service ID | `id` | شناسه پایدار خودکار |
| A3 | نام سرویس کسب‌وکاری | `business_name` | ترکیبی |
| A4 | شرح سرویس | `business_description` | ترکیبی |
| A5 | مالک کسب‌وکار | `business_owner` | ترکیبی |
| A6 | واحد ارائه‌کننده | `provider_unit` | ترکیبی |
| A7 | مشتریان سرویس | `main_customers` | ترکیبی |
| A8 | ذینفعان | `stakeholders` | ترکیبی |
| A9 | فرآیندهای کسب‌وکاری وابسته | `process_links` | ارتباط واقعی با دفتر فرایند |
| A10 | Capability مرتبط | `capability` | ترکیبی |
| A11 | وضعیت پشتیبانی | `support_state` | ترکیبی |
| A12 | ارزش کسب‌وکاری | `business_value` | دستی |
| A13 | Impact کسب‌وکاری | `business_impact` | دستی |
| A14 | سطح اهمیت سرویس از نگاه کسب و کار | `criticality` | ترکیبی |
| A15 | تعداد کاربران | `users_count` | سیستمی |
| A16 | TPS | `tps` | سیستمی |
| A17 | درآمد مرتبط | `revenue_context` | دستی |
| A18 | هزینه عدم دسترس‌پذیری | `downtime_cost` | دستی |
| A19 | SLA مرتبط | `sla` | ترکیبی |
| A20 | زمان ارائه | `service_hours` | ترکیبی |
| A21 | بازه های پیک سرویس  | `peak_hours` | ترکیبی |
| A22 | Availability Target | `availability_target` | ترکیبی |
| A23 | Response Time | `response_ms` | سیستمی |
| A24 | مدت زمان قابل تحمل برای رفع خطا | `error_tolerance` | دستی |
| A25 | KPI سرویس | `kpi` | سیستمی |
| A26 | CSAT | `csat` | سیستمی |
| A27 | Experience Score | `experience_score` | سیستمی |
| A28 | Service Value Stream Map | `value_stream` | ترکیبی |
| A29 | Customer Journey Map | `customer_journey` | ترکیبی |
| A30 | RTO | `rto_min` | دستی |
| A31 | RPO | `rpo_min` | دستی |
| A32 | MTD | `mtd_min` | دستی |
| A33 | DR Plan | `dr_plan` | دستی |
| A34 | Alert Rule | `business_alert_rules` | سیستمی |
| A35 | Dashboard | `business_dashboard` | سیستمی |

## کاتالوگ کلان سازمان

| سلول | عنوان اصلی فیلد | مقصد در نکسورا | نحوه تکمیل / وضعیت |
|---|---|---|---|
| A2 | شناسه سرویس | `id` | شناسه پایدار خودکار |
| A3 | نام سرویس | `name` | ترکیبی |
| A4 | حوزه کسب‌وکار | `business_domain` | ترکیبی |
| A5 | نوع سرویس | `service_type` | ترکیبی |
| A6 | وضعیت سرویس | `status` | ترکیبی |
| A7 | مالک سرویس | `owner_position_id` | دستی |
| A8 | مدیر سرویس | `service_manager` | ترکیبی |
| A9 | مدیر فنی سرویس | `technical_manager` | ترکیبی |
| A10 | مسئول فنی سرویس | `technical_contact` | ترکیبی |
| A11 | تاریخ ایجاد سند | `created_at` | زمان ثبت سیستمی |
| A12 | تاریخ بازبینی سند | `review_date` | دستی |
| A13 | سطح اهمیت | `criticality` | ترکیبی |
| A14 | مشتریان اصلی | `main_customers` | ترکیبی |
| A15 | سرویس‌های مرتبط | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |
| A16 | Business Service Map | `relations` | رابطه ساختاری مشترک؛ نمودار مشاهده ترافیک نیست |

## کاتالوگ امنیتی

| سلول | عنوان اصلی فیلد | مقصد در نکسورا | نحوه تکمیل / وضعیت |
|---|---|---|---|
| B2 | Business Scenario | `business_scenario` | ترکیبی |
| B3 | Top Consumers | `top_consumers` | سیستمی |
| B4 | Internal APIs | `internal_apis` | سیستمی |
| B5 | External APIs | `external_apis` | سیستمی |
| B6 | Authentication Method | `auth_method` | ترکیبی |
| B7 | Authorization Model | `authorization_model` | ترکیبی |
| B8 | Data Classification | `classification` | ترکیبی |
| B9 | Sensitive Data | `sensitive_data` | ترکیبی |
| B10 | Known Business Errors | `business_errors` | سیستمی |
| B11 | Known Technical Errors | `technical_errors` | سیستمی |
| B12 | Recent Incidents | `recent_incidents` | سیستمی |
| B13 | Recent Changes | `recent_changes` | سیستمی |
| B14 | Security Notes | `security_notes` | دستی |
| B15 | Last Pentest | `last_pentest` | سیستمی |
| B16 | Known Findings | `known_findings` | سیستمی |
| B17 | Business Assumptions | `business_assumptions` | دستی |
| B18 | مسیرهای حساس | `sensitive_paths` | دستی |
| B19 | Trust Assumptions | `trust_assumptions` | دستی |
| B20 | Threat Model | `threat_model` | محاسباتی — در انتظار توسعه ماژول |
| B21 | Attack Surface | `attack_surface` | محاسباتی — در انتظار توسعه ماژول |
| B22 | Pentest Checklist | `pentest_checklist` | محاسباتی — در انتظار توسعه ماژول |
| B23 | Security Risk Score | `risk_links` | ارتباط واقعی ریسک؛ امتیاز هر ریسک جدا، بدون امتیاز قطعی سرویس |

**تعداد نگاشت:** 132 قلم. نگاشت، پوشش طراحی داده است نه تأیید صحت منبع یا تکمیل خودکار همه فیلدها.

**تصمیم مهم:** ویژگی‌های ظرفیت و پیک در شناسنامه دارایی مرتبط ذخیره می‌شوند، نه داده تکراری سرویس. فیلدهای جدید اختیاری و سیستمی در نسخه جدید الگو منتشر می‌شوند؛ مقدار رکورد قبلی محفوظ است و مدیر ارتقای الگو را تأیید می‌کند. فرایند و ماتریس مسئولیت ساختاری مرجع‌اند؛ متن قدیمی فرایند یا عنوان مالک فقط برای سازگاری باقی است. برای مستندات فلو، توپولوژی، داده و ساختار فیزیکی، نقشه روابط موجود صرفاً توپولوژی تعریف‌شده را نشان می‌دهد؛ تولید DFD/PDM رسمی و ترافیک مشاهده‌شده در مرحله بعد.

</div>
