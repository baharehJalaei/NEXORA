"""Public, generic field dictionary. No customer names, values or endpoints."""
import ipaddress
import math
from datetime import date
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from fastapi import HTTPException

Section=Literal["enterprise","business","technical","security"]
Mode=Literal["manual","api","hybrid","derived"]

class FieldDefinition(BaseModel):
    model_config=ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)
    key:str=Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    label:str=Field(min_length=2,max_length=100)
    section:Section
    mode:Mode
    type:Literal["text","number","boolean","enum","ip","date","group","position"]="text"
    options:list[str]=Field(default_factory=list,max_length=50)
    unit:str=Field(default="",max_length=32)
    owner_group:int|None=Field(default=None,ge=1)
    required:bool=False

def D(key,label,section,mode="hybrid",typ="text",options=None,unit="",required=False):
    return FieldDefinition(key=key,label=label,section=section,mode=mode,type=typ,
                           options=options or [],unit=unit,required=required).model_dump()

def block(section,mode,spec):
    return [D(key,label,section,mode) for key,label in spec]

COMMON=[
 D("name","نام","enterprise",required=True), D("description","شرح","enterprise"),
 D("status","وضعیت فعالیت","enterprise","hybrid","enum",["active","inactive","unknown"],required=True),
 D("criticality","سطح اهمیت","enterprise","hybrid","enum",["critical","high","medium","low","unknown"]),
 D("owner_role","عنوان مالک (اطلاعات متنی)","enterprise","manual"),
 D("owner_group_id","گروه مالک سازمانی","enterprise","manual","group"),
 D("owner_position_id","سمت مالک سازمانی","enterprise","manual","position"),
 D("classification","طبقه‌بندی اطلاعات","security","hybrid","enum",["public","internal","confidential","restricted","unknown"]),
 D("security_notes","یادداشت امنیتی","security","manual"),
 D("relations","روابط ساختاری","technical","derived"),
]
ASSET=COMMON+[
 D("category","دسته دارایی","enterprise","hybrid","enum",["physical_server","linux_server","windows_server","virtual_machine","network","firewall","waf","database","application","container","storage","endpoint","other"],required=True),
 D("hostname","نام میزبان","technical","api"),D("ip","نشانی شبکه اصلی","technical","api","ip"),
 D("os","سیستم‌عامل و نسخه","technical","api"),D("serial","شناسه سخت‌افزاری","technical","api"),
 D("cpu_cores","هسته پردازشی","technical","api","number",unit="Core"),
 D("ram_gb","حافظه","technical","api","number",unit="GB"),D("disk_gb","ظرفیت دیسک","technical","api","number",unit="GB"),
 D("environment","محیط اجرایی","technical","hybrid","enum",["production","test","lab","development","unknown"]),
 D("zone","ناحیه شبکه","technical"),D("datacenter","مرکز داده","technical"),
 D("last_assessment","آخرین ارزیابی","security","api","date"),
 D("monitoring_state","وضعیت پایش","technical","api"),
 D("lifecycle","چرخه عمر","enterprise","hybrid"),
 D("business_function","کارکرد کسب‌وکار","business"),
 D("backup_policy","رویه پشتیبان‌گیری","technical"),D("patch_state","وضعیت وصله‌ها","security","api"),
 D("hardening_state","وضعیت سخت‌سازی","security","api"),
 D("asset_notes","توضیحات تکمیلی","enterprise","manual"),
]
SERVICE=COMMON+[
 D("business_domain","حوزه کسب‌وکار","enterprise"),D("service_type","نوع سرویس","enterprise"),
 D("service_manager","مدیر سرویس","enterprise"),D("technical_manager","مدیر فنی سرویس","enterprise"),
 D("technical_contact","مسئول فنی سرویس","enterprise"),D("provider_unit","واحد ارائه‌کننده","enterprise"),
 D("main_customers","مشتریان اصلی","enterprise"),D("review_date","تاریخ بازبینی","enterprise","manual","date"),
 D("business_name","نام کسب‌وکاری","business"),D("business_description","شرح کسب‌وکاری","business"),
 D("business_owner","مالک کسب‌وکار","business"),D("business_value","ارزش کسب‌وکاری","business","manual"),
 D("business_impact","اثر توقف سرویس","business","manual"),
 D("availability_target","هدف دسترس‌پذیری","business","hybrid","number",unit="%"),
 D("rto_min","زمان هدف بازیابی","business","manual","number",unit="min"),
 D("rpo_min","نقطه هدف بازیابی","business","manual","number",unit="min"),
 D("mtd_min","حداکثر توقف قابل تحمل","business","manual","number",unit="min"),
 D("users_count","تعداد کاربران","business","api","number"),
 D("tps","تراکنش بر ثانیه","business","api","number"),
 D("response_ms","زمان پاسخ","business","api","number",unit="ms"),
 D("log_retention_days","عمر نگهداری لاگ","technical","api","number",unit="day"),
 D("restart_min","زمان راه‌اندازی مجدد","technical","hybrid","number",unit="min"),
 D("backup_restore_min","زمان بازگردانی پشتیبان","technical","hybrid","number",unit="min"),
 D("function_name","نام سرویس در زیرساخت","technical","api"),
 D("deployment_team","تیم استقرار","technical"),D("deployment_type","نوع بستر استقرار","technical"),
 D("service_version","نسخه سرویس","technical","api"),
 D("request_volume","حجم درخواست","technical","api","number"),
 D("last_pentest","آخرین آزمون نفوذ","security","api","date"),
]+block("business","hybrid",[
 ("stakeholders","ذی‌نفعان"),("business_processes","فرایندهای وابسته"),("capability","قابلیت کسب‌وکار"),
 ("support_state","وضعیت پشتیبانی"),("sla","توافق سطح خدمت"),("service_hours","زمان ارائه"),
 ("peak_hours","ساعات اوج"),("value_stream","نقشه جریان ارزش"),("customer_journey","مسیر مشتری"),
])+block("business","manual",[
 ("revenue_context","درآمد مرتبط"),("downtime_cost","هزینه توقف"),("error_tolerance","مدت قابل تحمل رفع خطا"),("dr_plan","برنامه بازیابی بحران"),
])+block("business","api",[
 ("kpi","شاخص‌های خدمت"),("csat","رضایت مشتری"),("experience_score","شاخص تجربه"),("business_alert_rules","قواعد هشدار کسب‌وکار"),("business_dashboard","مرجع داشبورد"),
])+block("technical","api",[
 ("component_name","نام مؤلفه"),("firewall_policy","مرجع سیاست دیواره آتش"),("internet_access","دسترسی بیرونی"),
 ("load_balancer","توزیع‌کننده بار"),("waf","دیواره آتش برنامه وب"),("cdn","شبکه توزیع محتوا"),
 ("datacenter","مرکز داده"),("language","زبان توسعه"),("database","پایگاه داده"),
 ("nosql","پایگاه داده غیررابطه‌ای"),("sandbox","محیط آزمایشی"),("beta","محیط پیش‌انتشار"),
 ("git_ref","مرجع مخزن کد"),("pipeline_ref","مرجع خط استقرار"),("zookeeper","سرویس هماهنگی"),
 ("public_exposure","وضعیت انتشار بیرونی"),("api_endpoint","درگاه برنامه‌نویسی"),
 ("consumers","مصرف‌کنندگان"),("infra_alerts","هشدارهای زیرساخت"),("app_alerts","هشدارهای برنامه"),
 ("log_source","منبع لاگ"),("technical_alert_rules","قواعد هشدار فنی"),
])+block("technical","hybrid",[
 ("installation_doc","مرجع مستند نصب و نگهداری"),("backup_policy","رویه پشتیبان‌گیری"),
 ("backup_test_period","دوره آزمون بازیابی"),("delivery_channel","کانال ارائه"),
 ("interaction_model","مدل تعامل"),("data_model_ref","مرجع مدل داده فیزیکی"),
 ("integration_flow_ref","مرجع جریان یکپارچگی"),("assessment_ref","مرجع ارزیابی امنیتی"),
])+block("security","hybrid",[
 ("business_scenario","سناریوی کسب‌وکار"),("auth_method","روش احراز هویت"),
 ("authorization_model","مدل مجوزدهی"),("sensitive_data","انواع داده حساس"),
])+block("security","api",[
 ("top_consumers","مصرف‌کنندگان اصلی"),("internal_apis","درگاه‌های داخلی"),("external_apis","درگاه‌های بیرونی"),
 ("business_errors","خطاهای کسب‌وکاری"),("technical_errors","خطاهای فنی"),
 ("recent_incidents","رخدادهای اخیر"),("recent_changes","تغییرات اخیر"),("known_findings","یافته‌های شناخته‌شده"),
])+block("security","manual",[
 ("business_assumptions","فرضیات کسب‌وکاری"),("sensitive_paths","مسیرهای حساس"),("trust_assumptions","فرضیات اعتماد"),
])+block("security","derived",[
 ("threat_model","مدل تهدید — نیازمند تحلیل و تأیید"),("attack_surface","سطح حمله — نیازمند تحلیل و تأیید"),
 ("pentest_checklist","چک‌لیست آزمون — نیازمند تأیید"),("risk_score","امتیاز ریسک — نیازمند ارزیابی"),
])

BASE={"asset":ASSET,"service":SERVICE}

# Additive fields requested by the original service catalogue. Never alter older
# template definitions or override a customer-defined field with the same key.
CATALOG_V6={
 "asset":[D(k,label,"technical","api","number",unit=unit) for k,label,unit in (
 ("cpu_used_cores","هسته پردازشی مصرفی","Core"),("cpu_free_cores","هسته پردازشی آزاد","Core"),
 ("disk_used_gb","فضای دیسک مصرفی","GB"),("disk_free_gb","فضای دیسک آزاد","GB"),
 ("ram_used_gb","حافظه مصرفی","GB"),("ram_free_gb","حافظه آزاد","GB"),
 ("cpu_peak_cores","اوج مصرف هسته پردازشی","Core"),("disk_peak_gb","اوج مصرف دیسک","GB"),
 ("ram_peak_gb","اوج مصرف حافظه","GB"))],
 "service":[D("consumer_count","تعداد مصرف‌کنندگان سرویس","technical","api","number")]
}

def publish_v6_templates(conn,org=None):
    from psycopg.types.json import Jsonb
    ids=[org] if org is not None else [x[0] for x in conn.execute("SELECT id FROM nexora_core.organizations ORDER BY id")]
    for oid in ids:
        for kind,extra in CATALOG_V6.items():
            version,defs=schema(conn,oid,kind)
            existing={d["key"] for d in defs}
            additions=[d for d in extra if d["key"] not in existing]
            if additions:
                # The limit in the designer applies to ordinary customer additions;
                # built-in migration is additive. If no capacity, do not lose any field.
                conn.execute("INSERT INTO nexora_core.catalog_templates(org,kind,version,fields,actor,reason) VALUES (%s,%s,%s,%s,%s,%s)",
                    (oid,kind,version+1,Jsonb(defs+additions),"platform-migration","افزودن فیلدهای اختیاری کاتالوگ نسخه یک"))



def schema(conn,org,kind,version=None):
    if version==1:
        return 1,BASE[kind]
    q="SELECT version,fields FROM nexora_core.catalog_templates WHERE org=%s AND kind=%s"
    args=(org,kind)
    if version is not None:
        q+=" AND version=%s";args+=(version,)
    row=conn.execute(q+" ORDER BY version DESC LIMIT 1",args).fetchone()
    if row:
        return row[0],row[1]
    if version not in (None,1):
        raise HTTPException(409,"نسخه تعریف فیلد موجود نیست.")
    return 1,BASE[kind]

def validate_value(conn,org,definition,value):
    typ=definition["type"]
    if value is None:
        if definition["required"]:
            raise HTTPException(422,"فیلد الزامی قابل خالی‌کردن نیست.")
        return None
    good=False
    if typ=="text":
        good=isinstance(value,str) and 0<len(value.strip())<=4000 and "\x00" not in value
        if good:value=value.strip()
    elif typ=="enum":
        good=isinstance(value,str) and value in definition["options"]
    elif typ=="number":
        good=type(value) in (float,int) and 0<=value<=10**12 and math.isfinite(value)
        if definition["unit"]=="%":good=good and value<=100
    elif typ=="boolean":good=type(value) is bool
    elif typ=="date":
        try:good=isinstance(value,str) and date.fromisoformat(value).isoformat()==value
        except ValueError:pass
    elif typ=="ip":
        try:good=isinstance(value,str) and str(ipaddress.ip_address(value))==value
        except ValueError:pass
    elif typ in ("group","position"):
        table="access_groups" if typ=="group" else "positions"
        good=type(value) is int and 0<value<=2147483647 and bool(conn.execute(
            f"SELECT 1 FROM nexora_core.{table} WHERE org=%s AND id=%s AND active",(org,value)).fetchone())
    if not good:raise HTTPException(422,"مقدار نامعتبر برای فیلد "+definition["label"])
    return value
