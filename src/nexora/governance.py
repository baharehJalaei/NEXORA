"""Asset governance, shared process catalogue, service RACI, preliminary risk register.
All data is organization scoped. Evaluators report readiness, never certification.
"""
from datetime import date
from typing import Literal
from uuid import uuid4
from fastapi import APIRouter, HTTPException, Request
from pydantic import Field
from psycopg.types.json import Jsonb
from .catalog import Strict, Reason, one, many, get_object, definitions, visible, scope, effective_map, bump, audit
from .directory import allowed

LEVELS=("low","medium","high","critical")
CLASSES=("information","software","hardware","infrastructure","service_or_contract","people","physical","intangible","other")
# Rule IDs are stable product IDs, not copied normative text.
RULES=[
 ("A01","ثبت نوع و دامنه دارایی","ISO/IEC 27001 A.5.9 | ITIL ITAM","high","profile",["asset_class","boundary"]),
 ("A02","مالک مشخص و فعال","ISO/IEC 27001 A.5.9 | ITIL ITAM","high","owner",[]),
 ("A03","طبقه‌بندی اطلاعات","ISO/IEC 27001 A.5.12–13","high","catalog",["classification"]),
 ("A04","رویه استفاده مجاز و بازگرداندن دارایی","ISO/IEC 27001 A.5.10–11","medium","profile",["acceptable_use_ref","return_ref"]),
 ("A05","ارزش و اثر محرمانگی، صحت و دسترس‌پذیری","ISO/IEC 27001 6.1.2 | ISO 31000 | ISO/IEC 27005","high","profile",["confidentiality","integrity","availability","business_impact"]),
 ("A06","مالکیت فنی و وضعیت چرخه عمر","ITIL ITAM | SCM","high","profile",["lifecycle_state","custodian_position"]),
 ("A07","تاریخ بازبینی و مسئولیت بازبینی","ISO/IEC 27001 8.2 | ISO 31000","high","review",["review_date"]),
 ("A08","مرجع خط مبنا و وضعیت پشتیبان‌گیری","ISO/IEC 27001 A.8.9, A.8.13 | ITIL SCM","medium","technical",["baseline_ref","recovery_ref"]),
 ("A09","پیوستگی دارایی با فرایندهای سازمان","ITIL SCM | NEXORA","medium","process",[]),
 ("A10","ارتباط با ریسک ثبت‌شده","ISO/IEC 27001 6.1.2 | ISO 31000 | ISO/IEC 27005","high","risk",[]),
 ("A11","شناسایی شواهد خروج از چرخه عمر","ISO/IEC 27001 A.7.14 | ITIL ITAM","high","retired",["disposal_ref"]),
 ("A12","تازگی و تعارض داده سیستمی","ITIL SCM | NEXORA","medium","quality",[]),
 ("A13","محل استقرار و محیط دارایی زیرساختی","ISO/IEC 27001 A.5.9 | ITIL SCM","medium","location",["datacenter","environment"]),
 ("A14","مرجع نگهداری و حذف اطلاعات","ISO/IEC 27001 A.5.33, A.8.10","high","information",["retention_ref"]),
 ("A15","مرجع تأمین‌کننده و خدمت وابسته","ISO/IEC 27001 A.5.19–22 | ITIL Supplier Management","medium","supplier",["supplier_ref"]),
 ("A16","وضعیت آسیب‌پذیری، وصله و پیکربندی","ISO/IEC 27001 A.8.8–9 | NEXORA Hardening","high","tech_catalog",["patch_state","hardening_state"]),
 ("A17","ارتباط مؤلفه فنی با سرویس","ITIL SCM | NEXORA Security 360","high","service_link",[]),
 ("A18","سازگاری چرخه عمر و وضعیت فعالیت","ITIL ITAM | ISO/IEC 27001 A.5.9","high","lifecycle",[]),
 ("A19","زمینه و معیار ارزیابی ریسک","ISO 31000 | ISO/IEC 27005","high","profile",["risk_context"]),
]
RULE_BY={r[0]:r for r in RULES}
TECH={"software","hardware","infrastructure"}
class Profile(Strict):
    asset_class:Literal["information","software","hardware","infrastructure","service_or_contract","people","physical","intangible","other"]|None=None
    boundary:str=Field(default="",max_length=1000)
    confidentiality:Literal["low","medium","high","critical"]|None=None
    integrity:Literal["low","medium","high","critical"]|None=None
    availability:Literal["low","medium","high","critical"]|None=None
    business_impact:str=Field(default="",max_length=1000)
    lifecycle_state:Literal["planned","acquired","active","maintenance","retired","disposed"]|None=None
    custodian_position:int|None=Field(default=None,ge=1)
    review_date:str|None=None
    acceptable_use_ref:str=Field(default="",max_length=300)
    return_ref:str=Field(default="",max_length=300)
    retention_ref:str=Field(default="",max_length=300)
    disposal_ref:str=Field(default="",max_length=300)
    baseline_ref:str=Field(default="",max_length=300)
    recovery_ref:str=Field(default="",max_length=300)
    supplier_ref:str=Field(default="",max_length=300)
    risk_context:str=Field(default="",max_length=1000)
class ProfileWrite(Reason):
    revision:int=Field(ge=1)
    profile:Profile
class Setting(Reason):
    enabled:bool
    severity:Literal["high","medium","low"]
class ProcessWrite(Reason):
    name:str=Field(min_length=2,max_length=150)
    description:str=Field(default="",max_length=2000)
    kind:Literal["business","technical","security","management"]
    owner_position:int=Field(ge=1)
    active:bool=True
    revision:int=Field(default=0,ge=0)
class ActivityWrite(Reason):
    name:str=Field(min_length=2,max_length=150)
    active:bool=True
    revision:int=Field(ge=1)
class LinkWrite(Reason):
    object_id:str=Field(min_length=4,max_length=80)
    relation:Literal["supports","uses","produces","governs"]
    revision:int=Field(ge=1)
class RaciWrite(Reason):
    process_id:str
    activity_id:str
    revision:int=Field(ge=1)
    accountable:int=Field(ge=1)
    responsible:list[int]=Field(min_length=1,max_length=30)
    consulted:list[int]=Field(default_factory=list,max_length=30)
    informed:list[int]=Field(default_factory=list,max_length=30)
class CriteriaWrite(Reason):
    revision:int=Field(ge=1)
    likelihood:list[str]=Field(min_length=5,max_length=5)
    impact:list[str]=Field(min_length=5,max_length=5)
    low_max:int=Field(ge=1,le=22)
    medium_max:int=Field(ge=2,le=23)
    high_max:int=Field(ge=3,le=24)
    review_days:int=Field(ge=1,le=3650)

DEFAULT_CRITERIA={
 "likelihood":["بعید","کم","ممکن","زیاد","بسیار زیاد"],
 "impact":["ناچیز","کم","متوسط","شدید","بحرانی"],
 "low_max":4,"medium_max":9,"high_max":16,"review_days":90
}
def criteria(conn,org,version=None):
    if version==1:return {"version":1,**DEFAULT_CRITERIA}
    q="SELECT version,criteria FROM nexora_core.risk_policy_versions WHERE org=%s"
    args=(org,)
    if version is not None:q+=" AND version=%s";args+=(version,)
    row=one(conn,q+" ORDER BY version DESC LIMIT 1",args)
    if row:return {"version":row["version"],**row["criteria"]}
    if version not in (None,1):raise HTTPException(409,"نسخه معیار ریسک یافت نشد.")
    return {"version":1,**DEFAULT_CRITERIA}
def risk_level(score,c):
    if score is None:return None
    return "low" if score<=c["low_max"] else "medium" if score<=c["medium_max"] else "high" if score<=c["high_max"] else "critical"

class RiskWrite(Reason):
    title:str=Field(min_length=3,max_length=150)
    scenario:str=Field(min_length=3,max_length=2000)
    consequence:str=Field(min_length=3,max_length=2000)
    owner_position:int=Field(ge=1)
    likelihood:int=Field(ge=1,le=5)
    impact:int=Field(ge=1,le=5)
    treatment:Literal["pending","reduce","avoid","share","retain"]="pending"
    treatment_plan:str=Field(default="",max_length=2000)
    residual_likelihood:int|None=Field(default=None,ge=1,le=5)
    residual_impact:int|None=Field(default=None,ge=1,le=5)
    review_date:str|None=None
    object_ids:list[str]=Field(min_length=1,max_length=30)
    criteria_version:int|None=Field(default=None,ge=1)
    revision:int=Field(default=0,ge=0)

def iso_date(value):
    if value is None:return None
    try:
        result=date.fromisoformat(value)
        if result.isoformat()==value:return result
    except (ValueError,TypeError):pass
    raise HTTPException(422,"تاریخ باید معتبر و در قالب سال-ماه-روز باشد.")

def pos(conn,p,id):
    row=one(conn,"SELECT id,name,active FROM nexora_core.positions WHERE org=%s AND id=%s",(p.org,id))
    if not row or not row["active"]:raise HTTPException(422,"سمت فعال در این سازمان پیدا نشد.")
    return row

def position_view(conn,p,id):
    row=one(conn,"SELECT id,name,active FROM nexora_core.positions WHERE org=%s AND id=%s",(p.org,id))
    if row:
        row["has_active_occupant"]=bool(one(conn,"SELECT 1 FROM nexora_core.occupants o JOIN nexora_core.people u ON u.id=o.person AND u.org=o.org WHERE o.org=%s AND o.position_id=%s AND u.active LIMIT 1",(p.org,id)))
    if row and (p.admin or allowed(p.access,"core.identity.read")):
        row["occupants"]=many(conn,"SELECT u.id,u.name,u.active FROM nexora_core.occupants o JOIN nexora_core.people u ON u.id=o.person AND u.org=%s WHERE o.position_id=%s AND o.org=u.org ORDER BY u.name",(p.org,id))
    return row or {"id":id,"name":"سمت حذف‌شده","active":False}

def require_obj(conn,p,id,field,write=False,kind=None):
    obj=get_object(conn,p.org,id)
    if kind and obj["kind"]!=kind or not visible(p,obj,definitions(conn,p.org,obj)) or not scope(p,obj["kind"],"read",id,field):
        raise HTTPException(404,"رکورد یا بخش موردنظر قابل مشاهده نیست.")
    if write and not scope(p,obj["kind"],"write",id,field):raise HTTPException(403,"مجوز تغییر این بخش وجود ندارد.")
    return obj

def domain(p,k,op,id="*"):
    return allowed(p.access,"core."+k+"."+op,id,"*")

def record(conn,p,k,id,write=False):
    table="processes" if k=="process" else "catalog_risks"
    rec=one(conn,f"SELECT * FROM nexora_core.{table} WHERE org=%s AND id=%s",(p.org,id))
    if not rec or not domain(p,k,"read",id):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
    if write and not domain(p,k,"write",id):raise HTTPException(403,"مجوز تغییر رکورد وجود ندارد.")
    return rec

def event(conn,p,k,id,op,before,after,reason):
    # serialize timestamps and dates, do not persist secrets
    from fastapi.encoders import jsonable_encoder
    conn.execute("INSERT INTO nexora_core.governance_history(org,domain,target,operation,previous,current_value,reason,actor) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
        (p.org,k,id,op,Jsonb(jsonable_encoder(before)) if before is not None else None,Jsonb(jsonable_encoder(after)) if after is not None else None,reason,p.actor))

def history(conn,p,k,id):
    return many(conn,"SELECT id,operation,previous,current_value,reason,actor,at FROM nexora_core.governance_history WHERE org=%s AND domain=%s AND target=%s ORDER BY id DESC LIMIT 100",(p.org,k,id))

def obj_info(conn,p,id,field):
    try:
        o=require_obj(conn,p,id,field)
        vals=effective_map(conn,p.org,id)
        return {"id":id,"kind":o["kind"],"name":vals["name"]["value"] if scope(p,o["kind"],"read",id,"name") and "name" in vals else id}
    except HTTPException:return None

def process_links(conn,p,obj):
    items=[]
    for r in many(conn,"SELECT l.process_id,l.relation,l.created_at,l.actor,p.name,p.active FROM nexora_core.process_catalog_links l JOIN nexora_core.processes p ON p.org=l.org AND p.id=l.process_id WHERE l.org=%s AND l.object_id=%s ORDER BY p.name",(p.org,obj)):
        if domain(p,"process","read",r["process_id"]):items.append(r)
    return items

def risk_links(conn,p,obj):
    return [r for r in many(conn,"SELECT r.id,r.title,r.likelihood,r.impact,r.treatment,r.review_date FROM nexora_core.risk_catalog_links l JOIN nexora_core.catalog_risks r ON r.org=l.org AND r.id=l.risk_id WHERE l.org=%s AND l.object_id=%s ORDER BY r.title",(p.org,obj)) if domain(p,"risk","read",r["id"])]

def rule_settings(conn,p):
    settings={x["code"]:x for x in many(conn,"SELECT * FROM nexora_core.asset_rule_settings WHERE org=%s",(p.org,))}
    return [{"code":k,"label":name,"reference":ref,"severity":settings.get(k,{}).get("severity",severity),"enabled":settings.get(k,{}).get("enabled",True),"reason":settings.get(k,{}).get("reason","")} for k,name,ref,severity,_,_ in RULES]

def profile_result(conn,p,obj):
    id=obj["id"]; row=one(conn,"SELECT profile,updated_at,actor FROM nexora_core.asset_governance WHERE org=%s AND object_id=%s",(p.org,id))
    pr=row["profile"] if row else Profile().model_dump()
    vals=effective_map(conn,p.org,id);results=[]
    def visible_val(k):return scope(p,"asset","read",id,k)
    def val(k):return vals.get(k,{}).get("value")
    for rule in rule_settings(conn,p):
        _,_,_,_,test,keys=RULE_BY[rule["code"]]
        state="complete";detail="اطلاعات لازم ثبت شده؛ صحت و اثربخشی باید توسط متخصص ارزیابی شود."
        if not rule["enabled"]:state,detail="disabled","قاعده در سیاست این سازمان غیرفعال است."
        elif test=="owner":
            if not visible_val("owner_position_id"):state,detail="unknown","مجوز ارزیابی فیلد مالک وجود ندارد."
            elif not val("owner_position_id"):state,detail="missing","سمت مالک دارایی تعیین نشده است."
            elif not position_view(conn,p,val("owner_position_id"))["active"]:state,detail="missing","سمت مالک دیگر فعال نیست."
        elif test in ("catalog","location","tech_catalog"):
            if test=="location" and pr.get("asset_class") not in ("hardware","infrastructure"):
                state,detail=("not_applicable","این قاعده برای محل استقرار زیرساخت و سخت‌افزار است.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نشده است.")
                results.append({**rule,"status":state,"detail":detail});continue
            if test=="tech_catalog" and pr.get("asset_class") not in TECH:
                state,detail=("not_applicable","این قاعده مختص دارایی فنی است.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نشده است.")
                results.append({**rule,"status":state,"detail":detail});continue
            if not all(visible_val(k) for k in keys):state,detail="unknown","فیلد لازم در دامنه دسترسی نیست."
            elif any(val(k) in (None,"","unknown") for k in keys):state,detail="missing","یک یا چند فیلد لازم تکمیل نشده است."
        elif test=="process":
            if not scope(p,"asset","read",id,"process_links") or not domain(p,"process","read"):state,detail="unknown","دامنه مشاهده فرایند کامل نیست."
            elif not any(x["active"] for x in process_links(conn,p,id)):state,detail="review","فرایند فعال قابل مشاهده مرتبط یافت نشد؛ ارتباط یا عدم کاربرد بررسی شود."
        elif test=="risk":
            if not scope(p,"asset","read",id,"risk_links") or not domain(p,"risk","read"):state,detail="unknown","دامنه مشاهده ریسک کامل نیست."
            elif not risk_links(conn,p,id):state,detail="review","نیاز به بررسی ریسک یا ثبت دلیل عدم کاربرد؛ بدون ریسک فرض نمی‌شود."
        elif test=="quality":
            readable=[d for d in definitions(conn,p.org,obj) if d["mode"] in ("api","hybrid") and visible_val(d["key"])]
            from .catalog import field_state
            checks=[field_state(conn,p,obj,d,vals.get(d["key"]))["quality"] for d in readable]
            if any(x in ("stale","conflict") for x in checks):state,detail="review","داده سیستمی کهنه یا متعارض در محدوده قابل مشاهده."
            elif "fresh" not in checks:state,detail="unknown","داده سیستمی تازه قابل مشاهده وجود ندارد."
        elif test=="service_link":
            if pr.get("asset_class") not in TECH:state,detail=("not_applicable","این قاعده مختص مؤلفه فنی است.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نشده است.")
            elif not scope(p,"asset","read",id,"relations") or not scope(p,"service","read","*","relations"):state,detail="unknown","دامنه مشاهده ارتباط سرویس کامل نیست."
            else:
                links=many(conn,"SELECT from_id,to_id FROM nexora_core.catalog_relations WHERE org=%s AND (from_id=%s OR to_id=%s)",(p.org,id,id))
                linked=[x for l in links if (x:=obj_info(conn,p,l["to_id"] if l["from_id"]==id else l["from_id"],"relations")) and x["kind"]=="service"]
                if not linked:state,detail="review","سرویس مرتبط قابل مشاهده نیست؛ کاربرد مستقل دارایی باید بررسی شود."
        elif test=="lifecycle":
            if not pr.get("lifecycle_state") or not visible_val("status") or val("status") in (None,"unknown"):state,detail="unknown","چرخه عمر یا وضعیت فعالیت مشخص نیست."
            elif pr["lifecycle_state"] in ("retired","disposed") and val("status")=="active":state,detail="review","دارایی خارج از بهره‌برداری هنوز فعال گزارش شده است."
        elif test=="information" and pr.get("asset_class")!="information":
            state,detail=("not_applicable","مختص دارایی اطلاعاتی.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نیست.")
        elif test=="supplier" and pr.get("asset_class")!="service_or_contract":
            state,detail=("not_applicable","مختص خدمت یا قرارداد؛ تأمین‌کننده سایر طبقات در صورت ارتباط ثبت شود.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نیست.")
        elif test=="technical" and pr.get("asset_class") not in TECH:
            state,detail=("not_applicable","این قاعده برای این طبقه دارایی فنی اعمال نمی‌شود.") if pr.get("asset_class") else ("unknown","طبقه دارایی مشخص نشده است.")
        elif test=="retired" and pr.get("lifecycle_state") not in ("retired","disposed"):
            state,detail=("not_applicable","دارایی هنوز در مرحله خروج نیست.") if pr.get("lifecycle_state") else ("unknown","چرخه عمر مشخص نشده است.")
        elif any(not pr.get(k) for k in keys):
            state,detail="missing","فیلدهای لازم نمای حاکمیتی تکمیل نشده‌اند."
        elif test=="review" and iso_date(pr["review_date"])<date.today():
            state,detail="review","موعد بازبینی گذشته است."
        elif test=="profile" and "custodian_position" in keys and not position_view(conn,p,pr["custodian_position"])["active"]:
            state,detail="missing","سمت متولی دیگر فعال نیست."
        results.append({**rule,"status":state,"detail":detail})
    return {"profile":pr,"revision":obj["revision"],"actor":row["actor"] if row else None,"updated_at":row["updated_at"] if row else None,
            "can_write":scope(p,"asset","write",id,"governance"),"rules":results,"history":history(conn,p,"asset_governance",id)}

def router(access):
    r=APIRouter(prefix="/api/v1")
    @r.get("/catalog/objects/{id}/governance")
    def get_profile(id:str,request:Request):
        with access.session(request) as (conn,p):return profile_result(conn,p,require_obj(conn,p,id,"governance",kind="asset"))
    @r.put("/catalog/objects/{id}/governance")
    def set_profile(id:str,body:ProfileWrite,request:Request):
        with access.session(request) as (conn,p):
            obj=require_obj(conn,p,id,"governance",True,"asset")
            if obj["revision"]!=body.revision:raise HTTPException(409,"نسخه رکورد تغییر کرده است.")
            data=body.profile.model_dump();iso_date(data["review_date"])
            if data["custodian_position"]:pos(conn,p,data["custodian_position"])
            before=one(conn,"SELECT profile FROM nexora_core.asset_governance WHERE org=%s AND object_id=%s",(p.org,id))
            conn.execute("INSERT INTO nexora_core.asset_governance(org,object_id,profile,actor) VALUES (%s,%s,%s,%s) ON CONFLICT(org,object_id) DO UPDATE SET profile=EXCLUDED.profile,actor=EXCLUDED.actor,updated_at=now()",(p.org,id,Jsonb(data),p.actor))
            event(conn,p,"asset_governance",id,"profile",before["profile"] if before else None,data,body.reason);bump(conn,p.org,id)
            return profile_result(conn,p,get_object(conn,p.org,id))
    @r.get("/catalog/admin/rules")
    def rules(request:Request):
        with access.session(request,admin=True) as (conn,p):return {"rules":rule_settings(conn,p)}
    @r.put("/catalog/admin/rules/{code}")
    def set_rule(code:str,body:Setting,request:Request):
        with access.session(request,admin=True) as (conn,p):
            if code not in RULE_BY:raise HTTPException(404,"قاعده یافت نشد.")
            old=next(x for x in rule_settings(conn,p) if x["code"]==code)
            conn.execute("INSERT INTO nexora_core.asset_rule_settings(org,code,enabled,severity,reason,actor) VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT(org,code) DO UPDATE SET enabled=EXCLUDED.enabled,severity=EXCLUDED.severity,reason=EXCLUDED.reason,actor=EXCLUDED.actor,updated_at=now()",(p.org,code,body.enabled,body.severity,body.reason,p.actor))
            event(conn,p,"asset_rule",code,"setting",old,body.model_dump(),body.reason)
            return {"rules":rule_settings(conn,p)}

    @r.get("/governance/positions")
    def positions(request:Request):
        with access.session(request) as (conn,p):
            if p.uid is None or not any(domain(p,k,"write") for k in ("process","risk")) and not any(scope(p,k,"write","*",f) for k,f in (("asset","governance"),("service","raci"))):raise HTTPException(403,"مجوز انتخاب سمت وجود ندارد.")
            return {"positions":many(conn,"SELECT id,name,active FROM nexora_core.positions WHERE org=%s AND active ORDER BY name",(p.org,))}
    @r.get("/processes")
    def processes(request:Request):
        with access.session(request) as (conn,p):
            rows=[{**x,"owner":position_view(conn,p,x["owner_position"])} for x in many(conn,"SELECT * FROM nexora_core.processes WHERE org=%s ORDER BY name",(p.org,)) if domain(p,"process","read",x["id"])]
            return {"items":rows,"can_create":domain(p,"process","create")}
    def process_detail(conn,p,id):
        rec=record(conn,p,"process",id)
        links=[]
        for l in many(conn,"SELECT object_id,relation FROM nexora_core.process_catalog_links WHERE org=%s AND process_id=%s",(p.org,id)):
            o=obj_info(conn,p,l["object_id"],"process_links")
            if o:links.append({**l,"object":o})
        return {**rec,"owner":position_view(conn,p,rec["owner_position"]),"activities":many(conn,"SELECT id,name,active FROM nexora_core.process_activities WHERE org=%s AND process_id=%s ORDER BY created_at,id",(p.org,id)),
                "links":links,"can_write":domain(p,"process","write",id),"history":history(conn,p,"process",id)}
    @r.get("/processes/{id}")
    def process_get(id:str,request:Request):
        with access.session(request) as (conn,p):return process_detail(conn,p,id)
    @r.post("/processes",status_code=201)
    def process_create(body:ProcessWrite,request:Request):
        with access.session(request) as (conn,p):
            if not all(domain(p,"process",op) for op in ("create","read","write")):raise HTTPException(403,"مجوز ایجاد فرایند وجود ندارد.")
            pos(conn,p,body.owner_position);id="PRC-"+uuid4().hex.upper()
            conn.execute("INSERT INTO nexora_core.processes(org,id,name,description,kind,owner_position,active,actor) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",(p.org,id,body.name,body.description,body.kind,body.owner_position,body.active,p.actor))
            event(conn,p,"process",id,"created",None,body.model_dump(),body.reason)
            return process_detail(conn,p,id)
    @r.put("/processes/{id}")
    def process_update(id:str,body:ProcessWrite,request:Request):
        with access.session(request) as (conn,p):
            rec=record(conn,p,"process",id,True);pos(conn,p,body.owner_position)
            if body.revision!=rec["revision"]:raise HTTPException(409,"نسخه فرایند تغییر کرده است.")
            conn.execute("UPDATE nexora_core.processes SET name=%s,description=%s,kind=%s,owner_position=%s,active=%s,revision=revision+1,updated_at=now(),actor=%s WHERE org=%s AND id=%s",(body.name,body.description,body.kind,body.owner_position,body.active,p.actor,p.org,id))
            event(conn,p,"process",id,"updated",rec,body.model_dump(),body.reason)
            return process_detail(conn,p,id)
    @r.post("/processes/{id}/activities",status_code=201)
    def activity_create(id:str,body:ActivityWrite,request:Request):
        with access.session(request) as (conn,p):
            rec=record(conn,p,"process",id,True)
            if body.revision!=rec["revision"] or not rec["active"]:raise HTTPException(409,"فرایند تغییر کرده یا غیرفعال است.")
            aid="ACT-"+uuid4().hex.upper()
            conn.execute("INSERT INTO nexora_core.process_activities(org,process_id,id,name,active,actor) VALUES (%s,%s,%s,%s,%s,%s)",(p.org,id,aid,body.name,body.active,p.actor))
            conn.execute("UPDATE nexora_core.processes SET revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(p.org,id))
            event(conn,p,"process",id,"activity_created",None,{"id":aid,"name":body.name,"active":body.active},body.reason)
            return process_detail(conn,p,id)
    @r.put("/processes/{id}/activities/{aid}")
    def activity_update(id:str,aid:str,body:ActivityWrite,request:Request):
        with access.session(request) as (conn,p):
            rec=record(conn,p,"process",id,True)
            if body.revision!=rec["revision"]:raise HTTPException(409,"نسخه فرایند تغییر کرده است.")
            old=one(conn,"SELECT id,name,active FROM nexora_core.process_activities WHERE org=%s AND process_id=%s AND id=%s",(p.org,id,aid))
            if not old:raise HTTPException(404,"فعالیت یافت نشد.")
            conn.execute("UPDATE nexora_core.process_activities SET name=%s,active=%s WHERE org=%s AND process_id=%s AND id=%s",(body.name,body.active,p.org,id,aid))
            conn.execute("UPDATE nexora_core.processes SET revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(p.org,id))
            event(conn,p,"process",id,"activity_updated",old,{"id":aid,"name":body.name,"active":body.active},body.reason)
            return process_detail(conn,p,id)
    @r.post("/processes/{id}/links",status_code=201)
    def process_link(id:str,body:LinkWrite,request:Request):
        with access.session(request) as (conn,p):
            rec=record(conn,p,"process",id,True);obj=require_obj(conn,p,body.object_id,"process_links",True)
            if not rec["active"] or body.revision!=rec["revision"]:raise HTTPException(409,"نسخه فرایند تغییر کرده یا غیرفعال است.")
            conn.execute("INSERT INTO nexora_core.process_catalog_links(org,process_id,object_id,relation,reason,actor) VALUES (%s,%s,%s,%s,%s,%s)",(p.org,id,obj["id"],body.relation,body.reason,p.actor))
            conn.execute("UPDATE nexora_core.processes SET revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(p.org,id))
            event(conn,p,"process",id,"link_added",None,{"relation":body.relation},body.reason);bump(conn,p.org,obj["id"])
            audit(conn,p.org,obj["id"],p.actor,"process_linked","process_links",None,{"relation":body.relation},body.reason)
            return process_detail(conn,p,id)
    @r.delete("/processes/{id}/links/{oid}")
    def process_unlink(id:str,oid:str,body:Reason,request:Request):
        with access.session(request) as (conn,p):
            record(conn,p,"process",id,True);obj=require_obj(conn,p,oid,"process_links",True)
            if one(conn,"SELECT 1 FROM nexora_core.service_raci WHERE org=%s AND process_id=%s AND service_id=%s",(p.org,id,oid)):raise HTTPException(409,"ابتدا ماتریس مسئولیت مرتبط حذف شود.")
            if not conn.execute("DELETE FROM nexora_core.process_catalog_links WHERE org=%s AND process_id=%s AND object_id=%s RETURNING object_id",(p.org,id,oid)).fetchone():raise HTTPException(404,"ارتباط یافت نشد.")
            conn.execute("UPDATE nexora_core.processes SET revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(p.org,id))
            event(conn,p,"process",id,"link_removed",None,None,body.reason);bump(conn,p.org,oid)
            audit(conn,p.org,oid,p.actor,"process_unlinked","process_links",None,None,body.reason)
            return process_detail(conn,p,id)
    @r.get("/catalog/objects/{id}/processes")
    def object_processes(id:str,request:Request):
        with access.session(request) as (conn,p):
            require_obj(conn,p,id,"process_links")
            return {"items":process_links(conn,p,id)}

    def raci(conn,p,id):
        obj=require_obj(conn,p,id,"raci",kind="service");items=[]
        for row in many(conn,"SELECT m.*,p.name AS process_name,p.active AS process_active,a.name AS activity_name,a.active AS activity_active FROM nexora_core.service_raci m JOIN nexora_core.processes p ON p.org=m.org AND p.id=m.process_id JOIN nexora_core.process_activities a ON a.org=m.org AND a.process_id=m.process_id AND a.id=m.activity_id WHERE m.org=%s AND m.service_id=%s ORDER BY p.name,a.name",(p.org,id)):
            if not domain(p,"process","read",row["process_id"]):continue
            members={k:[position_view(conn,p,i) for i in v] for k,v in row["roles"].items()}
            row["positions"]=members;row["valid"]=row["process_active"] and row["activity_active"] and all(z["active"] for values in members.values() for z in values)
            row["staffing_ready"]=all(z.get("has_active_occupant",False) for k in ("A","R") for z in members[k])
            items.append(row)
        activities=[]
        for link in process_links(conn,p,id):
            if link["active"]:
                activities.extend([{**a,"process_id":link["process_id"],"process_name":link["name"]} for a in many(conn,"SELECT id,name FROM nexora_core.process_activities WHERE org=%s AND process_id=%s AND active ORDER BY name",(p.org,link["process_id"]))])
        return {"items":items,"activities":activities,"revision":obj["revision"],"can_write":scope(p,"service","write",id,"raci")}
    @r.get("/services/{id}/raci")
    def raci_read(id:str,request:Request):
        with access.session(request) as (conn,p):return raci(conn,p,id)
    @r.put("/services/{id}/raci")
    def raci_save(id:str,body:RaciWrite,request:Request):
        with access.session(request) as (conn,p):
            obj=require_obj(conn,p,id,"raci",True,"service");proc=record(conn,p,"process",body.process_id)
            if obj["revision"]!=body.revision:raise HTTPException(409,"نسخه سرویس تغییر کرده است.")
            if not proc["active"] or not one(conn,"SELECT 1 FROM nexora_core.process_catalog_links WHERE org=%s AND process_id=%s AND object_id=%s",(p.org,body.process_id,id)) or not one(conn,"SELECT 1 FROM nexora_core.process_activities WHERE org=%s AND process_id=%s AND id=%s AND active",(p.org,body.process_id,body.activity_id)):
                raise HTTPException(422,"فعالیت باید به فرایند فعال مرتبط با سرویس تعلق داشته باشد.")
            roles={"A":[body.accountable],"R":body.responsible,"C":body.consulted,"I":body.informed}
            if any(len(set(v))!=len(v) for v in roles.values()):raise HTTPException(422,"سمت در یک ستون تکراری است.")
            for x in {i for v in roles.values() for i in v}:pos(conn,p,x)
            prev=one(conn,"SELECT roles FROM nexora_core.service_raci WHERE org=%s AND service_id=%s AND process_id=%s AND activity_id=%s",(p.org,id,body.process_id,body.activity_id))
            conn.execute("INSERT INTO nexora_core.service_raci(org,service_id,process_id,activity_id,roles,reason,actor) VALUES (%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(org,service_id,process_id,activity_id) DO UPDATE SET roles=EXCLUDED.roles,reason=EXCLUDED.reason,actor=EXCLUDED.actor,updated_at=now()",(p.org,id,body.process_id,body.activity_id,Jsonb(roles),body.reason,p.actor))
            # RACI history is independently scoped to the service and process/activity, not embedded in a generic log.
            event(conn,p,"raci",id+":"+body.process_id+":"+body.activity_id,"matrix",prev["roles"] if prev else None,roles,body.reason)
            bump(conn,p.org,id);return raci(conn,p,id)
    @r.get("/services/{id}/raci/{pid}/{aid}/history")
    def raci_history(id:str,pid:str,aid:str,request:Request):
        with access.session(request) as (conn,p):
            require_obj(conn,p,id,"raci",kind="service");record(conn,p,"process",pid)
            return {"events":history(conn,p,"raci",id+":"+pid+":"+aid)}
    @r.delete("/services/{id}/raci/{pid}/{aid}")
    def raci_remove(id:str,pid:str,aid:str,body:Reason,request:Request):
        with access.session(request) as (conn,p):
            require_obj(conn,p,id,"raci",True,"service");record(conn,p,"process",pid)
            row=one(conn,"DELETE FROM nexora_core.service_raci WHERE org=%s AND service_id=%s AND process_id=%s AND activity_id=%s RETURNING roles",(p.org,id,pid,aid))
            if not row:raise HTTPException(404,"ماتریس یافت نشد.")
            event(conn,p,"raci",id+":"+pid+":"+aid,"deleted",row["roles"],None,body.reason);bump(conn,p.org,id);return raci(conn,p,id)

    @r.get("/risks/criteria")
    def risk_criteria(request:Request):
        with access.session(request) as (conn,p):return criteria(conn,p.org)
    @r.get("/catalog/admin/risk-criteria")
    def criteria_admin(request:Request):
        with access.session(request,admin=True) as (conn,p):return criteria(conn,p.org)
    @r.put("/catalog/admin/risk-criteria")
    def criteria_save(body:CriteriaWrite,request:Request):
        with access.session(request,admin=True) as (conn,p):
            old=criteria(conn,p.org)
            if body.revision!=old["version"]:raise HTTPException(409,"نسخه معیار تغییر کرده است.")
            if not body.low_max<body.medium_max<body.high_max<25 or any(not x.strip() or len(x)>100 for x in body.likelihood+body.impact):raise HTTPException(422,"حدود و شرح معیارها معتبر نیستند.")
            data=body.model_dump(exclude={"revision","reason"})
            conn.execute("INSERT INTO nexora_core.risk_policy_versions(org,version,criteria,actor,reason) VALUES (%s,%s,%s,%s,%s)",(p.org,old["version"]+1,Jsonb(data),p.actor,body.reason))
            event(conn,p,"risk_criteria","criteria","published",old,data,body.reason)
            return criteria(conn,p.org)

    def risk_detail(conn,p,id):
        rec=record(conn,p,"risk",id);links=[]
        for l in many(conn,"SELECT object_id FROM nexora_core.risk_catalog_links WHERE org=%s AND risk_id=%s",(p.org,id)):
            o=obj_info(conn,p,l["object_id"],"risk_links")
            if o:links.append(o)
        cr=criteria(conn,p.org,rec["criteria_version"])
        inh=rec["likelihood"]*rec["impact"];res=rec["residual_likelihood"]*rec["residual_impact"] if rec["residual_likelihood"] is not None else None
        return {**rec,"owner":position_view(conn,p,rec["owner_position"]),"links":links,
                "inherent_score":inh,"residual_score":res,"inherent_level":risk_level(inh,cr),"residual_level":risk_level(res,cr),"criteria":cr,
                "can_write":domain(p,"risk","write",id),"history":history(conn,p,"risk",id),"decision_state":"assessment_only"}
    @r.get("/risks")
    def risks(request:Request):
        with access.session(request) as (conn,p):
            return {"items":[{**x,"inherent_score":x["likelihood"]*x["impact"],"inherent_level":risk_level(x["likelihood"]*x["impact"],criteria(conn,p.org,x["criteria_version"])),"owner":position_view(conn,p,x["owner_position"])} for x in many(conn,"SELECT * FROM nexora_core.catalog_risks WHERE org=%s ORDER BY updated_at DESC",(p.org,)) if domain(p,"risk","read",x["id"])],"can_create":domain(p,"risk","create")}
    @r.get("/risks/{id}")
    def risk_get(id:str,request:Request):
        with access.session(request) as (conn,p):return risk_detail(conn,p,id)
    def risk_validate(conn,p,body):
        pos(conn,p,body.owner_position);review=iso_date(body.review_date)
        if (body.residual_likelihood is None)!=(body.residual_impact is None):raise HTTPException(422,"احتمال و اثر باقیمانده باید با هم ثبت شوند.")
        if body.treatment!="pending" and not body.treatment_plan.strip():raise HTTPException(422,"شرح برنامه برخورد با ریسک الزامی است.")
        if body.residual_likelihood is not None and body.treatment=="pending":raise HTTPException(422,"ریسک باقیمانده بدون طرح برخورد قابل ثبت نیست.")
        if len(set(body.object_ids))!=len(body.object_ids):raise HTTPException(422,"رکورد تکراری است.")
        for oid in body.object_ids:require_obj(conn,p,oid,"risk_links",True)
        return review
    @r.post("/risks",status_code=201)
    def risk_create(body:RiskWrite,request:Request):
        with access.session(request) as (conn,p):
            if not all(domain(p,"risk",op) for op in ("create","read","write")):raise HTTPException(403,"مجوز ایجاد ریسک وجود ندارد.")
            review=risk_validate(conn,p,body);id="RSK-"+uuid4().hex.upper();version=criteria(conn,p.org)["version"]
            if body.criteria_version not in (None,version):raise HTTPException(409,"نسخه معیار تغییر کرده است؛ بازخوانی کنید.")
            conn.execute("INSERT INTO nexora_core.catalog_risks(org,id,title,scenario,consequence,owner_position,likelihood,impact,treatment,treatment_plan,residual_likelihood,residual_impact,review_date,actor,criteria_version) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",(p.org,id,body.title,body.scenario,body.consequence,body.owner_position,body.likelihood,body.impact,body.treatment,body.treatment_plan,body.residual_likelihood,body.residual_impact,review,p.actor,version))
            for oid in body.object_ids:
                conn.execute("INSERT INTO nexora_core.risk_catalog_links VALUES (%s,%s,%s)",(p.org,id,oid));bump(conn,p.org,oid)
            event(conn,p,"risk",id,"created",None,{**body.model_dump(exclude={"object_ids"}),"criteria_version":version},body.reason)
            return risk_detail(conn,p,id)
    @r.put("/risks/{id}")
    def risk_update(id:str,body:RiskWrite,request:Request):
        with access.session(request) as (conn,p):
            rec=record(conn,p,"risk",id,True)
            if rec["revision"]!=body.revision:raise HTTPException(409,"نسخه ریسک تغییر کرده است.")
            review=risk_validate(conn,p,body);version=body.criteria_version or rec["criteria_version"]
            if version not in (rec["criteria_version"],criteria(conn,p.org)["version"]):raise HTTPException(409,"نسخه معیار معتبر نیست.")
            linked={x[0] for x in conn.execute("SELECT object_id FROM nexora_core.risk_catalog_links WHERE org=%s AND risk_id=%s",(p.org,id))}
            # Editing a partially visible risk cannot detach a hidden record.
            for oid in linked:require_obj(conn,p,oid,"risk_links",True)
            conn.execute("UPDATE nexora_core.catalog_risks SET title=%s,scenario=%s,consequence=%s,owner_position=%s,likelihood=%s,impact=%s,treatment=%s,treatment_plan=%s,residual_likelihood=%s,residual_impact=%s,review_date=%s,actor=%s,criteria_version=%s,revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(body.title,body.scenario,body.consequence,body.owner_position,body.likelihood,body.impact,body.treatment,body.treatment_plan,body.residual_likelihood,body.residual_impact,review,p.actor,version,p.org,id))
            for oid in linked-set(body.object_ids):conn.execute("DELETE FROM nexora_core.risk_catalog_links WHERE org=%s AND risk_id=%s AND object_id=%s",(p.org,id,oid))
            for oid in set(body.object_ids)-linked:conn.execute("INSERT INTO nexora_core.risk_catalog_links VALUES (%s,%s,%s)",(p.org,id,oid))
            for oid in linked|set(body.object_ids):bump(conn,p.org,oid)
            event(conn,p,"risk",id,"updated",rec,{**body.model_dump(exclude={"object_ids"}),"criteria_version":version},body.reason)
            return risk_detail(conn,p,id)
    @r.get("/catalog/objects/{id}/risks")
    def object_risks(id:str,request:Request):
        with access.session(request) as (conn,p):require_obj(conn,p,id,"risk_links");return {"items":risk_links(conn,p,id)}
    return r
