"""Shared asset and service register. Organization scope is always derived server-side."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
import hashlib
import hmac
import json
import secrets
from uuid import uuid4

from fastapi import APIRouter, HTTPException, Request, Query
from pydantic import BaseModel, ConfigDict, Field
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from .catalog_schema import BASE, FieldDefinition, schema, validate_value
from .directory import allowed

Kind=Literal["asset","service"]
Scalar= str|int|float|bool|None
Code=Annotated[str,Field(pattern=r"^[a-z][a-z0-9_-]{1,39}$")]
Key=Annotated[str,Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")]
External=Annotated[str,Field(min_length=1,max_length=160,pattern=r"^[^\x00\r\n\t]+$")]

class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True,str_strip_whitespace=True)

class RecordInput(Strict):
    fields:dict[Key,Scalar]=Field(min_length=1,max_length=160)
    reason:str=Field(min_length=3,max_length=240)

class Patch(RecordInput):
    revision:int=Field(ge=1)

class SourceInput(Strict):
    code:Code
    name:str=Field(min_length=2,max_length=100)
    kind:Kind
    priority:int=Field(ge=1,le=1000,default=10)
    freshness_seconds:int=Field(ge=60,le=31536000,default=3600)
    active:bool=True
    mapping:dict[External,Key]=Field(min_length=1,max_length=160)
    reason:str=Field(min_length=3,max_length=240)
    version:int=Field(default=0,ge=0)

class Reason(Strict):
    reason:str=Field(min_length=3,max_length=240)

class Publish(Reason):
    revision:int=Field(ge=1)
    field:FieldDefinition

class Bind(Reason):
    source_code:Code
    external_id:External

class RelationInput(Reason):
    to_id:str=Field(min_length=4,max_length=80)
    kind:Literal["runs_on","depends_on","communicates_with","data_flow"]
    protocol:str=Field(default="",max_length=40)
    port:int|None=Field(default=None,ge=1,le=65535)
    note:str=Field(default="",max_length=500)

class Upgrade(Reason):
    revision:int=Field(ge=1)

class Ingestion(BaseModel):
    model_config=ConfigDict(extra="forbid",str_strip_whitespace=True)
    schema_version:Literal["1.0"]
    event_id:External
    external_id:External
    observed_at:datetime
    data:dict[External,Scalar]=Field(min_length=1,max_length=160)
    environment:Literal["synthetic"]
    mapping_version:int=Field(ge=1)

def now():return datetime.now(timezone.utc)

def digest(text):return hashlib.sha256(text.encode()).hexdigest()

def one(conn,q,args=()):
    with conn.cursor(row_factory=dict_row) as cur:return cur.execute(q,args).fetchone()

def many(conn,q,args=()):
    with conn.cursor(row_factory=dict_row) as cur:return cur.execute(q,args).fetchall()

def scope(p,kind,operation,id="*",field="*"):
    return allowed(p.access,f"core.{kind}.{operation}",id,field)

def get_object(conn,org,id):
    row=one(conn,"SELECT * FROM nexora_core.catalog_objects WHERE org=%s AND id=%s",(org,id))
    if not row:raise HTTPException(404,"رکورد قابل مشاهده نیست.")
    return row

def definitions(conn,org,obj):return schema(conn,org,obj["kind"],obj["template_version"])[1]

def can_read(p,obj,field):return scope(p,obj["kind"],"read",obj["id"],field)

def can_write(p,obj,d):
    if any(x["permission"] == f'core.{obj["kind"]}.write' and x["effect"]=="deny" and x["resource"] in ("*",obj["id"]) and x["field"] in ("*",d["key"]) for x in p.access["policies"]):return False
    return (d["mode"] in ("manual","hybrid") and can_read(p,obj,d["key"])
            and (scope(p,obj["kind"],"write",obj["id"],d["key"]) or
                 d["key"]=="owner_role" and scope(p,obj["kind"],"edit",obj["id"],"owner_role"))
            and (d["owner_group"] is None or d["owner_group"] in p.access["groups"]))

def visible(p,obj,defs):return any(can_read(p,obj,d["key"]) for d in defs if d["mode"]!="derived")

def audit(conn,org,obj,actor,operation,field,before,after,reason):
    conn.execute("""INSERT INTO nexora_core.catalog_history(org,object_id,actor,operation,field,previous,current_value,reason)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(org,obj,actor,operation,field,
                 Jsonb(before) if before is not None else None,Jsonb(after) if after is not None else None,reason))

def config_audit(conn,p,operation,label,reason,before,after):
    conn.execute("""INSERT INTO nexora_core.identity_events(org,actor,kind,target,reason,previous,current_value)
      VALUES (%s,%s,%s,0,%s,%s,%s)""",(p.org,p.actor,operation,reason,Jsonb(before) if before else None,Jsonb({"name":label,**after})))

def values(conn,org,obj):
    return many(conn,"""SELECT v.*,e.conflict,s.name AS source_name,s.active AS source_active,s.freshness_seconds
          FROM nexora_core.catalog_effective e JOIN nexora_core.catalog_values v
          USING(org,object_id,field,source_code)
          LEFT JOIN nexora_core.catalog_sources s ON s.org=v.org AND s.code=v.source_code
          WHERE e.org=%s AND e.object_id=%s""",(org,obj))

def resolve(conn,org,obj,key):
    rows=many(conn,"""SELECT v.source_code,v.origin,v.value,v.priority FROM nexora_core.catalog_values v
      WHERE org=%s AND object_id=%s AND field=%s ORDER BY priority,source_code""",(org,obj,key))
    previous=one(conn,"SELECT source_code FROM nexora_core.catalog_effective WHERE org=%s AND object_id=%s AND field=%s",(org,obj,key))
    api=[r for r in rows if r["origin"]=="api" and r["value"] is not None]
    pool=api or [r for r in rows if r["origin"]=="manual"] or rows
    best=[r for r in pool if r["priority"]==pool[0]["priority"]]
    chosen=next((r for r in best if previous and r["source_code"]==previous["source_code"]),best[0])
    conflict=any(r["value"]!=chosen["value"] for r in best)
    conn.execute("""INSERT INTO nexora_core.catalog_effective VALUES (%s,%s,%s,%s,%s)
          ON CONFLICT(org,object_id,field) DO UPDATE SET source_code=EXCLUDED.source_code,conflict=EXCLUDED.conflict""",
          (org,obj,key,chosen["source_code"],conflict))

def store_value(conn,org,obj,key,value,origin,source,actor,observed,priority,reason):
    before=one(conn,"SELECT value,observed_at FROM nexora_core.catalog_values WHERE org=%s AND object_id=%s AND field=%s AND source_code=%s",(org,obj,key,source))
    if before and origin=="api":
        if before["observed_at"]>observed:return "older"
        if before["observed_at"]==observed:
            if before["value"]==value:return "duplicate"
            raise HTTPException(409,"دو مقدار متفاوت با زمان یکسان؛ پیام پذیرفته نشد.")
    if before and origin=="manual" and before["value"]==value:return "duplicate"
    conn.execute("""INSERT INTO nexora_core.catalog_values(org,object_id,field,source_code,origin,value,observed_at,actor,priority)
      VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(org,object_id,field,source_code) DO UPDATE SET
      value=EXCLUDED.value,observed_at=EXCLUDED.observed_at,received_at=now(),actor=EXCLUDED.actor,priority=EXCLUDED.priority""",
      (org,obj,key,source,origin,Jsonb(value),observed,actor,priority))
    resolve(conn,org,obj,key)
    audit(conn,org,obj,actor,origin,key,before["value"] if before else None,value,reason)
    return "updated"

def effective_map(conn,org,obj):return {r["field"]:r for r in values(conn,org,obj)}

def bump(conn,org,obj):
    conn.execute("UPDATE nexora_core.catalog_objects SET revision=revision+1,updated_at=now() WHERE org=%s AND id=%s",(org,obj))

def add_object(conn,org,kind,version,actor,id=None):
    id=id or ("AST-" if kind=="asset" else "SVC-")+uuid4().hex.upper()
    conn.execute("INSERT INTO nexora_core.catalog_objects(org,id,kind,template_version,actor) VALUES (%s,%s,%s,%s,%s)",(org,id,kind,version,actor))
    return get_object(conn,org,id)

def field_state(conn,p,obj,d,r):
    missing=not r or r["value"] is None
    status="missing" if missing else "manual" if r["origin"]=="manual" else "fresh"
    if not missing and r["origin"]=="api" and (not r["source_active"] or r["freshness_seconds"] is None or (now()-r["observed_at"]).total_seconds()>r["freshness_seconds"]):
        status="stale"
    if r and r["conflict"]:status="conflict"
    if d["mode"]=="derived":status="not_connected" if d["key"]!="relations" else "derived"
    editable=can_write(p,obj,d) and not (d["mode"]=="hybrid" and r and r["origin"]=="api" and r["value"] is not None)
    val=r["value"] if r else None
    # Return only the referenced name and identifier on the authorized reference field.
    ref_name=None
    if val is not None and d["type"] in ("group","position"):
        table="access_groups" if d["type"]=="group" else "positions"
        row=one(conn,f"SELECT name FROM nexora_core.{table} WHERE org=%s AND id=%s",(p.org,val))
        ref_name=row["name"] if row else None
    return {"definition":d,"value":val,"reference_name":ref_name,"editable":editable,"quality":status,
            "source":None if not r else {"code":r["source_code"],"name":r["source_name"] or "ثبت دستی",
                                     "origin":r["origin"],"observed_at":r["observed_at"],"received_at":r["received_at"],"actor":r["actor"]}}

def summary(conn,p,obj,defs=None,allvals=None):
    defs=defs or definitions(conn,p.org,obj)
    if not visible(p,obj,defs):return None
    allvals=allvals if allvals is not None else effective_map(conn,p.org,obj["id"])
    data={d["key"]:allvals[d["key"]]["value"] for d in defs if can_read(p,obj,d["key"]) and d["key"] in allvals}
    # Counts describe only readable non-derived fields, never hidden fields.
    readable=[d for d in defs if d["mode"]!="derived" and can_read(p,obj,d["key"])]
    states=[field_state(conn,p,obj,d,allvals.get(d["key"])) for d in readable]
    quality={k:sum(s["quality"]==k for s in states) for k in ("missing","manual","fresh","stale","conflict")}
    return {"id":obj["id"],"kind":obj["kind"],"revision":obj["revision"],"template_version":obj["template_version"],
            "updated_at":obj["updated_at"],"created_at":obj["created_at"],"data":data,"quality":quality,"visible_fields":len(readable)}

def detail(conn,p,id):
    obj=get_object(conn,p.org,id);defs=definitions(conn,p.org,obj)
    vals=effective_map(conn,p.org,id);out=summary(conn,p,obj,defs,vals)
    if not out:raise HTTPException(404,"رکورد قابل مشاهده نیست.")
    out.update(fields=[field_state(conn,p,obj,d,vals.get(d["key"])) for d in defs if can_read(p,obj,d["key"])],
               current_template_version=schema(conn,p.org,obj["kind"])[0],
               capabilities={k:scope(p,obj["kind"],"read",id,k) for k in ("governance","raci","process_links","risk_links")},
               can_manage_relations=can_read(p,obj,"relations") and scope(p,obj["kind"],"write",id,"relations"),
               can_bind=p.admin and scope(p,obj["kind"],"write",id) and scope(p,obj["kind"],"read",id),
               can_upgrade=scope(p,obj["kind"],"write",id) and scope(p,obj["kind"],"read",id))
    return out

def apply_manual(conn,p,obj,fields,reason,creating=False):
    defs={d["key"]:d for d in definitions(conn,p.org,obj)}
    cur=effective_map(conn,p.org,obj["id"])
    for key,val in fields.items():
        d=defs.get(key)
        if not d or not can_write(p,obj,d):
            raise HTTPException(403,"مجوز ثبت یکی از فیلدهای انتخاب‌شده وجود ندارد.")
        if d["mode"]=="hybrid" and key in cur and cur[key]["origin"]=="api" and cur[key]["value"] is not None:
            raise HTTPException(409,"مقدار سیستمی قابل جایگزینی دستی نیست.")
        validate_value(conn,p.org,d,val)
    if creating:
        for d in defs.values():
            if d["required"] and fields.get(d["key"]) is None:raise HTTPException(422,"فیلد الزامی: "+d["label"])
    for key,val in fields.items():
        val=validate_value(conn,p.org,defs[key],val)
        store_value(conn,p.org,obj["id"],key,val,"manual","manual",p.actor,now(),1001,reason)

def relation_allowed(p,obj):return scope(p,obj["kind"],"read",obj["id"],"relations")
def relation_types(a,b,t):
    return (t=="runs_on" and a=="service" and b=="asset") or (t=="depends_on" and a==b=="service") or t in ("communicates_with","data_flow")

def source_mapping(conn,org,body):
    defs={d["key"]:d for d in schema(conn,org,body.kind)[1]}
    if len(set(body.mapping.values()))!=len(body.mapping):raise HTTPException(422,"نگاشت فیلد مقصد تکراری است.")
    if any(k not in defs or defs[k]["mode"] not in ("api","hybrid") for k in body.mapping.values()):
        raise HTTPException(422,"فقط فیلدهای سیستمی و ترکیبی قابل نگاشت هستند.")

def source_public(conn,org):
    return many(conn,"""SELECT code,name,kind,active,priority,freshness_seconds,mapping,version,last_received
                          FROM nexora_core.catalog_sources WHERE org=%s ORDER BY code""",(org,))

def router(access):
    r=APIRouter(prefix="/api/v1")
    @r.get("/catalog/{kind}/template")
    def get_template(kind:Kind,request:Request):
        with access.session(request) as (conn,p):
            version,defs=schema(conn,p.org,kind)
            # Create-specific view: field names are safe, content never returned.
            return {"version":version,"can_create":scope(p,kind,"create"),
                    "fields":[{**d,"editable":d["mode"] in ("manual","hybrid") and scope(p,kind,"write","*",d["key"]) and scope(p,kind,"read","*",d["key"]) and (not d["owner_group"] or d["owner_group"] in p.access["groups"])} for d in defs if scope(p,kind,"read","*",d["key"])]}

    @r.get("/catalog/references")
    def refs(request:Request):
        with access.session(request) as (conn,p):
            result={}
            for typ,table in (("group","access_groups"),("position","positions")):
                has_permission=any(d["type"]==typ and all(scope(p,k,op,"*",d["key"]) for op in ("read","write"))
                    and (d["owner_group"] is None or d["owner_group"] in p.access["groups"])
                    for k in BASE for d in schema(conn,p.org,k)[1])
                result[typ+"s"]=many(conn,f"SELECT id,name FROM nexora_core.{table} WHERE org=%s AND active ORDER BY name",(p.org,)) if has_permission else []
            return result

    def listing(conn,p,kind,q,status,offset,limit):
        # Development dataset: scope before filter, pagination, totals. Never count invisible records.
        out=[]
        for obj in many(conn,"SELECT * FROM nexora_core.catalog_objects WHERE org=%s AND kind=%s ORDER BY created_at DESC,id",(p.org,kind)):
            s=summary(conn,p,obj)
            if s and (not q or q.casefold() in (s["id"]+" "+str(s["data"].get("name",""))).casefold()) and (not status or s["data"].get("status")==status):out.append(s)
        return {"items":out[offset:offset+limit],"total":len(out),"offset":offset,"limit":limit}

    @r.get("/assets")
    def assets(request:Request,q:str="",status:str="",offset:int=Query(0,ge=0),limit:int=Query(50,ge=1,le=100)):
        with access.session(request) as (conn,p):return listing(conn,p,"asset",q,status,offset,limit)
    @r.get("/services")
    def services(request:Request,q:str="",status:str="",offset:int=Query(0,ge=0),limit:int=Query(50,ge=1,le=100)):
        with access.session(request) as (conn,p):return listing(conn,p,"service",q,status,offset,limit)

    @r.post("/catalog/{kind}/records",status_code=201)
    def create(kind:Kind,body:RecordInput,request:Request):
        with access.session(request) as (conn,p):
            if not scope(p,kind,"create"):raise HTTPException(403,"مجوز ایجاد رکورد ندارید.")
            version,_=schema(conn,p.org,kind)
            obj=add_object(conn,p.org,kind,version,p.actor)
            apply_manual(conn,p,obj,body.fields,body.reason,True)
            audit(conn,p.org,obj["id"],p.actor,"created",None,None,{"kind":kind},body.reason)
            return detail(conn,p,obj["id"])

    @r.get("/catalog/objects/{id}")
    def read(id:str,request:Request):
        with access.session(request) as (conn,p):return detail(conn,p,id)

    @r.get("/assets/{id}")
    @r.get("/services/{id}")
    def typed_read(id:str,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            if not request.url.path.startswith("/api/v1/"+("assets" if obj["kind"]=="asset" else "services")+"/"):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            return detail(conn,p,id)

    @r.patch("/catalog/objects/{id}")
    def patch(id:str,body:Patch,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            if not visible(p,obj,definitions(conn,p.org,obj)):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            if body.revision!=obj["revision"]:raise HTTPException(409,"نسخه رکورد تغییر کرده؛ دوباره دریافت کنید.")
            apply_manual(conn,p,obj,body.fields,body.reason)
            bump(conn,p.org,id);return detail(conn,p,id)

    @r.post("/catalog/objects/{id}/upgrade")
    def upgrade(id:str,body:Upgrade,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            if not (scope(p,obj["kind"],"write",id) and scope(p,obj["kind"],"read",id)):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            if obj["revision"]!=body.revision:raise HTTPException(409,"نسخه رکورد تغییر کرده است.")
            latest,_=schema(conn,p.org,obj["kind"])
            if latest==obj["template_version"]:return detail(conn,p,id)
            conn.execute("UPDATE nexora_core.catalog_objects SET template_version=%s WHERE org=%s AND id=%s",(latest,p.org,id))
            audit(conn,p.org,id,p.actor,"upgrade",None,obj["template_version"],latest,body.reason)
            bump(conn,p.org,id);return detail(conn,p,id)

    @r.get("/catalog/objects/{id}/history")
    def history(id:str,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            defs=definitions(conn,p.org,obj)
            if not visible(p,obj,defs):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            keys={d["key"] for d in defs if can_read(p,obj,d["key"])}
            return {"events":many(conn,"""SELECT id,at,actor,operation,field,previous,current_value,reason
              FROM nexora_core.catalog_history WHERE org=%s AND object_id=%s AND (field=ANY(%s::text[]) OR (field IS NULL AND operation IN ('created','upgrade'))) ORDER BY id DESC LIMIT 100""",(p.org,id,list(keys)))}

    def get_relations(conn,p,id):
        obj=get_object(conn,p.org,id)
        if not visible(p,obj,definitions(conn,p.org,obj)) or not relation_allowed(p,obj):raise HTTPException(404,"روابط قابل مشاهده نیست.")
        items=[]
        for row in many(conn,"SELECT * FROM nexora_core.catalog_relations WHERE org=%s AND (from_id=%s OR to_id=%s) ORDER BY id",(p.org,id,id)):
            other=get_object(conn,p.org,row["to_id"] if row["from_id"]==id else row["from_id"])
            if not relation_allowed(p,other):continue
            s=summary(conn,p,other)
            if not s:continue
            row["other"]={"id":other["id"],"kind":other["kind"],"name":s["data"].get("name")}
            row["can_remove"]=scope(p,obj["kind"],"write",id,"relations") and scope(p,other["kind"],"write",other["id"],"relations")
            items.append(row)
        return {"relations":items}

    @r.get("/catalog/objects/{id}/relations")
    @r.get("/services/{id}/security-context")
    def relations(id:str,request:Request):
        with access.session(request) as (conn,p):
            if request.url.path.endswith("/security-context") and get_object(conn,p.org,id)["kind"]!="service":raise HTTPException(404,"سرویس قابل مشاهده نیست.")
            return {**get_relations(conn,p,id),"security_modules":"not_connected"}

    @r.post("/catalog/objects/{id}/relations",status_code=201)
    def add_relation(id:str,body:RelationInput,request:Request):
        with access.session(request) as (conn,p):
            a=get_object(conn,p.org,id);b=get_object(conn,p.org,body.to_id)
            for x in (a,b):
                if not visible(p,x,definitions(conn,p.org,x)) or not relation_allowed(p,x) or not scope(p,x["kind"],"write",x["id"],"relations"):
                    raise HTTPException(404,"رکورد یا رابطه قابل مدیریت نیست.")
            if id==body.to_id or not relation_types(a["kind"],b["kind"],body.kind):raise HTTPException(422,"نوع ارتباط با دو رکورد سازگار نیست.")
            conn.execute("""INSERT INTO nexora_core.catalog_relations(org,from_id,to_id,kind,protocol,port,note,actor)
             VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",(p.org,id,body.to_id,body.kind,body.protocol,body.port,body.note,p.actor))
            # Do not put counterpart IDs in per-field history: relationship endpoint applies both scopes.
            for x in (a,b):
                audit(conn,p.org,x["id"],p.actor,"relation_added","relations",None,{"kind":body.kind},body.reason)
                bump(conn,p.org,x["id"])
            return get_relations(conn,p,id)

    @r.delete("/catalog/objects/{id}/relations/{rel}")
    def remove_relation(id:str,rel:int,body:Reason,request:Request):
        with access.session(request) as (conn,p):
            rows=get_relations(conn,p,id)["relations"]
            row=next((x for x in rows if x["id"]==rel and x["can_remove"]),None)
            if not row:raise HTTPException(404,"رابطه قابل مدیریت نیست.")
            conn.execute("DELETE FROM nexora_core.catalog_relations WHERE org=%s AND id=%s",(p.org,rel))
            for o in (row["from_id"],row["to_id"]):
                audit(conn,p.org,o,p.actor,"relation_removed","relations",{"kind":row["kind"]},None,body.reason);bump(conn,p.org,o)
            return get_relations(conn,p,id)

    @r.get("/catalog/admin")
    def admin(request:Request):
        with access.session(request,admin=True) as (conn,p):
            return {"organization":p.code,"sources":source_public(conn,p.org),
                    "templates":{k:{"version":v,"fields":f} for k in BASE for v,f in [schema(conn,p.org,k)]},
                    "groups":many(conn,"SELECT id,name FROM nexora_core.access_groups WHERE org=%s AND active ORDER BY name",(p.org,))}

    @r.post("/catalog/admin/template/{kind}",status_code=201)
    def publish(kind:Kind,body:Publish,request:Request):
        with access.session(request,admin=True) as (conn,p):
            version,defs=schema(conn,p.org,kind);d=body.field.model_dump()
            if body.revision!=version:raise HTTPException(409,"نسخه الگو تغییر کرده است.")
            if any(x["key"]==d["key"] for x in defs) or len(defs)>=150:raise HTTPException(409,"کلید تکراری یا ظرفیت الگو تکمیل شده است.")
            if d["required"] or d["type"]=="enum" and (not d["options"] or len(set(d["options"]))!=len(d["options"]) or any(not x or len(x)>80 for x in d["options"])):raise HTTPException(422,"فیلد افزوده باید اختیاری و گزینه‌ها معتبر باشند.")
            if d["owner_group"] and not conn.execute("SELECT 1 FROM nexora_core.access_groups WHERE org=%s AND id=%s AND active",(p.org,d["owner_group"])).fetchone():raise HTTPException(422,"گروه مالک معتبر نیست.")
            if d["type"] in ("group","position") and d["mode"]!="manual":raise HTTPException(422,"ارجاع سازمانی فقط دستی است.")
            conn.execute("INSERT INTO nexora_core.catalog_templates(org,kind,version,fields,actor,reason) VALUES (%s,%s,%s,%s,%s,%s)",(p.org,kind,version+1,Jsonb(defs+[d]),p.actor,body.reason))
            config_audit(conn,p,"catalog_template",kind,body.reason,{"version":version},{"version":version+1,"field":d["key"]})
            return {"version":version+1,"fields":defs+[d]}

    @r.post("/catalog/admin/sources")
    def source(body:SourceInput,request:Request):
        with access.session(request,admin=True) as (conn,p):
            if body.code.startswith("sample") or body.code=="manual":raise HTTPException(422,"شناسه رزروشده است.")
            source_mapping(conn,p.org,body)
            old=one(conn,"SELECT code,name,kind,active,priority,freshness_seconds,mapping,version,last_received FROM nexora_core.catalog_sources WHERE org=%s AND code=%s",(p.org,body.code))
            token=None
            if old:
                if body.version!=old["version"] or body.kind!=old["kind"] or (old["last_received"] and body.priority!=old["priority"]):raise HTTPException(409,"نسخه، نوع یا اولویت منبع معتبر نیست؛ اولویت پس از دریافت ثابت است.")
                conn.execute("""UPDATE nexora_core.catalog_sources SET name=%s,active=%s,priority=%s,freshness_seconds=%s,mapping=%s,version=version+1
                 WHERE org=%s AND code=%s""",(body.name,body.active,body.priority,body.freshness_seconds,Jsonb(body.mapping),p.org,body.code))
            else:
                if body.version:raise HTTPException(409,"منبع پیدا نشد.")
                token=secrets.token_urlsafe(32)
                conn.execute("""INSERT INTO nexora_core.catalog_sources(org,code,name,kind,active,priority,freshness_seconds,mapping,token_hash)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",(p.org,body.code,body.name,body.kind,body.active,body.priority,body.freshness_seconds,Jsonb(body.mapping),digest(token)))
            config_audit(conn,p,"catalog_source",body.code,body.reason,{"version":old["version"]} if old else None,{"version":body.version+1,"active":body.active})
            return {"sources":source_public(conn,p.org),"token":token}

    @r.post("/catalog/admin/sources/{code}/rotate")
    def rotate(code:Code,body:Reason,request:Request):
        with access.session(request,admin=True) as (conn,p):
            if code.startswith("sample"):raise HTTPException(404,"منبع قابل مدیریت نیست.")
            token=secrets.token_urlsafe(32)
            if not conn.execute("UPDATE nexora_core.catalog_sources SET token_hash=%s WHERE org=%s AND code=%s RETURNING code",(digest(token),p.org,code)).fetchone():raise HTTPException(404,"منبع پیدا نشد.")
            config_audit(conn,p,"catalog_source_token",code,body.reason,None,{"rotated":True});return {"token":token}

    @r.post("/catalog/objects/{id}/bind",status_code=201)
    def bind(id:str,body:Bind,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            if not (p.admin and scope(p,obj["kind"],"write",id) and scope(p,obj["kind"],"read",id)):
                raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            s=one(conn,"SELECT kind,active,mapping FROM nexora_core.catalog_sources WHERE org=%s AND code=%s",(p.org,body.source_code))
            if not s or not s["active"] or s["kind"]!=obj["kind"]:raise HTTPException(422,"منبع معتبر و هم‌نوع نیست.")
            if any(not scope(p,obj["kind"],op,id,k) for k in s["mapping"].values() for op in ("read","write")):
                raise HTTPException(403,"دامنه مجوز فیلدهای منبع کامل نیست.")
            conn.execute("INSERT INTO nexora_core.catalog_external_ids VALUES (%s,%s,%s,%s)",(p.org,body.source_code,body.external_id,id))
            audit(conn,p.org,id,p.actor,"source_bound",None,None,{"source":body.source_code},body.reason);bump(conn,p.org,id)
            return {"id":id,"bound":True}

    @r.get("/catalog/objects/{id}/bindings")
    def bindings(id:str,request:Request):
        with access.session(request) as (conn,p):
            obj=get_object(conn,p.org,id)
            if not (p.admin and scope(p,obj["kind"],"write",id) and scope(p,obj["kind"],"read",id)):raise HTTPException(404,"رکورد قابل مشاهده نیست.")
            return {"sources":many(conn,"SELECT code,name FROM nexora_core.catalog_sources WHERE org=%s AND kind=%s AND active ORDER BY code",(p.org,obj["kind"])),
                    "bindings":many(conn,"SELECT source_code,external_id FROM nexora_core.catalog_external_ids WHERE org=%s AND object_id=%s ORDER BY source_code",(p.org,id))}

    @r.post("/ingestions")
    def ingest(body:Ingestion,request:Request):
        # Only a one-source, random bearer token is accepted, never the setup or UI session token.
        auth=request.headers.get("authorization","")
        if not auth.startswith("Bearer ") or len(auth)>200:raise HTTPException(401,"اعتبار منبع لازم است.")
        observed=body.observed_at
        if observed.tzinfo is None or observed>now()+timedelta(minutes=5):raise HTTPException(422,"زمان مشاهده باید دارای منطقه زمانی و معتبر باشد.")
        token_hash=digest(auth[7:])
        payload_hash=digest(json.dumps(body.model_dump(mode="json"),sort_keys=True,ensure_ascii=False,separators=(",",":")))
        with access.transaction(write=True) as conn:
            s=one(conn,"SELECT * FROM nexora_core.catalog_sources WHERE token_hash=%s AND active",(token_hash,))
            if not s or not hmac.compare_digest(token_hash,s["token_hash"]):raise HTTPException(401,"اعتبار منبع نامعتبر است.")
            org=s["org"];code=s["code"];kind=s["kind"]
            previous=one(conn,"SELECT payload_hash,result FROM nexora_core.catalog_receipts WHERE org=%s AND source_code=%s AND event_id=%s",(org,code,body.event_id))
            if previous:
                if previous["payload_hash"]!=payload_hash:raise HTTPException(409,"شناسه پیام تکراری با محتوای متفاوت.")
                return {**previous["result"],"duplicate":True}
            if body.mapping_version!=s["version"]:raise HTTPException(409,"نسخه نگاشت تغییر کرده است.")
            if set(body.data)-s["mapping"].keys():raise HTTPException(422,"پیام دارای فیلد خارج از نگاشت مجاز است.")
            mapped={s["mapping"][k]:v for k,v in body.data.items()}
            if any(v is None for v in mapped.values()):raise HTTPException(422,"مقدار تهی سیستمی پذیرفته نمی‌شود؛ فیلد ناموجود را ارسال نکنید.")
            row=one(conn,"SELECT object_id FROM nexora_core.catalog_external_ids WHERE org=%s AND source_code=%s AND external_id=%s",(org,code,body.external_id))
            creating=row is None
            if creating:
                version,defs=schema(conn,org,kind)
                for d in defs:
                    if d["required"] and mapped.get(d["key"]) is None:raise HTTPException(422,"فیلد الزامی در پیام اولیه موجود نیست: "+d["label"])
                obj=add_object(conn,org,kind,version,"source:"+code)
                conn.execute("INSERT INTO nexora_core.catalog_external_ids VALUES (%s,%s,%s,%s)",(org,code,body.external_id,obj["id"]))
            else:
                obj=get_object(conn,org,row["object_id"]);defs=definitions(conn,org,obj)
            defs={d["key"]:d for d in defs}
            count=0;ignored=0
            for key,value in mapped.items():
                d=defs.get(key)
                if not d or d["mode"] not in ("api","hybrid"):raise HTTPException(422,"فیلد در نسخه رکورد یا مسیر سیستمی مجاز نیست.")
                val=validate_value(conn,org,d,value)
                state=store_value(conn,org,obj["id"],key,val,"api",code,"source:"+code,observed,s["priority"],"پیام نسخه‌دار منبع")
                if state=="updated":count+=1
                else:ignored+=1
            if not creating and count:bump(conn,org,obj["id"])
            result={"id":obj["id"],"created":creating,"updated_fields":count,"ignored_fields":ignored,"duplicate":False}
            conn.execute("INSERT INTO nexora_core.catalog_receipts(org,source_code,event_id,payload_hash,object_id,result) VALUES (%s,%s,%s,%s,%s,%s)",(org,code,body.event_id,payload_hash,obj["id"],Jsonb(result)))
            conn.execute("UPDATE nexora_core.catalog_sources SET last_received=now() WHERE org=%s AND code=%s",(org,code))
            return result

    @r.post("/catalog/sample",status_code=201)
    def sample(body:Reason,request:Request):
        with access.session(request) as (conn,p):
            if any(not all(scope(p,k,op) for op in ("create","write","read")) for k in BASE):
                raise HTTPException(403,"برای نمونه، مجوز ایجاد، مطالعه و ثبت هر دو نوع لازم است.")
            if conn.execute("SELECT 1 FROM nexora_core.catalog_objects WHERE org=%s LIMIT 1",(p.org,)).fetchone():raise HTTPException(409,"نمونه فقط در کاتالوگ خالی قابل ایجاد است.")
            # Explicit, organization-local demonstration. No implicit live source.
            records=[
              ("service","SVC-001",{"name":"پرتال سازمانی نمونه","status":"active","criticality":"high","description":"سرویس فرضی آزمایش کاتالوگ","business_domain":"خدمات سازمانی","rto_min":60,"service_version":"1.0"}),
              ("service","SVC-002",{"name":"سرویس هویت نمونه","status":"active","criticality":"high","auth_method":"دایرکتوری داخلی نمونه"}),
              ("asset","AST-001",{"name":"demo-web-01.example.invalid","status":"active","category":"linux_server","hostname":"demo-web-01","ip":"192.0.2.10","cpu_cores":4,"ram_gb":8,"os":"Linux (نمونه)","zone":"ناحیه وب"}),
              ("asset","AST-002",{"name":"demo-id-01.example.invalid","status":"active","category":"application","ip":"192.0.2.20","hostname":"demo-id-01"}),
              ("asset","AST-003",{"name":"demo-db-01.example.invalid","status":"inactive","category":"database","hostname":"demo-db-01","ip":"192.0.2.30"})]
            for k in BASE:
                conn.execute("""INSERT INTO nexora_core.catalog_sources(org,code,name,kind,active,priority,freshness_seconds,mapping,token_hash,last_received)
                  VALUES (%s,%s,%s,%s,false,100,86400,'{}'::jsonb,%s,now())""",(p.org,"sample_"+k,"منبع سیستمی ساختگی",k,digest(secrets.token_urlsafe(32))))
            for k,id,fields in records:
                version,fields_def=schema(conn,p.org,k)
                obj=add_object(conn,p.org,k,version,p.actor,id)
                defs={d["key"]:d for d in fields_def}
                for key,val in fields.items():
                    d=defs[key];mode=d["mode"]
                    if not can_read(p,obj,key) or not scope(p,k,"write",id,key):raise HTTPException(403,"سیاست دسترسی مانع ساخت نمونه است.")
                    origin="manual" if mode=="manual" else "api"
                    store_value(conn,p.org,id,key,validate_value(conn,p.org,d,val),origin,"manual" if origin=="manual" else "sample_"+k,p.actor,now(),1001 if origin=="manual" else 100,body.reason)
                # Retain prior owner edits if the user tested the legacy demo.
                old=one(conn,"SELECT owner_role FROM nexora_core.record_owners WHERE org=%s AND resource=%s",(p.org,id))
                if old and can_write(p,obj,defs["owner_role"]):
                    store_value(conn,p.org,id,"owner_role",old["owner_role"],"manual","manual",p.actor,now(),1001,"انتقال مقدار نمونه پیشین")
            for a,b,t in (("SVC-001","SVC-002","depends_on"),("SVC-001","AST-001","runs_on"),("SVC-002","AST-002","runs_on"),("SVC-001","AST-003","runs_on"),("AST-001","AST-003","data_flow")):
                for x in (a,b):
                    k="service" if x.startswith("SVC") else "asset"
                    if not scope(p,k,"write",x,"relations") or not scope(p,k,"read",x,"relations"):raise HTTPException(403,"سیاست رابطه مانع نمونه است.")
                conn.execute("INSERT INTO nexora_core.catalog_relations(org,from_id,to_id,kind,note,actor) VALUES (%s,%s,%s,%s,%s,%s)",(p.org,a,b,t,"ارتباط ساختگی تعریف‌شده، نه ترافیک مشاهده‌شده",p.actor))
            return {"created":len(records)}
    return r
