"""Versioned local workflow engine: deterministic routing, no arbitrary code or privileged actions."""
from typing import Literal
from uuid import uuid4
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from psycopg.types.json import Jsonb
from .catalog import one, many
from .directory import allowed
from .governance import require_obj, record

class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)
class FormField(Strict):
    key: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    label: str = Field(min_length=1,max_length=100)
    type: Literal["text","textarea","number","boolean","select"]
    required: bool = True
    options: list[str] = Field(default_factory=list,max_length=30)
class Node(Strict):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")
    label: str = Field(min_length=1,max_length=100)
    kind: Literal["start","human","approval","condition","validation","end"]
    assignee_type: Literal["group","position"] = "group"
    assignee: int | None = Field(default=None,gt=0)
    sla_minutes: int = Field(default=1440,ge=1,le=525600)
    fields: list[FormField] = Field(default_factory=list,max_length=30)
    field: str = ""
    equals: str | bool | int | float = ""
    outcome: Literal["completed","rejected"] = "completed"
class Edge(Strict):
    source: str
    target: str
    branch: Literal["next","yes","no","approve","reject"]
class Definition(Strict):
    nodes: list[Node] = Field(min_length=1,max_length=40)
    edges: list[Edge] = Field(max_length=80)
class Draft(Strict):
    name: str = Field(min_length=2,max_length=120)
    process_id: str | None = None
    definition: Definition
    revision: int = Field(ge=0)
    reason: str = Field(min_length=3,max_length=500)
class Change(Strict):
    revision: int = Field(ge=1)
    reason: str = Field(min_length=3,max_length=500)
class Review(Change):
    approve: bool
class Anchor(Strict):
    kind: Literal["asset","service","risk"]
    id: str = Field(min_length=1,max_length=80)
class Start(Strict):
    workflow_id: str
    version: int = Field(ge=1)
    title: str = Field(min_length=2,max_length=160)
    context: list[Anchor] = Field(default_factory=list,max_length=20)
    reason: str = Field(min_length=3,max_length=500)
class Decision(Strict):
    action: Literal["complete","approve","reject"]
    values: dict = Field(default_factory=dict,max_length=30)
    reason: str = Field(min_length=3,max_length=500)

def fail(msg,status=422): raise HTTPException(status,msg)
def perm(p,code): return allowed(p.access,"core.workflow."+code)
def require(p,code):
    if not perm(p,code): fail("مجوز گردش کار وجود ندارد.",403)
def identifier(prefix): return prefix+"-"+uuid4().hex[:20]
def context_check(conn,p,context,process_id=None):
    if process_id: record(conn,p,"process",process_id)
    for a in context:
        if a["kind"]=="risk": record(conn,p,"risk",a["id"])
        else: require_obj(conn,p,a["id"],"name",kind=a["kind"])
def context_visible(conn,p,context,process_id):
    try: context_check(conn,p,context,process_id); return True
    except HTTPException: return False

def assignment(conn,p,n):
    table="access_groups" if n.assignee_type=="group" else "positions"
    return n.assignee and one(conn,f"SELECT id FROM nexora_core.{table} WHERE org=%s AND id=%s AND active",(p.org,n.assignee))
def validate(conn,p,definition):
    d=Definition.model_validate(definition); nodes={n.id:n for n in d.nodes}
    if len(nodes)!=len(d.nodes): fail("شناسه گره تکراری است.")
    roots=[n.id for n in d.nodes if n.kind=="start"]
    if len(roots)!=1: fail("دقیقاً یک نقطه شروع لازم است.")
    branches={n.id:{} for n in d.nodes}
    keys={}
    for n in d.nodes:
        if n.kind in ("human","approval"):
            if not assignment(conn,p,n): fail("گروه یا سمت فعال برای "+n.label+" انتخاب کنید.")
        elif n.fields: fail("فرم فقط برای وظیفه انسانی و تأیید مجاز است.")
        for f in n.fields:
            if f.key in keys: fail("شناسه فیلد در فرایند تکراری است.")
            if f.type=="select" and (not f.options or any(not o.strip() or len(o)>150 for o in f.options) or len(set(f.options))!=len(f.options)): fail("گزینه‌های فهرست معتبر نیستند.")
            keys[f.key]=f
    for e in d.edges:
        if e.source not in nodes or e.target not in nodes or e.branch in branches[e.source]: fail("اتصال تکراری یا نامعتبر است.")
        branches[e.source][e.branch]=e.target
    for n in d.nodes:
        need={"end":set(),"approval":{"approve","reject"},"condition":{"yes","no"},"validation":{"yes","no"}}.get(n.kind,{"next"})
        if set(branches[n.id])!=need: fail("خروجی‌های گره "+n.label+" کامل نیست.")
        if n.kind in ("condition","validation") and n.field not in keys: fail("فیلد شرط یا اعتبارسنجی مشخص نیست.")
        if n.kind=="condition":
            f=keys[n.field]
            if not valid_value(f,n.equals): fail("مقدار شرط با نوع فیلد سازگار نیست.")
    seen=set(); visiting=set()
    def visit(node):
        if node in visiting: fail("چرخه در نسخه فعلی مجاز نیست.")
        if node in seen:return
        visiting.add(node)
        for target in branches[node].values(): visit(target)
        visiting.remove(node);seen.add(node)
    visit(roots[0])
    if seen!=set(nodes): fail("همه گره‌ها باید از شروع قابل دسترسی باشند.")
    # Every path reaching a condition must already have collected the tested form field.
    incoming={k:set() for k in nodes}
    for e in d.edges: incoming[e.target].add(e.source)
    after={}; pending=set(nodes)
    while pending:
        for k in list(pending):
            if not incoming[k]<=after.keys():continue
            before=set.intersection(*(after[i] for i in incoming[k])) if incoming[k] else set()
            n=nodes[k]
            if n.kind in ("condition","validation") and n.field not in before: fail("فیلد شرط باید در تمام مسیرهای قبلی تعریف شده باشد.")
            after[k]=before|{f.key for f in n.fields};pending.remove(k)
    return nodes,branches,roots[0]

def valid_value(f,v):
    if f.type in ("text","textarea"): return isinstance(v,str) and 0<len(v.strip())<=4000
    if f.type=="number": return type(v) in (int,float) and -1e12<=v<=1e12
    if f.type=="boolean": return type(v) is bool
    return isinstance(v,str) and v in f.options
def form_values(node,values):
    fields={f.key:f for f in node.fields}
    if set(values)-fields.keys(): fail("فیلد ناشناخته در پاسخ فرم.")
    for f in fields.values():
        if f.key not in values or values[f.key] is None:
            if f.required: fail("فیلد "+f.label+" الزامی است.")
        elif not valid_value(f,values[f.key]): fail("مقدار "+f.label+" نامعتبر است.")
    return {k:v for k,v in values.items() if v is not None}
def version(conn,p,w,v):
    row=one(conn,"SELECT * FROM nexora_core.workflow_versions WHERE org=%s AND workflow_id=%s AND version=%s",(p.org,w,v))
    if not row or not context_visible(conn,p,[],row["process_id"]): fail("نسخه قابل مشاهده نیست.",404)
    return row
def audit(conn,p,w,v,action,detail=None,run=None,node=None):
    conn.execute("INSERT INTO nexora_core.workflow_events(org,workflow_id,version,run_id,node_id,actor,action,detail) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",(p.org,w,v,run,node,p.uid,action,Jsonb(detail or {})))
def advance(conn,p,r,ver,node_id,variables):
    d=Definition.model_validate(ver["definition"]); nodes={n.id:n for n in d.nodes}; edges={(e.source,e.branch):e.target for e in d.edges}
    for _ in range(41):
        n=nodes[node_id]
        state=n.outcome if n.kind=="end" else "running"
        conn.execute("UPDATE nexora_core.workflow_runs SET node_id=%s,state=%s,variables=%s,updated_at=now() WHERE org=%s AND id=%s",(node_id,state,Jsonb(variables),p.org,r["id"]))
        if n.kind=="end":
            audit(conn,p,r["workflow_id"],r["version"],state,{},r["id"],n.id);return
        if n.kind in ("human","approval"):
            t=identifier("TSK")
            conn.execute("INSERT INTO nexora_core.workflow_tasks(org,id,run_id,node_id,kind,assignee_type,assignee,state,due_at) VALUES (%s,%s,%s,%s,%s,%s,%s,'pending',now()+%s*interval '1 minute')",(p.org,t,r["id"],n.id,n.kind,n.assignee_type,n.assignee,n.sla_minutes))
            audit(conn,p,r["workflow_id"],r["version"],"task_created",{"task":t,"assignee":n.assignee,"assignee_type":n.assignee_type},r["id"],n.id);return
        branch="next" if n.kind=="start" else ("yes" if ((n.field in variables and type(variables[n.field]) is type(n.equals) and variables[n.field]==n.equals) if n.kind=="condition" else n.field in variables) else "no")
        # Numeric values are equivalent regardless of int or float representation.
        if n.kind=="condition" and type(variables.get(n.field)) in (int,float) and type(n.equals) in (int,float):
            branch="yes" if variables[n.field]==n.equals else "no"
        audit(conn,p,r["workflow_id"],r["version"],"route",{"branch":branch,"kind":n.kind},r["id"],n.id)
        node_id=edges[(n.id,branch)]
    fail("مسیر از حد اجرای مجاز عبور کرد.",409)
def eligible(p,t,r):
    return perm(p,"task") and t["assignee"] in p.access["groups" if t["assignee_type"]=="group" else "positions"] and (t["kind"]!="approval" or p.uid!=r["started_by"])
def run_row(conn,p,id):
    r=one(conn,"SELECT * FROM nexora_core.workflow_runs WHERE org=%s AND id=%s",(p.org,id))
    if not r:fail("اجرا قابل مشاهده نیست.",404)
    ver=version(conn,p,r["workflow_id"],r["version"])
    context_check(conn,p,r["context"],ver["process_id"])
    ts=many(conn,"SELECT * FROM nexora_core.workflow_tasks WHERE org=%s AND run_id=%s ORDER BY created_at",(p.org,id))
    if not (r["started_by"]==p.uid or perm(p,"monitor") or any(t["handled_by"]==p.uid or t["state"]=="pending" and eligible(p,t,r) for t in ts)):fail("اجرا قابل مشاهده نیست.",404)
    return r,ver,ts
def detail(conn,p,id):
    r,v,tasks=run_row(conn,p,id)
    for t in tasks: t["can_act"]=t["state"]=="pending" and eligible(p,t,r)
    return {**r,"definition":v["definition"],"workflow_name":v["name"],"process_id":v["process_id"],"tasks":tasks,"events":many(conn,"SELECT id,node_id,actor,action,detail,at FROM nexora_core.workflow_events WHERE org=%s AND run_id=%s ORDER BY id",(p.org,id))}
def router(access):
    a=APIRouter(prefix="/api/v1/workflow")
    @a.get("/studio")
    def studio(request:Request):
        with access.session(request) as (c,p):
            if not (perm(p,"design") or perm(p,"publish")):fail("مجوز طراحی یا انتشار لازم است.",403)
            rows=many(c,"SELECT * FROM nexora_core.workflow_versions WHERE org=%s ORDER BY updated_at DESC LIMIT 200",(p.org,))
            return {"items":[r for r in rows if context_visible(c,p,[],r["process_id"])],"groups":many(c,"SELECT id,name FROM nexora_core.access_groups WHERE org=%s AND active ORDER BY name",(p.org,)),"positions":many(c,"SELECT id,name FROM nexora_core.positions WHERE org=%s AND active ORDER BY name",(p.org,)),"processes":[r for r in many(c,"SELECT id,name FROM nexora_core.processes WHERE org=%s AND active ORDER BY name",(p.org,)) if context_visible(c,p,[],r["id"])]}
    @a.post("/draft",status_code=201)
    def create(b:Draft,request:Request):
        with access.session(request) as (c,p):
            require(p,"design");context_check(c,p,[],b.process_id)
            if b.revision!=0:fail("نسخه اولیه نامعتبر است.",409)
            w=identifier("WF")
            c.execute("INSERT INTO nexora_core.workflow_versions(org,workflow_id,version,status,name,process_id,definition,author,reason) VALUES (%s,%s,1,'draft',%s,%s,%s,%s,%s)",(p.org,w,b.name,b.process_id,Jsonb(b.definition.model_dump()),p.uid,b.reason))
            audit(c,p,w,1,"draft_created",{"reason":b.reason});return version(c,p,w,1)
    @a.put("/{w}/{v}/draft")
    def edit(w:str,v:int,b:Draft,request:Request):
        with access.session(request) as (c,p):
            require(p,"design");r=version(c,p,w,v);context_check(c,p,[],b.process_id)
            if r["status"]!="draft" or r["revision"]!=b.revision:fail("نسخه قابل ویرایش نیست یا تغییر کرده است.",409)
            c.execute("UPDATE nexora_core.workflow_versions SET name=%s,process_id=%s,definition=%s,revision=revision+1,author=%s,reason=%s,updated_at=now() WHERE org=%s AND workflow_id=%s AND version=%s",(b.name,b.process_id,Jsonb(b.definition.model_dump()),p.uid,b.reason,p.org,w,v))
            audit(c,p,w,v,"draft_updated",{"reason":b.reason});return version(c,p,w,v)
    @a.post("/{w}/{v}/validate")
    def check(w:str,v:int,request:Request):
        with access.session(request) as (c,p):
            require(p,"design");r=version(c,p,w,v);validate(c,p,r["definition"]);return {"valid":True}
    @a.post("/{w}/{v}/submit")
    def submit(w:str,v:int,b:Change,request:Request):
        with access.session(request) as (c,p):
            require(p,"design");r=version(c,p,w,v)
            if r["status"]!="draft" or r["revision"]!=b.revision:fail("نسخه قابل ارسال نیست.",409)
            validate(c,p,r["definition"])
            c.execute("UPDATE nexora_core.workflow_versions SET status='review',revision=revision+1,author=%s,reason=%s,updated_at=now() WHERE org=%s AND workflow_id=%s AND version=%s",(p.uid,b.reason,p.org,w,v))
            audit(c,p,w,v,"submitted",{"reason":b.reason});return version(c,p,w,v)
    @a.post("/{w}/{v}/review")
    def review(w:str,v:int,b:Review,request:Request):
        with access.session(request) as (c,p):
            require(p,"publish");r=version(c,p,w,v)
            if r["status"]!="review" or r["revision"]!=b.revision:fail("نسخه قابل بررسی نیست.",409)
            if one(c,"SELECT 1 FROM nexora_core.workflow_events WHERE org=%s AND workflow_id=%s AND version=%s AND actor=%s AND action IN ('draft_created','draft_updated','submitted','version_created')",(p.org,w,v,p.uid)):fail("طراح یا ارسال‌کننده نمی‌تواند نسخه خود را منتشر کند.",403)
            if b.approve:validate(c,p,r["definition"])
            status="published" if b.approve else "draft"
            c.execute("UPDATE nexora_core.workflow_versions SET status=%s,revision=revision+1,reviewer=%s,reason=%s,updated_at=now() WHERE org=%s AND workflow_id=%s AND version=%s",(status,p.uid,b.reason,p.org,w,v))
            audit(c,p,w,v,"published" if b.approve else "returned",{"reason":b.reason});return version(c,p,w,v)
    @a.post("/{w}/{v}/revise",status_code=201)
    def revise(w:str,v:int,b:Change,request:Request):
        with access.session(request) as (c,p):
            require(p,"design");r=version(c,p,w,v)
            latest=one(c,"SELECT max(version) AS version FROM nexora_core.workflow_versions WHERE org=%s AND workflow_id=%s",(p.org,w))["version"]
            if r["status"]!="published" or latest!=v or r["revision"]!=b.revision:fail("فقط آخرین نسخه منتشرشده قابل بازنگری است.",409)
            c.execute("INSERT INTO nexora_core.workflow_versions(org,workflow_id,version,status,name,process_id,definition,author,reason) VALUES (%s,%s,%s,'draft',%s,%s,%s,%s,%s)",(p.org,w,v+1,r["name"],r["process_id"],Jsonb(r["definition"]),p.uid,b.reason))
            audit(c,p,w,v+1,"version_created",{"reason":b.reason,"previous":v});return version(c,p,w,v+1)
    @a.get("/studio/{w}/{v}/history")
    def history(w:str,v:int,request:Request):
        with access.session(request) as (c,p):
            if not (perm(p,"design") or perm(p,"publish")):fail("مجوز طراحی یا انتشار لازم است.",403)
            version(c,p,w,v);return {"items":many(c,"SELECT id,actor,action,detail,at FROM nexora_core.workflow_events WHERE org=%s AND workflow_id=%s AND version=%s AND run_id IS NULL ORDER BY id",(p.org,w,v))}
    @a.get("/published")
    def published(request:Request):
        with access.session(request) as (c,p):
            require(p,"read")
            rows=many(c,"SELECT DISTINCT ON (workflow_id) workflow_id,version,name,process_id FROM nexora_core.workflow_versions WHERE org=%s AND status='published' ORDER BY workflow_id,version DESC",(p.org,))
            return {"items":[r for r in rows if context_visible(c,p,[],r["process_id"])]}
    @a.post("/runs",status_code=201)
    def start(b:Start,request:Request):
        with access.session(request) as (c,p):
            require(p,"read");require(p,"start");v=version(c,p,b.workflow_id,b.version)
            latest=one(c,"SELECT max(version) AS v FROM nexora_core.workflow_versions WHERE org=%s AND workflow_id=%s AND status='published'",(p.org,b.workflow_id))["v"]
            if v["status"]!="published" or latest!=b.version:fail("فقط آخرین نسخه منتشرشده قابل اجرا است.",409)
            ctx=[x.model_dump() for x in b.context]
            if len({(x["kind"],x["id"]) for x in ctx})!=len(ctx):fail("ارتباط تکراری است.")
            context_check(c,p,ctx,v["process_id"]);_,_,root=validate(c,p,v["definition"]);id=identifier("RUN")
            c.execute("INSERT INTO nexora_core.workflow_runs(org,id,workflow_id,version,title,started_by,state,node_id,context) VALUES (%s,%s,%s,%s,%s,%s,'running',%s,%s)",(p.org,id,b.workflow_id,b.version,b.title,p.uid,root,Jsonb(ctx)))
            audit(c,p,b.workflow_id,b.version,"started",{"reason":b.reason},id,root)
            advance(c,p,{"id":id,"workflow_id":b.workflow_id,"version":b.version},v,root,{})
            return detail(c,p,id)
    @a.get("/runs")
    def runs(request:Request):
        with access.session(request) as (c,p):
            require(p,"read");items=[]
            # Filter candidates in SQL before checking contextual access.
            rows=many(c,"""SELECT r.id FROM nexora_core.workflow_runs r WHERE r.org=%s AND
                (%s OR r.started_by=%s OR EXISTS(SELECT 1 FROM nexora_core.workflow_tasks t WHERE t.org=r.org AND t.run_id=r.id AND
                (t.handled_by=%s OR (t.state='pending' AND %s AND ((t.assignee_type='group' AND t.assignee=ANY(%s::int[])) OR (t.assignee_type='position' AND t.assignee=ANY(%s::int[]))) AND (t.kind!='approval' OR r.started_by<>%s)))))
                ORDER BY r.updated_at DESC LIMIT 200""",(p.org,perm(p,"monitor"),p.uid,p.uid,perm(p,"task"),p.access["groups"],p.access["positions"],p.uid))
            for row in rows:
                try:r,v,ts=run_row(c,p,row["id"])
                except HTTPException:continue
                items.append({k:r[k] for k in ("id","title","workflow_id","version","state","node_id","updated_at")} | {"workflow_name":v["name"],"tasks":[{**t,"can_act":True} for t in ts if t["state"]=="pending" and eligible(p,t,r)]})
            return {"items":items}
    @a.get("/runs/{id}")
    def get_run(id:str,request:Request):
        with access.session(request) as (c,p): require(p,"read");return detail(c,p,id)
    @a.post("/tasks/{id}/decision")
    def decision(id:str,b:Decision,request:Request):
        with access.session(request) as (c,p):
            require(p,"read");require(p,"task")
            t=one(c,"SELECT * FROM nexora_core.workflow_tasks WHERE org=%s AND id=%s",(p.org,id))
            if not t:fail("وظیفه قابل مشاهده نیست.",404)
            r,v,_=run_row(c,p,t["run_id"])
            if t["state"]!="pending":fail("وظیفه قبلاً پاسخ داده شده است.",409)
            if not eligible(p,t,r):fail("اجازه تصمیم‌گیری برای این وظیفه وجود ندارد.",403)
            if b.action not in (("complete",) if t["kind"]=="human" else ("approve","reject")):fail("عملیات با نوع وظیفه سازگار نیست.")
            if t["kind"]=="approval" and one(c,"SELECT 1 FROM nexora_core.workflow_tasks WHERE org=%s AND run_id=%s AND kind='human' AND handled_by=%s",(p.org,r["id"],p.uid)):fail("انجام‌دهنده وظیفه انسانی نمی‌تواند همین اجرا را تأیید کند.",403)
            d=Definition.model_validate(v["definition"]);n=next(x for x in d.nodes if x.id==t["node_id"]);values=form_values(n,b.values)
            c.execute("UPDATE nexora_core.workflow_tasks SET state=%s,handled_by=%s,handled_at=now(),reason=%s,response=%s WHERE org=%s AND id=%s",(b.action,p.uid,b.reason,Jsonb(values),p.org,id))
            audit(c,p,r["workflow_id"],r["version"],b.action,{"reason":b.reason,"task":id},r["id"],n.id)
            target=next(e.target for e in d.edges if e.source==n.id and e.branch==("next" if b.action=="complete" else b.action))
            advance(c,p,r,v,target,r["variables"]|values)
            return detail(c,p,r["id"])
    return a
