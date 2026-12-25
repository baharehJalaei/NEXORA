"""Authenticated, organization-scoped administration. Bootstrap uses a temporary CLI key."""
from typing import Literal
from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, SecretStr
from psycopg.types.json import Jsonb
from psycopg.rows import dict_row
from . import directory_login
from .auth import event, hash_password
from .directory import (Change, Group, Unit, User, Position, Policy, Role, Organization, Id,
                        sample, save, snapshot, verify_revision, enforce_capacity, directory, by_id,
                        calculate, allowed, validate_scope)


class Account(Change):
    method: Literal["local","ldap","disabled"]
    password: SecretStr | None = Field(default=None,min_length=12,max_length=128)


class Limit(Change):
    capacity: int | None = Field(gt=0,le=100000)


class AccessRequest(Change):
    group_id: Id


class Decision(Change):
    approve: bool


def identity_router(access):
    router = APIRouter(prefix="/api/v1/identity")

    def get_snapshot(conn,p):
        d=snapshot(conn,access.enabled,p.org)
        d["organizations"]=[dict(id=r[0],code=r[1],name=r[2]) for r in conn.execute(
            "SELECT id,code,name FROM nexora_core.organizations WHERE %s OR id=%s ORDER BY id",
            (p.uid is None,p.org)).fetchall()]
        d["bootstrap"]=p.uid is None
        d["ldap"]=directory_login.status(p.code)
        return d

    def audit(conn,p,kind,target,reason,before,after):
        conn.execute("""INSERT INTO nexora_core.identity_events(org,actor,kind,target,reason,previous,current_value)
          VALUES (%s,%s,%s,%s,%s,%s,%s)""",(p.org,p.actor,kind,target,reason,Jsonb(before) if before else None,Jsonb(after)))

    def write(request, change, target=None):
        with access.session(request,admin=True) as (conn,p):
            verify_revision(conn,change.revision,p.org)
            result=sample(conn,change,p.org,p.actor) if type(change) is Change else save(conn,change,target,p.org,p.actor)
            enforce_capacity(conn,p.org,access.enabled)
            return dict(saved_id=result,**get_snapshot(conn,p))

    @router.get("")
    def read(request:Request):
        with access.session(request,admin=True) as (conn,p):
            return get_snapshot(conn,p)

    @router.post("/organizations", status_code=201)
    def create_org(request:Request, change:Organization):
        with access.session(request,admin=True) as (conn,p):
            if p.uid is not None:
                raise HTTPException(403,"ایجاد سازمان فقط با کلید مدیریت نصب امکان‌پذیر است.")
            verify_revision(conn,change.revision,p.org)
            oid=conn.execute("INSERT INTO nexora_core.organizations(code,name) VALUES (%s,%s) RETURNING id",
                              (change.code,change.name)).fetchone()[0]
            from .auth import Principal
            np=Principal(oid,change.code,p.actor)
            from .catalog_schema import publish_v6_templates
            publish_v6_templates(conn,oid)
            result=save(conn,Unit(name=change.name,parent=None,revision=0,reason=change.reason),org=oid,actor=p.actor)
            audit(conn,np,"organizations",oid,change.reason,None,{"name":change.name,"code":change.code})
            return dict(saved_id=result,**get_snapshot(conn,np))

    @router.get("/audit")
    def read_audit(request:Request):
        with access.session(request) as (conn,p):
            if not (p.admin or allowed(p.access,"core.audit.read")):
                raise HTTPException(403,"مجوز مطالعه ممیزی ندارید.")
            d=snapshot(conn,access.enabled,p.org)
            return {"organization":d["organization"],"events":d["events"],"logins":d["logins"]}

    @router.get("/chart")
    def read_chart(request:Request):
        with access.session(request) as (conn,p):
            if not (p.admin or allowed(p.access,"core.identity.read")):
                raise HTTPException(403,"مجوز مطالعه چارت ندارید.")
            d=directory(conn,p.org)
            return {"units":d["units"],"positions":[{k:v for k,v in pos.items() if k!="groups"} for pos in d["positions"]],
                    "users":[{"id":u["id"],"name":u["name"],"active":u["active"]} for u in d["users"]]}

    @router.get("/users/{uid}/effective")
    def read_effective(request:Request,uid:int,permission:str|None=None,resource:str="*",field:str="*"):
        with access.session(request,admin=True) as (conn,p):
            d=get_snapshot(conn,p)
            for u in d["users"]:
                if u["id"]==uid:
                    result=dict(user_id=uid,revision=d["revision"],**u["effective"])
                    if permission is not None:
                        if permission not in ("core.identity.manage","core.identity.read"):
                            validate_scope(permission,resource,field,conn,p.org)
                        elif resource!="*" or field!="*":
                            raise HTTPException(422,"دامنه این مجوز سازمان است.")
                        result["decision"]=allowed(u["effective"],permission,resource,field)
                    return result
            raise HTTPException(404,"کاربر پیدا نشد.")

    @router.post("/sample",status_code=201)
    def create_sample(request:Request,change:Change):
        return write(request,change)

    @router.post("/users/{uid}/account")
    def account(request:Request,uid:int,change:Account):
        with access.session(request,admin=True) as (conn,p):
            verify_revision(conn,change.revision,p.org)
            u=by_id(directory(conn,p.org)["users"]).get(uid)
            if not u:
                raise HTTPException(404,"کاربر پیدا نشد.")
            if change.method=="local" and not change.password or change.method!="local" and change.password:
                raise HTTPException(422,"گذرواژه اولیه فقط برای حساب محلی لازم است.")
            digest=hash_password(change.password.get_secret_value()) if change.password else None
            conn.execute("""INSERT INTO nexora_core.credentials(person,digest,method,must_change) VALUES (%s,%s,%s,%s)
               ON CONFLICT(person) DO UPDATE SET digest=EXCLUDED.digest,method=EXCLUDED.method,
               must_change=EXCLUDED.must_change,updated=now()""",(uid,digest,change.method,change.method=="local"))
            conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE person=%s AND revoked IS NULL",(uid,))
            audit(conn,p,"accounts",uid,change.reason,{"name":u["name"],"method":u["method"]},
                  {"name":u["name"],"method":change.method,"reset":True})
            return get_snapshot(conn,p)

    @router.post("/roles/{rid}/capacity")
    def capacity(request:Request,rid:int,change:Limit):
        with access.session(request,admin=True) as (conn,p):
            verify_revision(conn,change.revision,p.org)
            r=by_id(directory(conn,p.org)["roles"]).get(rid)
            if not r:
                raise HTTPException(404,"نقش پیدا نشد.")
            old=conn.execute("SELECT capacity FROM nexora_core.role_limits WHERE org=%s AND role_id=%s",(p.org,rid)).fetchone()
            if change.capacity is None:
                conn.execute("DELETE FROM nexora_core.role_limits WHERE org=%s AND role_id=%s",(p.org,rid))
            else:
                conn.execute("""INSERT INTO nexora_core.role_limits VALUES (%s,%s,%s)
                   ON CONFLICT(org,role_id) DO UPDATE SET capacity=EXCLUDED.capacity""",(p.org,rid,change.capacity))
            enforce_capacity(conn,p.org,access.enabled)
            audit(conn,p,"role_capacity",rid,change.reason,{"name":r["name"],"capacity":old[0] if old else None},
                  {"name":r["name"],"capacity":change.capacity})
            return get_snapshot(conn,p)

    @router.post("/sessions/{sid}/revoke")
    def revoke(request:Request,sid:int,change:Change):
        with access.session(request,admin=True) as (conn,p):
            verify_revision(conn,change.revision,p.org)
            row=conn.execute("""UPDATE nexora_core.sessions s SET revoked=now() FROM nexora_core.people u
                WHERE s.person=u.id AND u.org=%s AND s.id=%s AND revoked IS NULL RETURNING u.username""",(p.org,sid)).fetchone()
            if not row:
                raise HTTPException(404,"نشست فعال پیدا نشد.")
            audit(conn,p,"sessions",sid,change.reason,None,{"name":row[0],"revoked":True})
            return get_snapshot(conn,p)

    @router.get("/my-requests")
    def my_requests(request:Request):
        with access.session(request) as (conn,p):
            with conn.cursor(row_factory=dict_row) as cur:
                groups=cur.execute("SELECT id,name FROM nexora_core.access_groups WHERE org=%s AND active ORDER BY name",(p.org,)).fetchall()
                items=cur.execute("""SELECT r.id,g.name,r.state,r.reason,r.decision_reason,r.created FROM nexora_core.access_requests r
                  JOIN nexora_core.access_groups g ON r.group_id=g.id WHERE r.org=%s AND r.person=%s ORDER BY r.id DESC""",(p.org,p.uid)).fetchall()
            return dict(groups=groups,items=items)

    @router.post("/my-requests",status_code=201)
    def request_access(request:Request,change:AccessRequest):
        with access.session(request) as (conn,p):
            data=directory(conn,p.org)
            g=by_id(data["groups"]).get(change.group_id)
            if not g or not g["active"]:
                raise HTTPException(422,"گروه فعال پیدا نشد.")
            if change.group_id in p.access["groups"]:
                raise HTTPException(409,"این مجوز یا عضویت را از قبل دارید.")
            oid=conn.execute("INSERT INTO nexora_core.access_requests(org,person,group_id,reason) VALUES (%s,%s,%s,%s) RETURNING id",
                             (p.org,p.uid,g["id"],change.reason)).fetchone()[0]
            audit(conn,p,"requests",oid,change.reason,None,{"name":g["name"],"person":p.uid,"state":"pending"})
            return {"id":oid}

    @router.post("/requests/{rid}/decision")
    def decide(request:Request,rid:int,change:Decision):
        with access.session(request,admin=True) as (conn,p):
            verify_revision(conn,change.revision,p.org)
            row=conn.execute("SELECT person,group_id,state FROM nexora_core.access_requests WHERE org=%s AND id=%s",(p.org,rid)).fetchone()
            if not row or row[2]!="pending":
                raise HTTPException(409,"درخواست در انتظار بررسی پیدا نشد.")
            if p.uid is None or row[0]==p.uid:
                raise HTTPException(403,"تصمیم فقط با حساب مدیر سازمان و برای درخواست فرد دیگر مجاز است.")
            if change.approve:
                g=by_id(directory(conn,p.org)["groups"]).get(row[1])
                if not g or not g["active"]:
                    raise HTTPException(409,"گروه مقصد فعال نیست.")
                conn.execute("INSERT INTO nexora_core.memberships(person,group_id,org) VALUES (%s,%s,%s) ON CONFLICT DO NOTHING",(row[0],row[1],p.org))
                enforce_capacity(conn,p.org,access.enabled)
            state="approved" if change.approve else "rejected"
            conn.execute("UPDATE nexora_core.access_requests SET state=%s,reviewer=%s,decision_reason=%s,decided=now() WHERE id=%s",
                         (state,p.actor,change.reason,rid))
            audit(conn,p,"requests",rid,change.reason,{"state":"pending"},
                  {"name":str(rid),"state":state,"person":row[0],"group":row[1]})
            return get_snapshot(conn,p)

    def endpoints(kind, model):
        def create(request:Request,change):
            return write(request,change)
        def edit(request:Request,target:int,change):
            return write(request,change,target)
        create.__annotations__["change"]=model
        edit.__annotations__["change"]=model
        router.add_api_route("/"+kind,create,methods=["POST"],status_code=201,name="create_"+kind)
        router.add_api_route("/"+kind+"/{target}",edit,methods=["PUT"],name="edit_"+kind)

    for k,m in (("units",Unit),("groups",Group),("users",User),("positions",Position),("roles",Role),("policies",Policy)):
        endpoints(k,m)
    return router
