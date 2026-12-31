import copy
import json
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import VERSION
from .config import ROOT, Settings
from .db import health
from .auth import Access
from .directory import allowed
from .identity import identity_router
from .catalog import router as catalog_router
from .governance import router as governance_router
from .workflow import router as workflow_router
from .modules import catalogue, workspace, unavailable_selected


class OwnerChange(BaseModel):
    model_config=ConfigDict(extra="forbid",str_strip_whitespace=True)
    owner_role:str=Field(min_length=2,max_length=100)
    reason:str=Field(min_length=3,max_length=240)


def create_app(settings: Settings | None = None, *, identity_key: str | None = None):
    settings = settings or Settings.from_env()
    missing = unavailable_selected(settings.profile)
    if missing:
        raise ValueError("Selected module package unavailable: " + ", ".join(missing))
    for row in catalogue(settings.profile):
        if row["id"] != "core" and row["enabled"]:
            if workspace(row["id"], settings.profile) is None:
                raise ValueError("Selected workspace unavailable: " + row["id"])
    app = FastAPI(title="NEXORA Development Core", version=VERSION, docs_url=None, redoc_url=None)
    access=Access(settings,identity_key)
    app.include_router(identity_router(access))
    app.include_router(catalog_router(access))
    app.include_router(governance_router(access))
    app.include_router(workflow_router(access))
    app.include_router(access.routes())
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])
    dist = ROOT / "frontend" / "dist"
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")
    fixture = ROOT / "fixtures" / "mock" / "v1" / "scenario.json"

    @app.exception_handler(RequestValidationError)
    def invalid_request(request,exc):
        return JSONResponse({"detail":"اطلاعات فرم معتبر نیست. نوع، طول و فیلدهای الزامی را بررسی کنید."},status_code=422)

    @app.middleware("http")
    async def local_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    @app.get("/api/v1/health")
    def healthcheck():
        database = health(settings)
        return {"service": "NEXORA", "version": VERSION, "api": "ready",
                "environment": "development", "profile": settings.profile,
                "database": database, "checked_at": datetime.now(timezone.utc).isoformat(),
                "identity_admin": bool(identity_key and settings.db_enabled),
                "auth": "required" if settings.db_enabled else "not_implemented", "knowledge": "not_connected"}

    @app.get("/api/v1/readiness")
    def readiness():
        database = health(settings)
        ready = database["status"] == "ready"
        return JSONResponse({"ready": ready, "database": database}, status_code=200 if ready else 503)

    def can_open(p, module):
        if module=="core":
            return True
        return allowed(p.access,module+".workspace.read")

    @app.get("/api/v1/modules")
    def modules(request:Request):
        rows=catalogue(settings.profile)
        if settings.db_enabled:
            with access.session(request) as (_,p):
                rows=[r for r in rows if can_open(p,r["id"]) or p.admin]
        return {"profile": settings.profile, "modules": rows}

    @app.get("/api/v1/modules/{module_id}")
    def module(module_id: str,request:Request):
        result = next((m for m in catalogue(settings.profile) if m["id"] == module_id), None)
        if result is None:
            raise HTTPException(404, "Unknown module")
        if settings.db_enabled:
            with access.session(request) as (_,p):
                if not p.admin and not can_open(p,module_id):
                    raise HTTPException(403,"مجوز مشاهده ماژول ندارید.")
        return result

    @app.get("/api/v1/workspace/{module_id}")
    def module_workspace(module_id: str,request:Request):
        result = workspace(module_id, settings.profile)
        if result is None:
            raise HTTPException(404, "Module not enabled")
        if settings.db_enabled:
            with access.session(request) as (_,p):
                if not can_open(p,module_id):
                    raise HTTPException(403,"مجوز ورود به میز کار را ندارید.")
        return result

    def demo_data():
        data = json.loads(fixture.read_text(encoding="utf-8"))
        if data.get("environment") != "synthetic":
            raise HTTPException(503, "Only synthetic fixtures allowed")
        return data

    def filter_records(conn,p):
        result=[]
        edits=dict(conn.execute("SELECT resource,owner_role FROM nexora_core.record_owners WHERE org=%s",(p.org,)).fetchall())
        for original in demo_data()["records"]:
            if original["type"] not in ("asset","service"):
                continue
            r=copy.deepcopy(original)
            if r["id"] in edits:
                r["data"]["owner_role"]=edits[r["id"]]
            code=f"core.{r['type']}.read"
            r["data"]={k:v for k,v in r["data"].items() if allowed(p.access,code,r["id"],k)}
            if r["data"]:
                # Avoid leaking other object IDs via relationships or data outside the allowed fields.
                r["can_edit_owner"]= "owner_role" in r["data"] and allowed(p.access,f"core.{r['type']}.edit",r["id"],"owner_role")
                result.append(r)
        visible={r["id"] for r in result}
        for r in result:
            if "service_ids" in r["data"]:
                r["data"]["service_ids"]= [rid for rid in r["data"]["service_ids"] if rid in visible]
        return result

    @app.get("/api/v1/demo")
    def demo(request:Request):
        data=demo_data()
        if settings.db_enabled:
            with access.session(request) as (conn,p):
                records=filter_records(conn,p)
                source_ids={r["source_id"] for r in records}
                return {"environment":"synthetic","as_of":data["as_of"],"records":records,
                        "sources":[s for s in data["sources"] if s["id"] in source_ids],"relations":[]}
        return {"environment": "synthetic", "as_of": data["as_of"],
                "records":[r for r in data["records"] if r["type"] in ("asset","service")],
                "sources": data["sources"], "relations": data["relations"]}

    @app.get("/api/v1/demo/{object_id}")
    def record(object_id: str,request:Request):
        data=demo_data()
        if settings.db_enabled:
            with access.session(request) as (conn,p):
                result=next((r for r in filter_records(conn,p) if r["id"]==object_id),None)
        else:
            result=next((r for r in data["records"] if r["id"]==object_id and r["type"] in ("asset","service")),None)
        if not result:
            raise HTTPException(404,"رکورد قابل مشاهده نیست.")
        return {"environment":"synthetic","record":result,
                "source":next((s for s in data["sources"] if s["id"]==result["source_id"]),None)}

    @app.put("/api/v1/demo/{object_id}/owner")
    def update_owner(object_id:str,change:OwnerChange,request:Request):
        with access.session(request) as (conn,p):
            result=next((r for r in filter_records(conn,p) if r["id"]==object_id),None)
            if not result or not result["can_edit_owner"]:
                raise HTTPException(403,"مجوز تغییر مالک این رکورد را ندارید.")
            conn.execute("""INSERT INTO nexora_core.record_owners(org,resource,owner_role) VALUES (%s,%s,%s)
                ON CONFLICT(org,resource) DO UPDATE SET owner_role=EXCLUDED.owner_role""",(p.org,object_id,change.owner_role))
            from psycopg.types.json import Jsonb
            conn.execute("""INSERT INTO nexora_core.identity_events(org,actor,kind,target,reason,previous,current_value)
                VALUES (%s,%s,'record_owner',0,%s,%s,%s)""",(p.org,p.actor,change.reason,
                Jsonb({"name":object_id,"owner_role":result["data"]["owner_role"]}),Jsonb({"name":object_id,"owner_role":change.owner_role})))
            return {"ok":True}

    @app.get("/", include_in_schema=False)
    @app.get("/admin", include_in_schema=False)
    def ui():
        file = dist / "index.html"
        if not file.is_file():
            raise HTTPException(503, "Frontend not built; run npm ci and npm run build in frontend")
        return FileResponse(file, headers={"Cache-Control": "no-store"})

    return app

app = create_app()
