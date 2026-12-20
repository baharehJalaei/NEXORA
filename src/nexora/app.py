import json
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import VERSION
from .config import ROOT, Settings
from .db import health
from .identity import identity_router
from .modules import catalogue, workspace, unavailable_selected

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
    app.include_router(identity_router(settings, identity_key))
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "[::1]", "testserver"])
    dist = ROOT / "frontend" / "dist"
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")
    fixture = ROOT / "fixtures" / "mock" / "v1" / "scenario.json"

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
                "auth": "not_implemented", "knowledge": "not_connected"}

    @app.get("/api/v1/readiness")
    def readiness():
        database = health(settings)
        ready = database["status"] == "ready"
        return JSONResponse({"ready": ready, "database": database}, status_code=200 if ready else 503)

    @app.get("/api/v1/modules")
    def modules():
        return {"profile": settings.profile, "modules": catalogue(settings.profile)}

    @app.get("/api/v1/modules/{module_id}")
    def module(module_id: str):
        result = next((m for m in catalogue(settings.profile) if m["id"] == module_id), None)
        if result is None:
            raise HTTPException(404, "Unknown module")
        return result

    @app.get("/api/v1/workspace/{module_id}")
    def module_workspace(module_id: str):
        result = workspace(module_id, settings.profile)
        if result is None:
            raise HTTPException(404, "Module not enabled")
        return result

    def demo_data():
        data = json.loads(fixture.read_text(encoding="utf-8"))
        if data.get("environment") != "synthetic":
            raise HTTPException(503, "Only synthetic fixtures allowed")
        return data

    @app.get("/api/v1/demo")
    def demo():
        data = demo_data()
        records = [r for r in data["records"] if r["type"] in ("asset", "service")]
        return {"environment": "synthetic", "as_of": data["as_of"],
                "records": records, "sources": data["sources"], "relations": data["relations"]}

    @app.get("/api/v1/demo/{object_id}")
    def record(object_id: str):
        data = demo_data()
        result = next((r for r in data["records"] if r["id"] == object_id and r["type"] in ("asset", "service")), None)
        if result is None:
            raise HTTPException(404, "Unknown demo asset/service")
        return {"environment": "synthetic", "record": result,
                "source": next((s for s in data["sources"] if s["id"] == result["source_id"]), None)}

    @app.get("/", include_in_schema=False)
    @app.get("/admin", include_in_schema=False)
    def ui():
        file = dist / "index.html"
        if not file.is_file():
            raise HTTPException(503, "Frontend not built; run npm ci and npm run build in frontend")
        return FileResponse(file, headers={"Cache-Control": "no-store"})

    return app

app = create_app()
