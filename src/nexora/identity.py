"""Local developer-only API for organizational structure and effective membership."""
from contextlib import contextmanager
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
import psycopg

from . import db
from .directory import Change, Group, Unit, User, sample, save, snapshot, verify_revision
from .modules import catalogue


def identity_router(settings, key):
    def authorize(authorization: str = Header(default="")):
        if not key or not settings.db_enabled:
            raise HTTPException(403, "مدیریت هویت محلی فعال نیست.")
        if not secrets.compare_digest(authorization.encode(), f"Bearer {key}".encode()):
            raise HTTPException(401, "کلید مدیریت معتبر نیست. کلید اجرای فعلی را وارد کنید.")

    router = APIRouter(prefix="/api/v1/identity", dependencies=[Depends(authorize)])
    enabled = {m["id"] for m in catalogue(settings.profile) if m["enabled"]}

    @contextmanager
    def transaction(write=False):
        try:
            with db.connect(settings) as conn:
                # Take the lock before reading the revision. All directory updates are atomic.
                if write:
                    conn.execute("SELECT pg_advisory_xact_lock(734191, 2)")
                else:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
                if db.schema_state(conn)[0] != "ready":
                    raise HTTPException(503, "ساختار پایگاه داده را بررسی و مهاجرت را اجرا کنید.")
                yield conn
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409, "نام کاربری، گروه، سازمان یا واحد هم‌سطح تکراری است.") from None
        except psycopg.errors.ForeignKeyViolation:
            raise HTTPException(422, "واحد، نقش یا گروه انتخابی در سامانه وجود ندارد.") from None
        except psycopg.Error:
            raise HTTPException(503, "پایگاه داده در دسترس نیست یا تراکنش انجام نشد.") from None

    def write(change, target=None):
        with transaction(write=True) as conn:
            verify_revision(conn, change.revision)
            result = sample(conn, change) if type(change) is Change else save(conn, change, target)
            return dict(saved_id=result, **snapshot(conn, enabled))

    @router.get("")
    def read_directory():
        with transaction() as conn:
            return snapshot(conn, enabled)

    @router.get("/users/{uid}/effective")
    def read_effective(uid: int):
        with transaction() as conn:
            data = snapshot(conn, enabled)
            for user in data["users"]:
                if user["id"] == uid:
                    return dict(user_id=uid, revision=data["revision"], **user["effective"])
            raise HTTPException(404, "کاربر پیدا نشد.")

    @router.post("/sample", status_code=201)
    def create_sample(change: Change):
        return write(change)

    @router.post("/units", status_code=201)
    def create_unit(change: Unit):
        return write(change)

    @router.put("/units/{target}")
    def edit_unit(target: int, change: Unit):
        return write(change, target)

    @router.post("/groups", status_code=201)
    def create_group(change: Group):
        return write(change)

    @router.put("/groups/{target}")
    def edit_group(target: int, change: Group):
        return write(change, target)

    @router.post("/users", status_code=201)
    def create_user(change: User):
        return write(change)

    @router.put("/users/{target}")
    def edit_user(target: int, change: User):
        return write(change, target)

    return router
