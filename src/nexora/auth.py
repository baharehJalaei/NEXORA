"""Local and directory authentication for the development server."""
from collections import defaultdict, deque
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import secrets
from threading import BoundedSemaphore, Lock
import time
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
import psycopg
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from . import db, directory_login
from .directory import allowed, by_id, calculate, directory, enforce_capacity
from .modules import catalogue

COOKIE = "nexora_session"
SLOTS = BoundedSemaphore(2)


def hash_password(password, salt=None):
    if not 12 <= len(password) <= 128 or not password.strip() or "\x00" in password:
        raise HTTPException(422, "گذرواژه باید بین ۱۲ تا ۱۲۸ نویسه باشد.")
    salt = salt or secrets.token_bytes(16)
    with SLOTS:
        derived = hashlib.scrypt(password.encode(), salt=salt, n=131072, r=8, p=1,
                                 dklen=32, maxmem=256*1024*1024)
    return "scrypt1$" + salt.hex() + "$" + derived.hex()


def matches(password, digest):
    if not digest or not digest.startswith("scrypt1$") or not 12 <= len(password) <= 128 or not password.strip() or "\x00" in password:
        return False
    return secrets.compare_digest(hash_password(password, bytes.fromhex(digest.split("$")[1])), digest)


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def event(conn, org, actor, action, subject):
    conn.execute("INSERT INTO nexora_core.auth_events(org,actor,action,subject) VALUES (%s,%s,%s,%s)",
                 (org,actor,action,subject))


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    org: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,39}$")
    username: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,47}$")
    password: SecretStr = Field(min_length=1, max_length=128)
    method: Literal["local","ldap"]


class NewPassword(BaseModel):
    current: SecretStr = Field(min_length=1,max_length=128)
    password: SecretStr = Field(min_length=12,max_length=128)


@dataclass
class Principal:
    org: int
    code: str
    actor: str
    uid: int | None = None
    session: int | None = None
    access: dict | None = None
    name: str = ""
    method: str = ""
    must_change: bool = False

    @property
    def admin(self):
        return self.uid is None or "core.identity.manage" in self.access["permissions"]


class Access:
    def __init__(self, settings, key):
        self.settings, self.key = settings, key
        self.enabled = {m["id"] for m in catalogue(settings.profile) if m["enabled"]}
        self.attempts = defaultdict(deque)
        self.lock = Lock()

    @contextmanager
    def transaction(self, write=False):
        if not self.settings.db_enabled:
            raise HTTPException(403,"ورود سازمانی نیازمند پایگاه داده است.")
        try:
            with db.connect(self.settings) as conn:
                if write:
                    conn.execute("SELECT pg_advisory_xact_lock(734191,2)")
                else:
                    conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
                if db.schema_state(conn)[0] != "ready":
                    raise HTTPException(503,"مهاجرت پایگاه داده لازم است.")
                yield conn
        except psycopg.errors.UniqueViolation:
            raise HTTPException(409,"این نام، شناسه یا درخواست در سازمان تکراری است.") from None
        except psycopg.errors.ForeignKeyViolation:
            raise HTTPException(422,"رکورد انتخاب‌شده در این سازمان وجود ندارد.") from None
        except psycopg.Error:
            raise HTTPException(503,"ارتباط با پایگاه داده یا ثبت تغییر انجام نشد.") from None

    @staticmethod
    def check_request(request):
        if request.method not in ("GET","HEAD"):
            if request.headers.get("x-nexora") != "1":
                raise HTTPException(403,"درخواست نامعتبر است.")
            origin = request.headers.get("origin")
            if origin and origin != str(request.base_url).rstrip("/"):
                raise HTTPException(403,"مبدأ درخواست معتبر نیست.")

    def current(self, conn, request, limited=False):
        token = request.cookies.get(COOKIE,"")
        row = conn.execute("""SELECT p.org,o.code,p.username,p.id,s.id,p.name,c.method,c.must_change,s.directory_groups
            FROM nexora_core.sessions s JOIN nexora_core.people p ON p.id=s.person
            JOIN nexora_core.organizations o ON o.id=p.org JOIN nexora_core.credentials c ON c.person=p.id
            WHERE s.token_hash=%s AND p.active AND c.method!='disabled' AND s.revoked IS NULL
            AND s.created>now()-interval '8 hours' AND s.last_seen>now()-interval '30 minutes'""",
            (token_hash(token),)).fetchone()
        if not row:
            raise HTTPException(401,"نشست معتبر نیست. دوباره وارد شوید.")
        org, code, actor, uid, sid, name, method, must_change, mapped = row
        if must_change and not limited:
            raise HTTPException(403,"ابتدا گذرواژه اولیه را تغییر دهید.")
        data = directory(conn,org)
        if method=="ldap":
            config = directory_login.status(code)
            valid = set(config.get("groups",{}).values()) & set(mapped)
            mapped = [g["id"] for g in data["groups"] if g["id"] in valid and g["active"]]
            if not mapped:
                raise HTTPException(401,"اتصال یا نگاشت دایرکتوری معتبر نیست.")
        access = calculate(data,by_id(data["users"])[uid],self.enabled,mapped)
        conn.execute("UPDATE nexora_core.sessions SET last_seen=now() WHERE id=%s AND last_seen<now()-interval '1 minute'",(sid,))
        return Principal(org, code, actor, uid, sid, access, name, method, must_change)

    @contextmanager
    def session(self, request, admin=False, limited=False):
        auth = request.headers.get("authorization","")
        bootstrap = bool(admin and self.key and secrets.compare_digest(auth.encode(),f"Bearer {self.key}".encode()))
        if admin and auth and not bootstrap:
            raise HTTPException(401 if self.key else 403,"کلید مدیریت معتبر نیست.")
        if not bootstrap:
            if not request.cookies.get(COOKIE):
                raise HTTPException(401 if self.key or not admin else 403,"ابتدا وارد حساب مجاز شوید.")
            self.check_request(request)
        if bootstrap and request.headers.get("origin"):
            self.check_request(request)
        with self.transaction(write=request.method!="GET") as conn:
            scope = request.headers.get("x-organization")
            if bootstrap:
                result = conn.execute("SELECT id,code FROM nexora_core.organizations WHERE code=%s",
                                      (scope or "main",)).fetchone()
                if not result:
                    raise HTTPException(404,"سازمان پیدا نشد.")
                principal = Principal(*result, actor="local-dev")
            else:
                principal = self.current(conn,request,limited)
                if (scope and scope != principal.code) or (admin and not principal.admin):
                    raise HTTPException(403,"به این سازمان یا بخش دسترسی ندارید.")
            yield conn, principal

    def throttle(self, login):
        now = time.monotonic()
        with self.lock:
            for name in list(self.attempts):
                q = self.attempts[name]
                while q and now-q[0] >= 300:
                    q.popleft()
                if not q:
                    del self.attempts[name]
            if len(self.attempts["total"])>=80 or len(self.attempts[login])>=6:
                raise HTTPException(429,"تلاش بیش از حد. چند دقیقه دیگر دوباره امتحان کنید.")
            self.attempts["total"].append(now)
            self.attempts[login].append(now)

    def issue(self,conn,uid,mapped,response,request):
        token = secrets.token_urlsafe(32)
        conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE token_hash=%s AND revoked IS NULL",
                     (token_hash(request.cookies.get(COOKIE,"")),))
        conn.execute("INSERT INTO nexora_core.sessions(person,token_hash,directory_groups) VALUES (%s,%s,%s)",
                     (uid,token_hash(token),mapped))
        response.set_cookie(COOKIE,token,max_age=28800,httponly=True,samesite="strict",secure=request.url.scheme=="https")

    def routes(self):
        router = APIRouter(prefix="/api/v1/auth")

        @router.post("/login")
        def login(body:Login, request:Request, response:Response):
            self.check_request(request)
            username, password = body.username.lower(), body.password.get_secret_value()
            throttle_id = (body.org,username)
            self.throttle(throttle_id)
            ok, mapped, action = False, [], "login_failed"
            with self.transaction(write=True) as conn:
                row=conn.execute("""SELECT o.id,p.id,c.method,c.digest,p.active
                        FROM nexora_core.organizations o LEFT JOIN nexora_core.people p
                        ON p.org=o.id AND p.username=%s LEFT JOIN nexora_core.credentials c
                        ON c.person=p.id WHERE o.code=%s""",(username,body.org)).fetchone()
                if row and row[4] and row[2]==body.method:
                    if body.method=="local":
                        ok=matches(password,row[3])
                    else:
                        try:
                            ids=directory_login.authenticate(body.org,username,password)
                            mapped=[g["id"] for g in directory(conn,row[0])["groups"] if g["active"] and g["id"] in ids]
                            ok=bool(mapped)
                        except Exception:
                            action="directory_error"
                elif body.method=="local":
                    # Equalize the expensive operation for unrecognized local accounts.
                    hash_password("unknown-account-placeholder")
                if row:
                    if ok:
                        # Conflict with any concurrent credential change aborts this login.
                        conn.execute("SELECT person FROM nexora_core.credentials WHERE person=%s FOR UPDATE",(row[1],))
                        # Directory claims are consistent across this person's sessions.
                        if body.method=="ldap":
                            conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE person=%s AND revoked IS NULL",(row[1],))
                        self.issue(conn,row[1],mapped,response,request)
                        enforce_capacity(conn,row[0],self.enabled)
                    event(conn,row[0],username,"login" if ok else action,body.method)
            if not ok:
                raise HTTPException(401,"ورود انجام نشد. سازمان، روش ورود و مشخصات حساب را بررسی کنید.")
            with self.lock:
                self.attempts.pop(throttle_id,None)
            return {"ok":True}

        @router.get("/session")
        def session(request:Request):
            with self.session(request,limited=True) as (conn,p):
                sessions = conn.execute("""SELECT id,created,last_seen FROM nexora_core.sessions
                    WHERE person=%s AND revoked IS NULL AND created>now()-interval '8 hours'
                    AND last_seen>now()-interval '30 minutes' ORDER BY last_seen DESC""",(p.uid,)).fetchall()
                return dict(user=p.uid,name=p.name,org=p.code,username=p.actor,session=p.session,
                            admin=p.admin and not p.must_change, method=p.method,must_change=p.must_change,
                            permissions=[] if p.must_change else p.access["permissions"],
                            sessions=[dict(id=s[0],created=s[1],last_seen=s[2]) for s in sessions])

        @router.post("/logout")
        def logout(request:Request,response:Response):
            self.check_request(request)
            with self.transaction(True) as conn:
                row=conn.execute("""UPDATE nexora_core.sessions s SET revoked=now() FROM nexora_core.people p
                    WHERE s.person=p.id AND token_hash=%s AND revoked IS NULL RETURNING p.org,p.username""",
                    (token_hash(request.cookies.get(COOKIE,"")),)).fetchone()
                if row:
                    event(conn,*row,"logout",row[1])
            response.delete_cookie(COOKIE)
            return {"ok":True}

        @router.post("/revoke-others")
        def revoke_others(request:Request):
            with self.session(request) as (conn,p):
                conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE person=%s AND id<>%s AND revoked IS NULL",(p.uid,p.session))
                event(conn,p.org,p.actor,"revoke_others",p.actor)
            return {"ok":True}

        @router.post("/password")
        def password(body:NewPassword,request:Request,response:Response):
            self.throttle(("password",token_hash(request.cookies.get(COOKIE,""))))
            with self.session(request,limited=True) as (conn,p):
                old,new=body.current.get_secret_value(),body.password.get_secret_value()
                digest=conn.execute("SELECT digest FROM nexora_core.credentials WHERE person=%s",(p.uid,)).fetchone()[0]
                if not matches(old,digest) or old==new:
                    raise HTTPException(422,"رمز فعلی صحیح نیست یا رمز جدید با آن یکسان است.")
                conn.execute("UPDATE nexora_core.credentials SET digest=%s,must_change=false,updated=now() WHERE person=%s",
                             (hash_password(new),p.uid))
                conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE person=%s AND revoked IS NULL",(p.uid,))
                self.issue(conn,p.uid,[],response,request)
                event(conn,p.org,p.actor,"password",p.actor)
            return {"ok":True}
        return router
