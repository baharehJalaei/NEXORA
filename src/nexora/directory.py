"""Organization-scoped membership, positions and policy evaluation."""
from collections import deque
from typing import Annotated, Literal
import secrets
from psycopg import sql

from fastapi import HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator

Id = Annotated[int, Field(gt=0, le=2147483647)]
Links = Annotated[list[Id], Field(max_length=256)]


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, strict=True)
    revision: int = Field(ge=0)
    reason: str = Field(min_length=3, max_length=240)

    @field_validator("*")
    @classmethod
    def validate_value(cls, value):
        if isinstance(value, list) and len(value) != len(set(value)):
            raise ValueError("Duplicate references")
        if isinstance(value, str) and any(c in value for c in "\r\n\t\x00\u202d\u202e"):
            raise ValueError("Unexpected control character")
        return value


class Named(Change):
    name: str = Field(min_length=2, max_length=100)


class Unit(Named):
    parent: Id | None


class Group(Named):
    active: bool
    parents: Links
    roles: Links


class User(Named):
    username: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,47}$")
    unit: Id
    active: bool
    groups: Links


def check_parents(graph, node, parents):
    """Adding parents is safe only if no parent can reach this node."""
    visit, seen = list(parents), set()
    while visit:
        item = visit.pop()
        if item == node:
            raise HTTPException(409, "این انتخاب در ساختار سلسله‌مراتبی چرخه ایجاد می‌کند.")
        if item not in graph:
            raise HTTPException(422, "گروه یا واحد بالادستی پیدا نشد.")
        if item not in seen:
            seen.add(item)
            visit.extend(graph[item])


def effective(user, groups, roles, enabled):
    """Calculate once on the server. Keep one shortest active path per granting group."""
    if not user["active"]:
        return dict(groups=[], grants=[], permissions=[], blocked=[], inactive=True)
    queue = deque((gid, [gid]) for gid in sorted(user["groups"]))
    visited, blocked, reached, grants, permissions = set(), [], [], {}, set()
    while queue:
        gid, path = queue.popleft()
        if gid in visited:
            continue
        visited.add(gid)
        group = groups[gid]
        if not group["active"]:
            blocked.append(gid)
            continue
        reached.append(gid)
        for rid in group["roles"]:
            role = roles[rid]
            usable = [p for p in role["permissions"] if p.partition(".")[0] in enabled]
            permissions.update(usable)
            grants.setdefault(rid, dict(role=rid, paths=[], enabled=bool(usable)))["paths"].append(path)
        for parent in sorted(group["parents"]):
            if parent not in visited:
                queue.append((parent, path + [parent]))
    return dict(groups=reached, grants=list(grants.values()), permissions=sorted(permissions),
                blocked=blocked, inactive=False)


class Position(Named):
    unit: Id
    parent: Id | None
    active: bool
    mode: Literal["single", "shared", "exclusive"]
    members: Links
    groups: Links
    capacity: int | None = Field(default=None, gt=0, le=100000)


class Role(Named):
    permissions: list[str] = Field(min_length=1, max_length=50)


class Policy(Named):
    group_id: Id
    permission: str
    effect: Literal["allow", "deny"]
    resource: str = "*"
    field: str = "*"
    active: bool


class Organization(Named):
    code: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,39}$")


# Each resource type exposes only fields on the current catalogue. New APIs must opt in.
RESOURCES = {
    "asset": ["AST-001", "AST-002", "AST-003"], "service": ["SVC-001", "SVC-002"]
}
FIELDS = {"asset": ["name", "category", "ip", "status", "service_ids", "owner_role"],
          "service": ["name", "status", "criticality", "owner_role"]}
PERMISSIONS = ["core.asset.read", "core.service.read", "core.asset.edit", "core.service.edit",
               "soc.workspace.read", "hardening.workspace.read", "pentest.workspace.read",
               "grc.workspace.read", "core.audit.read",
               "core.asset.create", "core.service.create", "core.asset.write", "core.service.write",
               "core.process.read","core.process.create","core.process.write","core.risk.read","core.risk.create","core.risk.write", "core.workflow.read", "core.workflow.design", "core.workflow.publish",
               "core.workflow.start", "core.workflow.task", "core.workflow.monitor"]
KINDS = {Unit: "units", Group: "groups", User: "users", Position: "positions", Role: "roles", Policy: "policies"}
TABLES = {"groups": "access_groups", "users": "people"}


def by_id(items):
    return {row["id"]: row for row in items}


def directory(conn, org=1):
    with conn.cursor(row_factory=dict_row) as cur:
        def rows(query):
            return cur.execute(query, (org,)).fetchall()
        units = rows("SELECT id,name,parent FROM nexora_core.units WHERE org=%s ORDER BY id")
        groups = rows("""
            SELECT id,name,active,
                ARRAY(SELECT parent FROM nexora_core.group_edges WHERE child=g.id ORDER BY parent) AS parents,
                ARRAY(SELECT role_id FROM nexora_core.group_roles WHERE group_id=g.id ORDER BY role_id) AS roles
            FROM nexora_core.access_groups g WHERE org=%s ORDER BY id""")
        users = rows("""
            SELECT p.id,name,username,unit,active,coalesce(c.method,'disabled') AS method,
                coalesce(c.must_change,false) AS must_change,
                ARRAY(SELECT group_id FROM nexora_core.memberships WHERE person=p.id ORDER BY group_id) AS groups
            FROM nexora_core.people p LEFT JOIN nexora_core.credentials c ON c.person=p.id
            WHERE p.org=%s ORDER BY p.id""")
        roles = rows("""SELECT id,code,name,permissions, org IS NULL AS builtin
                         FROM nexora_core.roles WHERE org IS NULL OR org=%s ORDER BY id""")
        positions = rows("""
            SELECT id,name,unit,parent,active,mode,capacity,
                ARRAY(SELECT person FROM nexora_core.occupants WHERE position_id=p.id ORDER BY person) AS members,
                ARRAY(SELECT group_id FROM nexora_core.position_groups WHERE position_id=p.id ORDER BY group_id) AS groups
            FROM nexora_core.positions p WHERE org=%s ORDER BY id""")
        policies = rows("""SELECT id,name,group_id,permission,effect,resource,field,active
                            FROM nexora_core.policies WHERE org=%s ORDER BY id""")
    return dict(units=units, groups=groups, users=users, roles=roles, positions=positions, policies=policies)


def allowed(access, code, resource="*", field="*"):
    if access["inactive"] or code.partition(".")[0] not in access["enabled"]:
        return False
    matches = [p for p in access["policies"] if p["permission"] == code
               and p["resource"] in ("*", resource) and p["field"] in ("*", field)]
    if any(p["effect"] == "deny" for p in matches):
        return False
    return bool(matches) or code in access["role_permissions"]


def calculate(data, user, enabled, mapped=()):
    positions = [p for p in data["positions"] if p["active"] and user["id"] in p["members"]]
    groups = set(user["groups"]) | set(mapped)
    for pos in positions:
        groups.update(pos["groups"])
    groups.intersection_update(by_id(data["groups"]))
    result = effective(dict(user, groups=sorted(groups)), by_id(data["groups"]), by_id(data["roles"]), enabled)
    policies = [p for p in data["policies"] if p["active"] and p["group_id"] in result["groups"]]
    result.update(policies=policies, role_permissions=result["permissions"], enabled=sorted(enabled),
                  positions=[p["id"] for p in positions], mapped=sorted(set(mapped) & groups))
    result["permissions"] = sorted(c for c in set(result["role_permissions"]) | set(PERMISSIONS)
                                   if allowed(result, c))
    return result


def snapshot(conn, enabled, org=1):
    data = directory(conn, org)
    mapping = directory_claims(conn, org, data)
    for user in data["users"]:
        user["effective"] = calculate(data, user, enabled,mapping.get(user["id"],[]))
    limits = role_counts(conn, org, data, enabled)
    for r in data["roles"]:
        r.update(limits[r["id"]])
    with conn.cursor(row_factory=dict_row) as cur:
        events = cur.execute("""
            SELECT id,at,actor,kind,target,reason,previous,current_value
            FROM nexora_core.identity_events WHERE org=%s ORDER BY id DESC LIMIT 100""", (org,)).fetchall()
        organization = cur.execute("SELECT id,name,code FROM nexora_core.organizations WHERE id=%s", (org,)).fetchone()
        requests = cur.execute("""SELECT * FROM nexora_core.access_requests WHERE org=%s
                               ORDER BY (state='pending') DESC,id DESC LIMIT 200""", (org,)).fetchall()
        logins = cur.execute("SELECT id,at,actor,action,subject FROM nexora_core.auth_events WHERE org=%s ORDER BY id DESC LIMIT 100", (org,)).fetchall()
        sessions = cur.execute("""SELECT s.id,s.person,s.created,s.last_seen FROM nexora_core.sessions s
                JOIN nexora_core.people p ON s.person=p.id WHERE p.org=%s AND s.revoked IS NULL
                AND s.created>now()-interval '8 hours' AND s.last_seen>now()-interval '30 minutes'
                ORDER BY s.last_seen DESC""", (org,)).fetchall()
    resources,fields,field_labels=catalog_scopes(conn,org)
    return dict(**data, events=events, revision=events[0]["id"] if events else 0,
                enabled=sorted(enabled), organization=organization, requests=requests,
                sessions=sessions, logins=logins, actions=PERMISSIONS, resources=resources, fields=fields,field_labels=field_labels)


def verify_revision(conn, revision, org=1):
    last = conn.execute("SELECT coalesce(max(id), 0) FROM nexora_core.identity_events WHERE org=%s", (org,)).fetchone()[0]
    if last != revision:
        raise HTTPException(409, "اطلاعات در پنجره دیگری تغییر کرده است. فرم را ببندید و به‌روزرسانی کنید.")


def validate_position(pos, data, target):
    check_parents({p["id"]: [p["parent"]] if p["parent"] else [] for p in data["positions"]},
                  target, [pos.parent] if pos.parent else [])
    if set(pos.members) - by_id(data["users"]).keys():
        raise HTTPException(422, "متصدی باید عضو همین سازمان باشد.")
    if pos.mode != "shared" and pos.capacity not in (None,1):
        raise HTTPException(422, "ظرفیت سمت تک‌نفره و یک‌به‌یک باید یک باشد.")
    limit = 1 if pos.mode != "shared" else pos.capacity
    if limit is not None and len(pos.members)>limit:
        raise HTTPException(409,"ظرفیت مجاز سمت تکمیل شده است.")
    if pos.active:
        for other in data["positions"]:
            if (other["id"] != target and other["active"] and set(other["members"]).intersection(pos.members)
                    and "exclusive" in (pos.mode, other["mode"])):
                raise HTTPException(409, "این فرد هم‌زمان در سمت «"+other["name"]+"» حضور دارد. ابتدا انتصاب قبلی را پایان دهید.")


def catalog_scopes(conn,org):
    from .catalog_schema import schema
    resources={k:list(v) for k,v in RESOURCES.items()}
    fields={k:list(v) for k,v in FIELDS.items()}
    labels={}
    for k in resources:
        resources[k]=sorted(set(resources[k]) | {r[0] for r in conn.execute(
            "SELECT id FROM nexora_core.catalog_objects WHERE org=%s AND kind=%s",(org,k))})
        _,defs=schema(conn,org,k)
        fields[k]=list(dict.fromkeys(fields[k]+[d["key"] for d in defs]))
        labels[k]={d["key"]:d["label"] for d in defs}
        special={"process_links":"فرایندهای مرتبط","risk_links":"ریسک‌های مرتبط",**({"governance":"نمای حاکمیتی و قواعد دارایی"} if k=="asset" else {"raci":"ماتریس مسئولیت سرویس"})}
        fields[k]=list(dict.fromkeys(fields[k]+list(special)))
        labels[k].update(special)
    for k,table in (("process","processes"),("risk","catalog_risks")):
        resources[k]=[r[0] for r in conn.execute(f"SELECT id FROM nexora_core.{table} WHERE org=%s ORDER BY id",(org,))]
        fields[k]=[]
        labels[k]={}
    return resources,fields,labels


def validate_scope(code, resource, field, conn=None, org=1):
    if code not in PERMISSIONS:
        raise HTTPException(422, "مجوز معتبر نیست.")
    kind = code.split(".")[1]
    resources,fields,_=catalog_scopes(conn,org) if conn is not None else (RESOURCES,FIELDS,{})
    if code.endswith(".create") and (resource!="*" or field!="*"):
        raise HTTPException(422,"مجوز ایجاد تنها در دامنه نوع رکورد تعریف می‌شود.")
    if resource != "*" and resource not in resources.get(kind, []):
        raise HTTPException(422, "رکورد انتخابی با نوع مجوز سازگار نیست.")
    if field != "*" and (field not in fields.get(kind, []) or code.endswith(".edit") and field != "owner_role"):
        raise HTTPException(422, "این فیلد در دامنه مجوز قرار ندارد.")


def save(conn, change, target=None, org=1, actor="local-dev"):
    data = directory(conn, org)
    kind = KINDS[type(change)]
    previous = by_id(data[kind]).get(target)
    if target is not None and not previous:
        raise HTTPException(404, "رکورد موردنظر پیدا نشد.")
    if not data["units"] and kind != "units":
        raise HTTPException(409, "ابتدا سازمان را ثبت کنید.")
    if isinstance(change, Unit):
        if previous and (previous["parent"] is None) != (change.parent is None):
            raise HTTPException(409, "تبدیل سازمان به واحد یا برعکس مجاز نیست.")
        graph = {u["id"]: [u["parent"]] if u["parent"] else [] for u in data["units"]}
        check_parents(graph, target, [change.parent] if change.parent else [])
        if change.parent is None:
            conn.execute("UPDATE nexora_core.organizations SET name=%s WHERE id=%s", (change.name, org))
    elif isinstance(change, Group):
        check_parents({g["id"]: g["parents"] for g in data["groups"]}, target, change.parents)
        if set(change.roles) - by_id(data["roles"]).keys():
            raise HTTPException(422, "نقش متعلق به این سازمان نیست.")
    elif isinstance(change, Position):
        validate_position(change, data, target)
    elif isinstance(change, Policy):
        validate_scope(change.permission, change.resource, change.field,conn,org)
        if change.group_id not in by_id(data["groups"]):
            raise HTTPException(422,"گروه متعلق به این سازمان نیست.")
    elif isinstance(change, Role):
        if previous and previous["builtin"]:
            raise HTTPException(403, "نقش پایه ثابت است. نقش سازمانی بسازید.")
        if set(change.permissions) - set(PERMISSIONS):
            raise HTTPException(422, "مجوز نامعتبر است.")
        if any(r["id"] != target and r["name"] == change.name for r in data["roles"]):
            raise HTTPException(409, "نام نقش تکراری است.")
    if isinstance(change, (User, Position)) and (change.unit not in by_id(data["units"]) or
            set(change.groups) - by_id(data["groups"]).keys()):
        raise HTTPException(422, "واحد و گروه باید متعلق به همین سازمان باشند.")
    values = change.model_dump(exclude={"revision","reason"})
    if isinstance(change, Position) and change.mode != "shared":
        values["capacity"]=1
    if isinstance(change, User):
        values["username"] = change.username.lower()
    for field in ("parents", "roles", "groups", "members", "permissions"):
        if field in values:
            values[field].sort()
    before = {k: previous[k] for k in values} if previous else None
    if before == values:
        raise HTTPException(409, "تغییری ثبت نشده است.")
    main = {k:v for k,v in values.items() if k not in ("members","parents","roles","groups")}
    table = sql.Identifier("nexora_core", TABLES.get(kind, kind))
    if previous:
        assignments = sql.SQL(",").join(sql.SQL("{}=%s").format(sql.Identifier(k)) for k in main)
        conn.execute(sql.SQL("UPDATE {} SET {} WHERE org=%s AND id=%s").format(table, assignments),
                     (*main.values(), org, target))
    else:
        if isinstance(change, Role):
            main["code"] = "custom_"+secrets.token_hex(8)
        cols = sql.SQL(",").join(map(sql.Identifier, main))
        params = sql.SQL(",").join(sql.Placeholder() for _ in main)
        target = conn.execute(sql.SQL("INSERT INTO {} (org,{}) VALUES (%s,{}) RETURNING id").format(table, cols, params),
                              (org, *main.values())).fetchone()[0]
    if isinstance(change, Group):
        conn.execute("DELETE FROM nexora_core.group_edges WHERE child=%s", (target,))
        conn.execute("DELETE FROM nexora_core.group_roles WHERE group_id=%s", (target,))
        conn.execute("INSERT INTO nexora_core.group_edges(child,parent,org) SELECT %s,unnest(%s::integer[]),%s",
                     (target, change.parents, org))
        conn.execute("INSERT INTO nexora_core.group_roles SELECT %s,unnest(%s::integer[])", (target, change.roles))
    if isinstance(change, User):
        conn.execute("DELETE FROM nexora_core.memberships WHERE person=%s", (target,))
        conn.execute("INSERT INTO nexora_core.memberships(person,group_id,org) SELECT %s,unnest(%s::integer[]),%s",
                     (target, change.groups, org))
        if previous and (not change.active or previous["username"] != values["username"]):
            conn.execute("UPDATE nexora_core.sessions SET revoked=now() WHERE person=%s AND revoked IS NULL", (target,))
            if previous["username"] != values["username"]:
                conn.execute("DELETE FROM nexora_core.credentials WHERE person=%s", (target,))
    if isinstance(change, Position):
        conn.execute("DELETE FROM nexora_core.occupants WHERE position_id=%s", (target,))
        conn.execute("DELETE FROM nexora_core.position_groups WHERE position_id=%s", (target,))
        conn.execute("INSERT INTO nexora_core.occupants SELECT %s,%s,unnest(%s::integer[])", (org,target,change.members))
        conn.execute("INSERT INTO nexora_core.position_groups SELECT %s,%s,unnest(%s::integer[])", (org,target,change.groups))
    conn.execute("""INSERT INTO nexora_core.identity_events(org,actor,kind,target,reason,previous,current_value)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                 (org, actor, kind, target, change.reason, Jsonb(dict(before,id=target)) if before else None,
                  Jsonb(dict(values,id=target))))
    return target


def sample(conn, change, org=1, actor="local-dev"):
    if directory(conn,org)["units"]:
        raise HTTPException(409, "نمونه فقط در محیط خالی قابل ایجاد است.")
    def add(model):
        return save(conn, model, org=org, actor=actor)
    args = change.model_dump()
    root = add(Unit(name="سازمان نمونه", parent=None, **args))
    unit = add(Unit(name="مرکز عملیات امنیت", parent=root, **args))
    role = conn.execute("SELECT id FROM nexora_core.roles WHERE code='soc_analyst'").fetchone()[0]
    parent = add(Group(name="تحلیلگران امنیت", active=True, parents=[], roles=[role], **args))
    child = add(Group(name="شیفت صبح", active=True, parents=[parent], roles=[], **args))
    add(User(name="کاربر آزمایشی دوم", username="demo.second", active=False, groups=[], unit=unit, **args))
    uid = add(User(name="کاربر آزمایشی اول", username="demo.first", active=True, groups=[child], unit=unit, **args))
    lead = add(Position(name="مدیر امنیت", unit=root, parent=None, active=True, mode="exclusive",members=[],groups=[],**args))
    add(Position(name="تحلیلگر شیفت",unit=unit,parent=lead,active=True,mode="shared",members=[uid],groups=[],**args))
    return uid


def directory_claims(conn,org,data):
    from . import directory_login
    code=conn.execute("SELECT code FROM nexora_core.organizations WHERE id=%s",(org,)).fetchone()[0]
    valid=set(directory_login.status(code).get("groups",{}).values())
    valid &= {g["id"] for g in data["groups"] if g["active"]}
    mapping = {}
    for uid, groups in conn.execute("""SELECT DISTINCT ON (s.person) s.person,s.directory_groups
        FROM nexora_core.sessions s JOIN nexora_core.people p ON s.person=p.id
        WHERE p.org=%s AND s.revoked IS NULL AND s.created>now()-interval '8 hours'
        AND s.last_seen>now()-interval '30 minutes' ORDER BY s.person,s.created DESC,s.id DESC""",(org,)):
        mapping[uid]=list(set(groups) & valid)
    return mapping


def role_counts(conn,org,data,enabled):
    mapping=directory_claims(conn,org,data)
    caps=dict(conn.execute("SELECT role_id,capacity FROM nexora_core.role_limits WHERE org=%s",(org,)).fetchall())
    result={role["id"]:dict(capacity=caps.get(role["id"]), used=0) for role in data["roles"]}
    for user in data["users"]:
        access=calculate(data,user,enabled,mapping.get(user["id"],[]))
        for grant in access["grants"]:
            result[grant["role"]]["used"]+=1
    return result


def enforce_capacity(conn,org,enabled):
    data=directory(conn,org)
    counts=role_counts(conn,org,data,enabled)
    for role in data["roles"]:
        entry=counts[role["id"]]
        if entry["capacity"] is not None and entry["used"]>entry["capacity"]:
            raise HTTPException(409,"ظرفیت مجاز نقش «"+role["name"]+"» تکمیل شده است.")
