"""One customer's organization and group graph. This is not a login provider."""
from collections import deque
from typing import Annotated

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


def directory(conn):
    with conn.cursor(row_factory=dict_row) as cur:
        units = cur.execute("SELECT id,name,parent FROM nexora_core.units ORDER BY id").fetchall()
        groups = cur.execute("""
            SELECT id,name,active,
                ARRAY(SELECT parent FROM nexora_core.group_edges WHERE child=g.id ORDER BY parent) AS parents,
                ARRAY(SELECT role_id FROM nexora_core.group_roles WHERE group_id=g.id ORDER BY role_id) AS roles
            FROM nexora_core.access_groups g ORDER BY id""").fetchall()
        users = cur.execute("""
            SELECT id,name,username,unit,active,
                ARRAY(SELECT group_id FROM nexora_core.memberships WHERE person=p.id ORDER BY group_id) AS groups
            FROM nexora_core.people p ORDER BY id""").fetchall()
        roles = cur.execute("SELECT id,code,name,permissions FROM nexora_core.roles ORDER BY id").fetchall()
    return dict(units=units, groups=groups, users=users, roles=roles)


def by_id(items):
    return {row["id"]: row for row in items}


def snapshot(conn, enabled):
    data = directory(conn)
    groups, roles = by_id(data["groups"]), by_id(data["roles"])
    for user in data["users"]:
        user["effective"] = effective(user, groups, roles, enabled)
    with conn.cursor(row_factory=dict_row) as cur:
        events = cur.execute("""
            SELECT id,at,actor,kind,target,reason,previous,current_value
            FROM nexora_core.identity_events ORDER BY id DESC LIMIT 100""").fetchall()
    return dict(**data, events=events, revision=events[0]["id"] if events else 0,
                enabled=sorted(enabled))


def verify_revision(conn, revision):
    last = conn.execute("SELECT coalesce(max(id), 0) FROM nexora_core.identity_events").fetchone()[0]
    if last != revision:
        raise HTTPException(409, "اطلاعات در پنجره دیگری تغییر کرده است. فرم را ببندید و به‌روزرسانی کنید.")


def save(conn, change, target=None):
    data = directory(conn)
    kind = {Unit: "units", Group: "groups", User: "users"}[type(change)]
    previous = by_id(data[kind]).get(target)
    if target is not None and not previous:
        raise HTTPException(404, "رکورد موردنظر پیدا نشد.")
    if isinstance(change, Unit):
        if previous and (previous["parent"] is None) != (change.parent is None):
            raise HTTPException(409, "تبدیل سازمان به واحد یا برعکس مجاز نیست.")
        graph = {u["id"]: [u["parent"]] if u["parent"] else [] for u in data["units"]}
        check_parents(graph, target, [change.parent] if change.parent else [])
        args = (change.name, change.parent)
        if previous:
            conn.execute("UPDATE nexora_core.units SET name=%s,parent=%s WHERE id=%s", (*args, target))
        else:
            target = conn.execute("INSERT INTO nexora_core.units(name,parent) VALUES (%s,%s) RETURNING id",
                                  args).fetchone()[0]
    elif isinstance(change, Group):
        if not data["units"]:
            raise HTTPException(409, "ابتدا سازمان را ثبت کنید.")
        check_parents({g["id"]: g["parents"] for g in data["groups"]}, target, change.parents)
        args = (change.name, change.active)
        if previous:
            conn.execute("UPDATE nexora_core.access_groups SET name=%s,active=%s WHERE id=%s", (*args, target))
            conn.execute("DELETE FROM nexora_core.group_edges WHERE child=%s", (target,))
            conn.execute("DELETE FROM nexora_core.group_roles WHERE group_id=%s", (target,))
        else:
            target = conn.execute("INSERT INTO nexora_core.access_groups(name,active) VALUES (%s,%s) RETURNING id",
                                  args).fetchone()[0]
        conn.execute("INSERT INTO nexora_core.group_edges SELECT %s,unnest(%s::integer[])",
                     (target, change.parents))
        conn.execute("INSERT INTO nexora_core.group_roles SELECT %s,unnest(%s::integer[])",
                     (target, change.roles))
    else:
        args = (change.name, change.username.lower(), change.unit, change.active)
        if previous:
            conn.execute("""UPDATE nexora_core.people SET name=%s,username=%s,unit=%s,active=%s
                            WHERE id=%s""", (*args, target))
            conn.execute("DELETE FROM nexora_core.memberships WHERE person=%s", (target,))
        else:
            target = conn.execute("""INSERT INTO nexora_core.people(name,username,unit,active)
                                     VALUES (%s,%s,%s,%s) RETURNING id""", args).fetchone()[0]
        conn.execute("INSERT INTO nexora_core.memberships SELECT %s,unnest(%s::integer[])",
                     (target, change.groups))
    current = change.model_dump(exclude={"revision", "reason"})
    current["id"] = target
    if isinstance(change, User):
        current["username"] = change.username.lower()
    for field in ("parents", "roles", "groups"):
        if field in current:
            current[field].sort()
    if previous == current:
        raise HTTPException(409, "تغییری ثبت نشده است. ابتدا یک مقدار را تغییر دهید.")
    conn.execute("""INSERT INTO nexora_core.identity_events(actor,kind,target,reason,previous,current_value)
                    VALUES ('local-dev',%s,%s,%s,%s,%s)""",
                 (kind, target, change.reason, Jsonb(previous) if previous else None, Jsonb(current)))
    return target


def sample(conn, change):
    if directory(conn)["units"]:
        raise HTTPException(409, "نمونه فقط در محیط خالی قابل ایجاد است.")
    args = change.model_dump()
    root = save(conn, Unit(name="سازمان نمونه", parent=None, **args))
    unit = save(conn, Unit(name="مرکز عملیات امنیت", parent=root, **args))
    role = conn.execute("SELECT id FROM nexora_core.roles WHERE code='soc_analyst'").fetchone()[0]
    parent = save(conn, Group(name="تحلیلگران امنیت", active=True, parents=[], roles=[role], **args))
    child = save(conn, Group(name="شیفت صبح", active=True, parents=[parent], roles=[], **args))
    save(conn, User(name="کاربر آزمایشی دوم", username="demo.second", active=False, groups=[], unit=unit, **args))
    return save(conn, User(name="کاربر آزمایشی اول", username="demo.first", active=True, groups=[child], unit=unit, **args))
