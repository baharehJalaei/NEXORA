"""Identity preview, guards and optional integration on an explicitly empty test DB."""
import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError

from src.nexora import db
from src.nexora.app import create_app
from src.nexora.config import Settings
from src.nexora.directory import User, check_parents, effective

BASE = "/api/v1/identity"


class MembershipTests(unittest.TestCase):
    def setUp(self):
        self.groups = {
            1: {"active": True, "roles": [1], "parents": []},
            2: {"active": True, "roles": [], "parents": [1]},
            3: {"active": True, "roles": [1], "parents": [1]},
            4: {"active": True, "roles": [], "parents": [2, 3]},
        }
        self.roles = {1: {"permissions": ["soc.workspace.read"]}}
        self.user = {"active": True, "groups": [4]}

    def access(self, profile=("soc",)):
        return effective(self.user, self.groups, self.roles, profile)

    def test_inheritance_and_unique_permissions(self):
        result = self.access()
        self.assertEqual(result["permissions"], ["soc.workspace.read"])
        self.assertEqual(result["grants"][0]["paths"], [[4, 3], [4, 2, 1]])

    def test_inactive_intermediate_leaves_second_path(self):
        self.groups[3]["active"] = False
        self.assertEqual(self.access()["grants"][0]["paths"], [[4, 2, 1]])
        self.groups[2]["active"] = False
        self.assertEqual(self.access()["permissions"], [])

    def test_inactive_person(self):
        self.user["active"] = False
        self.assertFalse(self.access()["grants"])

    def test_no_membership(self):
        self.user["groups"] = []
        self.assertEqual(self.access()["permissions"], [])

    def test_unavailable_module(self):
        access = self.access(("core",))
        self.assertFalse(access["grants"][0]["enabled"])
        self.assertFalse(access["permissions"])

    def test_circular_membership_and_unknown_parent(self):
        for parent in (1, 4, 56):
            with self.subTest(parent=parent), self.assertRaises(HTTPException):
                check_parents({k: g["parents"] for k, g in self.groups.items()}, 1, [parent])

    def test_no_direct_role_assignment_or_unexpected_fields(self):
        valid = dict(username="qa.name", name="Test", active=True, groups=[], unit=1,
                     revision=0, reason="test")
        for extra in ({"roles": [1]}, {"password": "no"}, {"groups": [1, 1]}, {"active": 1},
                      {"reason": "  "}, {"groups": [-1]}, {"username": "bad address"}):
            with self.subTest(extra=extra), self.assertRaises(ValidationError):
                User(**(valid | extra))


class IdentityGateTests(unittest.TestCase):
    def test_admin_off_by_default(self):
        self.assertEqual(TestClient(create_app(Settings(db_enabled=True))).get(BASE).status_code, 403)

    def test_wrong_key_never_reaches_db(self):
        c = TestClient(create_app(Settings(db_enabled=True), identity_key="local-only"))
        with patch("src.nexora.db.connect") as conn:
            for path in (BASE, BASE+"/users/1/effective"):
                self.assertEqual(c.get(path).status_code, 401)
            self.assertEqual(c.post(BASE+"/sample", json={"revision": 0, "reason": "sample"},
                                    headers={"Authorization": "Bearer bad"}).status_code, 401)
            conn.assert_not_called()

    def test_error_redaction(self):
        import psycopg
        c = TestClient(create_app(Settings(db_enabled=True), identity_key="local-only"))
        with patch("src.nexora.db.connect", side_effect=psycopg.OperationalError("sensitive text")):
            r = c.get(BASE, headers={"Authorization": "Bearer local-only"})
        self.assertEqual(r.status_code, 503)
        self.assertNotIn("sensitive", r.text)
        self.assertEqual(r.headers["cache-control"], "no-store")


@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"), "Use a fresh local nexora_identity_test database")
class PostgresWorkflow(unittest.TestCase):
    def test_upgrade_and_full_workflow(self):
        settings = Settings(profile="integrated", db_enabled=True, db_name="nexora_identity_test",
                            db_port=int(os.environ["NEXORA_TEST_PORT"]),
                            db_password=os.environ.get("NEXORA_TEST_PASSWORD", ""))
        with db.connect(settings) as conn:
            self.assertIsNone(conn.execute("SELECT to_regnamespace('nexora_core')").fetchone()[0],
                              "Refusing to modify an existing test schema")
        with patch.object(db, "MIGRATIONS", db.MIGRATIONS[:1]), patch.object(db, "VERSION", 1), \
             patch.object(db, "TABLES", db.TABLES[:1]):
            self.assertEqual(db.migrate(settings), "applied")
        with db.connect(settings) as conn:
            conn.execute("INSERT INTO nexora_core.platform_metadata VALUES ('keep','original')")
        self.assertEqual(db.health(settings), {"status": "migration_required", "schema_version": 1})
        self.assertEqual(db.migrate(settings), "applied")
        self.assertEqual(db.migrate(settings), "already_applied")
        self.assertEqual(db.health(settings), {"status": "ready", "schema_version": 5})
        with db.connect(settings) as conn:
            self.assertEqual(conn.execute("SELECT value FROM nexora_core.platform_metadata WHERE key='keep'").fetchone()[0], "original")
        client = TestClient(create_app(settings, identity_key="local-test"),
                            headers={"Authorization": "Bearer local-test"})

        def post(path, rev, status=201, **values):
            response = client.post(BASE+path, json=dict(reason="fixture", revision=rev, **values))
            self.assertEqual(response.status_code, status, response.text[:160])
            return response.json()

        def put(path, rev, status=200, **values):
            response = client.put(BASE+path, json=dict(reason="update", revision=rev, **values))
            self.assertEqual(response.status_code, status, response.text[:160])
            return response.json()

        self.assertEqual(len(client.get(BASE).json()["roles"]), 12)
        seed = post("/sample", 0)
        uid, rev = seed["saved_id"], seed["revision"]
        first = next(u for u in seed["users"] if u["id"] == uid)
        path = "/users/"+str(uid)
        self.assertEqual(first["effective"]["permissions"], ["soc.workspace.read"])
        self.assertEqual(client.get(BASE+path+"/effective").json(),
                         dict(user_id=uid, revision=rev, **first["effective"]))
        post("/sample", 0, 409)
        post("/sample", rev, 409)
        parent, child = seed["groups"]
        root, unit = seed["units"]
        group_path = "/groups/"+str(parent["id"])
        group = {k: parent[k] for k in ("name", "active", "parents", "roles")}
        # A cycle, invalid reference or stale form must not alter existing links.
        put(group_path, rev, 409, **(group | {"parents": [child["id"]]}))
        put(group_path, rev, 422, **(group | {"roles": [99999]}))
        put(group_path, rev-1, 409, **group)
        self.assertEqual(client.get(BASE).json()["groups"], seed["groups"])
        updated = put(group_path, rev, **(group | {"active": False}))
        self.assertFalse(client.get(BASE+path+"/effective").json()["permissions"])
        self.assertTrue(updated["events"][0]["previous"]["active"])
        updated = put(group_path, updated["revision"], **group)
        self.assertTrue(client.get(BASE+path+"/effective").json()["permissions"])
        u = {k: first[k] for k in ("name", "username", "active", "unit", "groups")}
        post("/users", updated["revision"], 409, **(u | {"username": u["username"].upper()}))
        updated = put(path, updated["revision"], **(u | {"groups": []}))
        self.assertFalse(client.get(BASE+path+"/effective").json()["permissions"])
        updated = post("/units", updated["revision"], name="تیم اول", parent=unit["id"])
        put("/units/"+str(unit["id"]), updated["revision"], 409, name="Test", parent=updated["saved_id"])
        post("/units", updated["revision"], 409, name="Second root", parent=None)
        updated = post("/groups", updated["revision"], name="QA team", parents=[parent["id"]], roles=[], active=True)
        other = post("/users", updated["revision"], name="Another", username="Demo.New", unit=root["id"],
                     groups=[updated["saved_id"]], active=True)
        self.assertEqual(other["users"][-1]["username"], "demo.new")
        self.assertEqual(other["users"][-1]["effective"]["permissions"], ["soc.workspace.read"])
        self.assertEqual(db.migrate(settings), "already_applied")
        self.assertEqual(client.get(BASE).json()["users"], other["users"])
        with db.connect(settings) as conn:
            conn.execute("UPDATE nexora_core.schema_migrations SET checksum='test' WHERE version=1")
        self.assertEqual(db.health(settings)["status"], "schema_mismatch")
        self.assertEqual(client.get(BASE).status_code, 503)
        with self.assertRaises(RuntimeError):
            db.migrate(settings)
