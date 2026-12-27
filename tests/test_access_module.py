"""Disposable PostgreSQL integration test for the v3 access module."""
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from captcha_helpers import challenge
from src.nexora import db
from src.nexora.app import create_app
from src.nexora.config import Settings

BASE="/api/v1/"
TEMP="Testing-only-temp-01!"
NEW="Testing-only-new-02!"

@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"),"Requires a fresh local nexora_access_test database")
class AccessModuleTests(unittest.TestCase):
    def test_isolation_positions_capacity_auth_and_policy(self):
        settings=Settings(profile="integrated",db_enabled=True,db_name="nexora_access_test",
                          db_port=int(os.environ["NEXORA_TEST_PORT"]),
                          db_password=os.environ.get("NEXORA_TEST_PASSWORD",""))
        with db.connect(settings) as conn:
            self.assertIsNone(conn.execute("SELECT to_regnamespace('nexora_core')").fetchone()[0])
        # Migration from the owner's previously deployed schema; data must survive.
        with patch.object(db,"MIGRATIONS",db.MIGRATIONS[:2]),patch.object(db,"VERSION",2),patch.object(db,"TABLES",db.TABLES[:8]):
            db.migrate(settings)
        with db.connect(settings) as conn:
            root=conn.execute("INSERT INTO nexora_core.units(name,parent) VALUES ('Old org',NULL) RETURNING id").fetchone()[0]
            uid=conn.execute("INSERT INTO nexora_core.people(name,username,unit,active) VALUES ('Old user','old.user',%s,true) RETURNING id",(root,)).fetchone()[0]
        self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.migrate(settings),"already_applied")
        app=create_app(settings,identity_key="test-key")
        bootstrap=TestClient(app,headers={"Authorization":"Bearer test-key","X-Nexora":"1"})
        def snap(c=bootstrap,org="main"):
            r=c.get(BASE+"identity",headers={"X-Organization":org});self.assertEqual(r.status_code,200,r.text);return r.json()
        def write(path,org="main",client=bootstrap,verb="POST",expected=(200,201),**body):
            r=client.request(verb,BASE+"identity/"+path,headers={"X-Organization":org},json={"revision":snap(client,org)["revision"],"reason":"testing",**body})
            self.assertIn(r.status_code,expected,r.text)
            return r.json()
        d=snap()
        self.assertEqual(d["users"][0]["id"],uid)
        self.assertEqual(d["units"][0]["id"],root)
        self.assertEqual(d["organization"]["name"],"Old org")
        org2=write("organizations",code="other",name="Other org")
        second=org2["units"][0]["id"]
        self.assertEqual(len(org2["users"]),0)
        self.assertEqual(len(snap()["users"]),1)
        write("users",org="other",name="Not allowed",username="test.user",active=True,unit=root,groups=[],expected=(422,))
        write("users",org="other",name="Other user",username="old.user",active=True,unit=second,groups=[])
        self.assertEqual(bootstrap.get(BASE+"identity/users/"+str(uid)+"/effective",headers={"X-Organization":"other"}).status_code,404)
        def group(n,roles=(),parents=()):
            return write("groups",name=n,active=True,roles=list(roles),parents=list(parents))["saved_id"]
        roles={r["code"]:r["id"] for r in d["roles"]}
        admins=group("Admins",[roles["platform_admin"]])
        base=group("Service owners",[roles["service_owner"]])
        child=group("Nested owners",[],[base])
        analyst=group("SOC",[roles["soc_analyst"]])
        admin=write("users",name="Test admin",username="test.admin",unit=root,active=True,groups=[admins])["saved_id"]
        another=write("users",name="Another user",username="another.user",unit=root,active=True,groups=[])["saved_id"]
        def position(n,mode="shared",members=(),groups=(),capacity=None,parent=None,**kw):
            return write("positions",name=n,unit=root,parent=parent,mode=mode,capacity=capacity,active=True,members=list(members),groups=list(groups),**kw)
        lead=position("Security lead","exclusive",[admin])["saved_id"]
        seat=position("Service owner","single",[uid],groups=[child],parent=lead)["saved_id"]
        position("Over capacity","single",[uid,another],expected=(409,))
        position("Exclusive clash","shared",[admin],expected=(409,))
        position("Shared over capacity","shared",[uid,another],capacity=1,expected=(409,))
        position("Foreign occupant","shared",[org2["organization"]["id"]+99999],expected=(422,))
        saved=position("Shared team","shared",[another],capacity=3,parent=lead)["saved_id"]
        write("positions/"+str(lead),verb="PUT",name="Security lead",unit=root,parent=seat,mode="exclusive",capacity=1,active=True,members=[admin],groups=[],expected=(409,))
        write("positions/"+str(saved),verb="PUT",name="Shared team",unit=root,parent=lead,mode="shared",capacity=2,active=True,members=[another],groups=[])
        event=snap()["events"][0];self.assertEqual(event["previous"]["capacity"],3);self.assertEqual(event["current_value"]["capacity"],2)
        write("roles/"+str(roles["service_owner"])+"/capacity",capacity=1)
        write("users/"+str(another),verb="PUT",name="Another user",username="another.user",unit=root,active=True,groups=[child],expected=(409,))
        self.assertEqual(next(u for u in snap()["users"] if u["id"]==another)["groups"],[])
        custom=write("roles",name="Asset writer",permissions=["core.asset.read","core.asset.edit"])["saved_id"]
        writers=group("Writers",[custom])
        write("users/"+str(uid),verb="PUT",name="Old user",username="old.user",unit=root,active=True,groups=[writers])
        write("policies",name="Hide network",group_id=writers,permission="core.asset.read",effect="deny",resource="*",field="ip",active=True)
        write("policies",name="Protect owner",group_id=writers,permission="core.asset.edit",effect="deny",resource="AST-002",field="owner_role",active=True)
        for id,decision in [("AST-001",True),("AST-002",False)]:
            check=bootstrap.get(BASE+f"identity/users/{uid}/effective",params={"permission":"core.asset.edit","resource":id,"field":"owner_role"})
            self.assertEqual(check.status_code,200,check.text);self.assertEqual(check.json()["decision"],decision)
        for i in [uid,admin,another]:
            write(f"users/{i}/account",method="local",password=TEMP)
        def login(user,org="main"):
            c=TestClient(app,headers={"X-Nexora":"1"})
            r=c.post(BASE+"auth/login",json=dict(org=org,username=user,password=TEMP,method="local",**challenge(c)))
            self.assertEqual(r.status_code,200,r.text)
            self.assertTrue(c.get(BASE+"auth/session").json()["must_change"])
            self.assertEqual(c.get(BASE+"demo").status_code,403)
            r=c.post(BASE+"auth/password",json=dict(current=TEMP,password=NEW))
            self.assertEqual(r.status_code,200,r.text)
            self.assertFalse(c.get(BASE+"auth/session").json()["must_change"])
            return c
        anonymous=TestClient(app)
        self.assertEqual(anonymous.get(BASE+"demo").status_code,401)
        user=login("old.user")
        self.assertEqual(user.get(BASE+"identity").status_code,403)
        self.assertEqual(user.get(BASE+"demo",headers={"X-Organization":"other"}).status_code,403)
        result=user.get(BASE+"demo").json()["records"]
        self.assertTrue(result);self.assertTrue(all("ip" not in r["data"] for r in result))
        self.assertEqual(user.put(BASE+"demo/AST-002/owner",json={"owner_role":"blocked","reason":"test"}).status_code,403)
        self.assertEqual(user.put(BASE+"demo/AST-001/owner",json={"owner_role":"test-owner","reason":"test"}).status_code,200)
        self.assertEqual(user.get(BASE+"demo/AST-001").json()["record"]["data"]["owner_role"],"test-owner")
        self.assertEqual(user.get(BASE+"workspace/soc").status_code,403)
        manager=login("test.admin")
        self.assertEqual(manager.get(BASE+"identity",headers={"X-Organization":"other"}).status_code,403)
        r=user.post(BASE+"identity/my-requests",json=dict(group_id=analyst,revision=0,reason="Need SOC"))
        self.assertEqual(r.status_code,201,r.text);rid=r.json()["id"]
        write(f"requests/{rid}/decision",approve=True,expected=(403,))
        write(f"requests/{rid}/decision",client=manager,approve=True)
        self.assertEqual(user.get(BASE+"workspace/soc").status_code,200)
        r=manager.post(BASE+"identity/my-requests",json=dict(group_id=analyst,revision=0,reason="Need SOC"))
        self.assertEqual(r.status_code,201,r.text)
        write(f"requests/{r.json()['id']}/decision",client=manager,approve=True,expected=(403,))
        sid=user.get(BASE+"auth/session").json()["session"]
        write(f"sessions/{sid}/revoke")
        self.assertEqual(user.get(BASE+"auth/session").status_code,401)
        self.assertEqual(manager.post(BASE+"auth/logout").status_code,200)
        self.assertEqual(manager.get(BASE+"auth/session").status_code,401)
        # Password hashes and raw tokens are never returned by the administration API.
        self.assertNotIn(TEMP,bootstrap.get(BASE+"identity").text)
        self.assertNotIn("scrypt1",bootstrap.get(BASE+"identity").text)
