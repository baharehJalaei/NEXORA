"""Live PostgreSQL and API tests, using a fresh dedicated development DB."""
import os
import unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from fastapi.testclient import TestClient
from captcha_helpers import challenge
from src.nexora import db
from src.nexora.app import create_app
from src.nexora.config import Settings
B="/api/v1/"
TEMP="Testing-only-temp-01!"
NEW="Testing-only-new-02!"
@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"),"Requires disposable nexora_catalog_test DB")
class CatalogTest(unittest.TestCase):
    def test_catalog_end_to_end(self):
        settings=Settings(profile="integrated",db_enabled=True,db_name="nexora_catalog_test",db_port=int(os.environ["NEXORA_TEST_PORT"]),db_password=os.environ.get("NEXORA_TEST_PASSWORD",""))
        with patch.object(db,"MIGRATIONS",db.MIGRATIONS[:3]),patch.object(db,"VERSION",3),patch.object(db,"TABLES",db.TABLES[:20]):
            self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.health(settings)["schema_version"],3)
        self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.migrate(settings),"already_applied")
        app=create_app(settings,identity_key="test-key")
        boot=TestClient(app,headers={"Authorization":"Bearer test-key","X-Nexora":"1"})
        def req(client,verb,path,expected=200,**kw):
            r=client.request(verb,B+path,**kw);self.assertEqual(r.status_code,expected,r.text);return r.json()
        def snap(org="main"):
            return req(boot,"GET","identity",headers={"X-Organization":org})
        def write(path,org="main",expected=201,**body):
            r=boot.post(B+"identity/"+path,headers={"X-Organization":org},json={**body,"revision":snap(org)["revision"],"reason":"testing"});self.assertIn(r.status_code,(expected,) if expected>=400 else (200,201),r.text);return r.json()
        def user(org,username,permissions,admin=False):
            d=snap(org)
            role=write("roles",org=org,name=username+" role",permissions=permissions)["saved_id"]
            roles=[role]+([next(r["id"] for r in d["roles"] if r["code"]=="platform_admin")] if admin else [])
            g=write("groups",org=org,name=username+" group",active=True,roles=roles,parents=[])["saved_id"]
            uid=write("users",org=org,name=username,username=username,unit=d["units"][0]["id"],active=True,groups=[g])["saved_id"]
            write(f"users/{uid}/account",org=org,method="local",password=TEMP)
            client=TestClient(app,headers={"X-Nexora":"1"})
            req(client,"POST","auth/login",json=dict(org=org,username=username,password=TEMP,method="local",**challenge(client)))
            req(client,"POST","auth/password",json=dict(current=TEMP,password=NEW))
            return client,g
        permissions=[f"core.{k}.{op}" for k in ("asset","service") for op in ("read","write","create")]
        write("units",name="Sample organization",parent=None)
        c,g=user("main","cat.admin",permissions,True)
        anon=TestClient(app)
        req(anon,"GET","assets",401)
        req(c,"POST","catalog/sample",201,json={"reason":"synthetic"})
        self.assertEqual(req(c,"GET","assets")["total"],3)
        self.assertEqual(req(c,"GET","services")["total"],2)
        req(c,"POST","catalog/sample",409,json={"reason":"synthetic"})
        relation=req(c,"GET","services/SVC-001/security-context")
        self.assertEqual(len(relation["relations"]),3)
        self.assertEqual(relation["security_modules"],"not_connected")
        a=req(c,"POST","catalog/asset/records",201,json={"reason":"manual record","fields":{"name":"Manual asset","status":"active","category":"linux_server"}})
        aid=a["id"]; url="catalog/objects/"+aid
        req(c,"PATCH",url,403,json={"revision":a["revision"],"reason":"invalid IP","fields":{"ip":"192.0.2.1"}})
        req(c,"PATCH",url,409,json={"revision":999,"reason":"old revision","fields":{"description":"test"}})
        a=req(c,"PATCH",url,json={"revision":a["revision"],"reason":"edit description","fields":{"description":"test"}})
        self.assertEqual(a["data"]["description"],"test")
        def source(code,priority=10):
            return req(c,"POST","catalog/admin/sources",json={"code":code,"name":code,"kind":"asset","priority":priority,"freshness_seconds":3600,"active":True,"mapping":{"host":"name","state":"status","type":"category","address":"ip"},"reason":"synthetic source","version":0})["token"]
        t1=source("source_one")
        req(c,"POST",url+"/bind",201,json={"source_code":"source_one","external_id":"ext1","reason":"bind identifier"})
        observed=datetime.now(timezone.utc)
        event={"schema_version":"1.0","environment":"synthetic","event_id":"evt1","external_id":"ext1","observed_at":observed.isoformat(),"mapping_version":1,"data":{"host":"API host","address":"192.0.2.1"}}
        def ingest(t,e,expected=200):
            return req(anon,"POST","ingestions",expected,headers={"Authorization":"Bearer "+t},json=e)
        ingest("bad",event,401)
        got=ingest(t1,event);self.assertEqual(got["id"],aid);self.assertFalse(got["created"])
        self.assertTrue(ingest(t1,event)["duplicate"])
        ingest(t1,{**event,"data":{"address":"192.0.2.2"}},409)
        self.assertEqual(ingest(t1,{**event,"event_id":"evt2","observed_at":(observed-timedelta(seconds=30)).isoformat()})["ignored_fields"],2)
        ingest(t1,{**event,"event_id":"evt3","mapping_version":99},409)
        a=req(c,"GET",url);self.assertEqual(a["data"]["name"],"API host")
        self.assertEqual(next(f for f in a["fields"] if f["definition"]["key"]=="ip")["quality"],"fresh")
        req(c,"PATCH",url,409,json={"revision":a["revision"],"reason":"forbidden manual overwrite","fields":{"name":"manual"}})
        t2=source("source_two")
        req(c,"POST",url+"/bind",201,json={"source_code":"source_two","external_id":"ext2","reason":"bind identifier"})
        ingest(t2,{**event,"external_id":"ext2","data":{"address":"192.0.2.2"}})
        a=req(c,"GET",url)
        self.assertEqual(a["data"]["ip"],"192.0.2.1");self.assertEqual(a["quality"]["conflict"],1)
        self.assertNotIn(t1,str(req(c,"GET","catalog/admin")))
        # New version is additive and existing records stay on version 1 until explicit upgrade.
        req(c,"POST","catalog/admin/template/asset",201,json={"revision":a["template_version"],"reason":"add field","field":{"key":"location_note","label":"شرح مکان","section":"technical","mode":"manual","type":"text"}})
        a=req(c,"GET",url);self.assertEqual(a["current_template_version"],a["template_version"]+1)
        a=req(c,"POST",url+"/upgrade",json={"revision":a["revision"],"reason":"upgrade template"})
        self.assertEqual(a["template_version"],a["current_template_version"]);self.assertEqual(a["data"]["ip"],"192.0.2.1")
        a=req(c,"PATCH",url,json={"revision":a["revision"],"reason":"fill new field","fields":{"location_note":"test"}})
        self.assertEqual(a["data"]["location_note"],"test")
        req(c,"POST","catalog/objects/SVC-001/relations",201,json={"to_id":aid,"kind":"runs_on","reason":"link asset"})
        self.assertEqual(len(req(c,"GET",url+"/relations")["relations"]),1)
        # Field policies apply to API values and to history, not just JavaScript.
        reader,rg=user("main","cat.reader",["core.asset.read"])
        write("policies",name="IP hidden",group_id=rg,permission="core.asset.read",effect="deny",resource="*",field="ip",active=True)
        masked=req(reader,"GET",url);self.assertNotIn("ip",masked["data"]);self.assertFalse(any(f["definition"]["key"]=="ip" for f in masked["fields"]))
        self.assertFalse(any(e["field"]=="ip" for e in req(reader,"GET",url+"/history")["events"]))
        self.assertEqual(req(reader,"GET",url+"/relations")["relations"],[])
        req(reader,"GET","catalog/admin",403)
        req(reader,"PATCH",url,403,json={"revision":a["revision"]+1,"reason":"no write","fields":{"description":"hidden"}})
        # Separate organizations and source tokens.
        write("organizations",code="other",name="Other organization")
        other,_=user("other","cat.other",permissions,True)
        self.assertEqual(req(other,"GET","assets")["total"],0)
        req(other,"GET",url,404)
        req(c,"GET","assets",403,headers={"X-Organization":"other"})
        new=req(c,"POST","catalog/admin/sources/source_one/rotate",json={"reason":"rotate key"})["token"]
        ingest(t1,event,401)
        ingest(new,{**event,"event_id":"new_asset","external_id":"newext","data":{"host":"new external","state":"active","type":"database"}})
        self.assertEqual(req(c,"GET","assets")["total"],5)
