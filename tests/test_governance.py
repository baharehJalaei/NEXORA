"""Integration: v4->v5 migration, tenant boundaries, RACI and shared risk/process links."""
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from captcha_helpers import challenge
from src.nexora import db
from src.nexora.app import create_app
from src.nexora.config import Settings
from src.nexora.catalog import add_object,store_value,now
B="/api/v1/"
TEMP="Testing-only-temp-01!"
NEW="Testing-only-new-02!"
@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"),"Requires dedicated nexora_governance_test DB")
class GovernanceTests(unittest.TestCase):
    def test_governance(self):
        settings=Settings(profile="integrated",db_enabled=True,db_name="nexora_governance_test",db_port=int(os.environ["NEXORA_TEST_PORT"]),db_password=os.environ.get("NEXORA_TEST_PASSWORD",""))
        with patch.object(db,"MIGRATIONS",db.MIGRATIONS[:4]),patch.object(db,"VERSION",4),patch.object(db,"TABLES",db.TABLES[:29]):
            self.assertEqual(db.migrate(settings),"applied")
            with db.connect(settings) as conn:
                org=conn.execute("SELECT id FROM nexora_core.organizations WHERE code='main'").fetchone()[0]
                asset=add_object(conn,org,"asset",1,"migration-test","AST-OLD")
                store_value(conn,org,asset["id"],"name","Preserved name","manual","manual","test",now(),1001,"test migration")
        self.assertEqual(db.health(settings)["schema_version"],4)
        self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.migrate(settings),"already_applied")
        app=create_app(settings,identity_key="test-key")
        boot=TestClient(app,headers={"Authorization":"Bearer test-key","X-Nexora":"1"})
        def req(client,verb,path,expected=200,**kw):
            r=client.request(verb,B+path,**kw);self.assertEqual(r.status_code,expected,r.text);return r.json()
        def snap(org="main"):return req(boot,"GET","identity",headers={"X-Organization":org})
        def write(path,org="main",expected=201,**body):
            r=boot.post(B+"identity/"+path,headers={"X-Organization":org},json={**body,"revision":snap(org)["revision"],"reason":"testing"});self.assertIn(r.status_code,(expected,) if expected>=400 else (200,201),r.text);return r.json()
        perms=[f"core.{k}.{op}" for k in ("asset","service","process","risk") for op in ("read","write","create")]
        root=write("units",name="Sample organization",parent=None)["saved_id"]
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
            return client,g,uid
        c,g,uid=user("main","gov.admin",perms,True)
        def position(name,members=(),org="main",unit=root):
            return write("positions",org=org,name=name,unit=unit,parent=None,active=True,mode="shared",members=list(members),groups=[],capacity=5)["saved_id"]
        a_pos=position("Service owner",[uid]);r_pos=position("Engineer")
        self.assertEqual(req(c,"GET","assets/AST-OLD")["data"]["name"],"Preserved name")
        a=req(c,"POST","catalog/asset/records",201,json={"fields":{"name":"Sample database","status":"active","category":"database","owner_position_id":a_pos,"classification":"confidential"},"reason":"sample"})
        s=req(c,"POST","catalog/service/records",201,json={"fields":{"name":"Sample service","status":"active"},"reason":"sample"})
        aid=a["id"];sid=s["id"];ao="catalog/objects/"+aid;so="catalog/objects/"+sid
        prof=req(c,"GET",ao+"/governance")
        self.assertEqual(len(prof["rules"]),19)
        self.assertEqual(next(x for x in prof["rules"] if x["code"]=="A01")["status"],"missing")
        profile={"asset_class":"information","boundary":"Sample data","confidentiality":"high","integrity":"high","availability":"medium","business_impact":"Customer process","lifecycle_state":"active","custodian_position":r_pos,"review_date":"2099-12-01"}
        prof=req(c,"PUT",ao+"/governance",json={"profile":profile,"revision":prof["revision"],"reason":"profile"})
        self.assertEqual(next(x for x in prof["rules"] if x["code"]=="A05")["status"],"complete")
        self.assertEqual(next(x for x in prof["rules"] if x["code"]=="A08")["status"],"not_applicable")
        req(c,"PUT",ao+"/governance",409,json={"profile":profile,"revision":1,"reason":"stale revision"})
        req(c,"PUT","catalog/admin/rules/A04",json={"enabled":False,"severity":"low","reason":"test configuration"})
        self.assertEqual(next(x for x in req(c,"GET",ao+"/governance")["rules"] if x["code"]=="A04")["status"],"disabled")
        p=req(c,"POST","processes",201,json={"name":"Sample process","description":"Business flow","kind":"business","owner_position":a_pos,"reason":"create process"})
        pid=p["id"]
        p=req(c,"POST","processes/"+pid+"/activities",201,json={"name":"Review and operate","revision":p["revision"],"reason":"create activity"})
        act=p["activities"][0]["id"]
        matrix={"process_id":pid,"activity_id":act,"revision":s["revision"],"accountable":a_pos,"responsible":[r_pos],"consulted":[],"informed":[],"reason":"assignment"}
        req(c,"PUT","services/"+sid+"/raci",422,json=matrix)
        for obj in (aid,sid):
            p=req(c,"POST","processes/"+pid+"/links",201,json={"object_id":obj,"relation":"supports","revision":p["revision"],"reason":"link"})
        self.assertEqual(req(c,"GET",ao+"/processes")["items"][0]["process_id"],pid)
        matrix["revision"]=req(c,"GET",so)["revision"]
        req(c,"PUT","services/"+sid+"/raci",422,json={**matrix,"responsible":[]})
        req(c,"PUT","services/"+sid+"/raci",422,json={**matrix,"accountable":999999})
        m=req(c,"PUT","services/"+sid+"/raci",json=matrix)
        self.assertTrue(m["items"][0]["valid"])
        self.assertFalse(m["items"][0]["staffing_ready"])
        self.assertEqual(m["items"][0]["positions"]["A"][0]["occupants"][0]["id"],uid)
        req(c,"DELETE","processes/"+pid+"/links/"+sid,409,json={"reason":"prevent orphan"})
        h=req(c,"GET",f"services/{sid}/raci/{pid}/{act}/history")
        self.assertEqual(h["events"][0]["current_value"]["A"],[a_pos])
        risk_body={"title":"Sample risk","scenario":"Example unavailability","consequence":"Service delay","owner_position":a_pos,"likelihood":4,"impact":5,"treatment":"reduce","treatment_plan":"Plan sample mitigation","residual_likelihood":2,"residual_impact":3,"review_date":"2099-12-01","object_ids":[aid,sid],"reason":"assessment"}
        risk=req(c,"POST","risks",201,json=risk_body);rid=risk["id"]
        self.assertEqual(risk["inherent_score"],20);self.assertEqual(risk["residual_score"],6)
        self.assertEqual(risk["decision_state"],"assessment_only")
        self.assertEqual(risk["criteria_version"],1)
        self.assertEqual(risk["inherent_level"],"critical")
        admin=c
        policy=req(admin,"GET","catalog/admin/risk-criteria")
        newer=req(admin,"PUT","catalog/admin/risk-criteria",json={**{k:v for k,v in policy.items() if k!="version"},"revision":1,"high_max":21,"reason":"test threshold revision"})
        self.assertEqual(newer["version"],2)
        self.assertEqual(req(c,"GET","risks/"+rid)["inherent_level"],"critical")
        updated=req(c,"PUT","risks/"+rid,json={**risk_body,"revision":1})
        self.assertEqual(updated["criteria_version"],1)
        renewed=req(c,"PUT","risks/"+rid,json={**risk_body,"revision":2,"criteria_version":2})
        self.assertEqual(renewed["inherent_level"],"high")
        self.assertEqual(renewed["criteria_version"],2)

        self.assertEqual(req(c,"GET",ao+"/risks")["items"][0]["id"],rid)
        req(c,"POST","risks",422,json={**risk_body,"residual_impact":None})
        # Deny a shared field on the old access model; process and risk records remain private.
        reader,rg,_=user("main","gov.reader",["core.asset.read","core.service.read","core.process.read","core.risk.read"])
        write("policies",name="deny profile",group_id=rg,permission="core.asset.read",effect="deny",resource=aid,field="governance",active=True)
        req(reader,"GET",ao+"/governance",404)
        write("policies",name="deny process",group_id=rg,permission="core.process.read",effect="deny",resource=pid,field="*",active=True)
        self.assertEqual(req(reader,"GET",ao+"/processes")["items"],[])
        self.assertEqual(req(reader,"GET","services/"+sid+"/raci")["items"],[])
        self.assertEqual(req(reader,"GET","processes")["items"],[])
        req(reader,"PUT","risks/"+rid,403,json={**risk_body,"revision":1})
        req(reader,"GET","catalog/admin/rules",403)
        other_org=write("organizations",code="other",name="Other organization")
        other,_,_=user("other","gov.other",perms,True)
        req(other,"GET",ao+"/governance",404);req(other,"GET","processes/"+pid,404);req(other,"GET","risks/"+rid,404)
        self.assertTrue(next(x for x in req(other,"GET","catalog/admin/rules")["rules"] if x["code"]=="A04")["enabled"])
        # Deactivation invalidates, never silently reassigns, historic RACI.
        r=boot.put(B+"identity/positions/"+str(r_pos),json={"name":"Engineer","unit":root,"parent":None,"active":False,"mode":"shared","members":[],"groups":[],"capacity":5,"reason":"inactivate","revision":snap()["revision"]})
        self.assertEqual(r.status_code,200,r.text)
        self.assertFalse(req(c,"GET","services/"+sid+"/raci")["items"][0]["valid"])
