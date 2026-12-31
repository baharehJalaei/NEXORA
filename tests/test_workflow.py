"""Workflow lifecycle, RBAC, version pinning and real database persistence."""
import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from captcha_helpers import challenge
from src.nexora import db
from src.nexora.app import create_app
from src.nexora.config import Settings
from src.nexora.auth import hash_password
from src.nexora.catalog import add_object, store_value, now
from src.nexora.directory import Unit, save, directory
from tools.seed_workflow_demo import provision
B="/api/v1/"
TEMP="Synthetic-test-pass-01!"
NEW="Synthetic-test-pass-02!"
@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"),"Requires fresh nexora_workflow_test database")
class WorkflowTests(unittest.TestCase):
    def test_lifecycle(self):
        settings=Settings(profile="integrated",db_enabled=True,db_name="nexora_workflow_test",db_port=int(os.environ["NEXORA_TEST_PORT"]),db_password=os.environ.get("NEXORA_TEST_PASSWORD",""))
        with patch.object(db,"MIGRATIONS",db.MIGRATIONS[:6]),patch.object(db,"VERSION",6),patch.object(db,"TABLES",db.TABLES[:40]):
            self.assertEqual(db.migrate(settings),"applied")
            with db.connect(settings) as c:
                save(c,Unit(name="Synthetic workflow org",parent=None,revision=0,reason="test"),org=1)
        self.assertEqual(db.health(settings)["schema_version"],6)
        self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.migrate(settings),"already_applied")
        with db.connect(settings) as c:
            provision(c,1,{n:hash_password(TEMP) for n in ("workflow.author","workflow.reviewer")})
            obj=add_object(c,1,"asset",1,"test","AST-WORKFLOW")
            store_value(c,1,obj["id"],"name","Synthetic workflow asset","manual","manual","test",now(),1001,"test")
            d=directory(c,1)
        a_id=next(g["id"] for g in d["groups"] if g["name"]=="طراحان فرایند آزمایشی")
        b_id=next(g["id"] for g in d["groups"] if g["name"]=="تأییدکنندگان فرایند آزمایشی")
        app=create_app(settings,identity_key="test-key")
        def req(c,verb,path,expected=200,**body):
            r=c.request(verb,B+path,json=body or None);self.assertEqual(r.status_code,expected,r.text);return r.json()
        def login(name):
            c=TestClient(app,headers={"X-Nexora":"1"})
            req(c,"POST","auth/login",org="main",username=name,password=TEMP,method="local",**challenge(c))
            req(c,"POST","auth/password",current=TEMP,password=NEW)
            return c
        author=login("workflow.author");reviewer=login("workflow.reviewer")
        boot=TestClient(app,headers={"Authorization":"Bearer test-key","X-Nexora":"1"})
        req(boot,"GET","workflow/studio",401)
        nodes=[dict(id="start",label="Start",kind="start"),dict(id="check",label="Check",kind="human",assignee=a_id,fields=[dict(key="test_ok",label="Test result",type="boolean",required=True)]),
               dict(id="cond",label="Condition",kind="condition",field="test_ok",equals=True),dict(id="approval",label="Approval",kind="approval",assignee=b_id),
               dict(id="end",label="End",kind="end"),dict(id="reject",label="Rejected",kind="end",outcome="rejected")]
        edges=[dict(source=s,target=t,branch=b) for s,t,b in [("start","check","next"),("check","cond","next"),("cond","approval","yes"),("cond","reject","no"),("approval","end","approve"),("approval","reject","reject")]]
        payload=dict(name="Sample change",process_id=None,definition=dict(nodes=nodes,edges=edges),revision=0,reason="test definition")
        v=req(author,"POST","workflow/draft",201,**payload);w=v["workflow_id"];base="workflow/"+w+"/1"
        req(author,"POST",base+"/validate")
        req(reviewer,"PUT",base+"/draft",403,**payload)
        v=req(author,"POST",base+"/submit",revision=v["revision"],reason="submit")
        # Even when a designer is granted the publish permission, independent review is mandatory.
        with db.connect(settings) as c:
            c.execute("UPDATE nexora_core.roles SET permissions=array_append(permissions,'core.workflow.publish') WHERE org=1 AND name=%s",("طراحان فرایند آزمایشی",))
        req(author,"POST",base+"/review",403,revision=v["revision"],reason="self approve",approve=True)
        self.assertEqual(author.get(B+"workflow/studio",headers={"X-Organization":"other"}).status_code,403)
        v=req(reviewer,"POST",base+"/review",revision=v["revision"],reason="reviewed",approve=True)
        req(author,"PUT",base+"/draft",409,**{**payload,"revision":v["revision"]})
        req(author,"POST","workflow/runs",404,workflow_id=w,version=1,title="Unknown anchor",context=[{"kind":"asset","id":"UNKNOWN"}],reason="run")
        asset=req(author,"GET","workflow/published")
        self.assertEqual(asset["items"][0]["version"],1)
        run=req(author,"POST","workflow/runs",201,workflow_id=w,version=1,title="Test change",context=[{"kind":"asset","id":"AST-WORKFLOW"}],reason="test run")
        rid=run["id"];tid=run["tasks"][0]["id"]
        self.assertEqual(run["context"],[{"kind":"asset","id":"AST-WORKFLOW"}])
        req(reviewer,"GET","workflow/runs/"+rid,404)
        req(reviewer,"POST","workflow/tasks/"+tid+"/decision",404,action="complete",values={"test_ok":True},reason="not assigned")
        req(author,"POST","workflow/tasks/"+tid+"/decision",422,action="complete",values={},reason="missing required")
        req(author,"POST","workflow/tasks/"+tid+"/decision",422,action="complete",values={"test_ok":"true"},reason="wrong type")
        run=req(author,"POST","workflow/tasks/"+tid+"/decision",action="complete",values={"test_ok":True},reason="lab passed")
        self.assertEqual(run["node_id"],"approval");approval=run["tasks"][-1]["id"]
        req(author,"POST","workflow/tasks/"+approval+"/decision",403,action="approve",values={},reason="self approve")
        self.assertEqual(req(reviewer,"GET","workflow/runs")["items"][0]["tasks"][0]["id"],approval)
        new=req(author,"POST",base+"/revise",201,revision=v["revision"],reason="next version")
        self.assertEqual(new["version"],2)
        new=req(author,"POST","workflow/"+w+"/2/submit",revision=new["revision"],reason="submit new")
        req(reviewer,"POST","workflow/"+w+"/2/review",revision=new["revision"],reason="publish new",approve=True)
        run=req(reviewer,"POST","workflow/tasks/"+approval+"/decision",action="approve",values={},reason="approved by specialist")
        self.assertEqual(run["state"],"completed");self.assertEqual(run["version"],1)
        req(reviewer,"POST","workflow/tasks/"+approval+"/decision",409,action="approve",values={},reason="duplicate")
        req(author,"POST","workflow/runs",409,workflow_id=w,version=1,title="Old version",reason="test run")
        run=req(author,"POST","workflow/runs",201,workflow_id=w,version=2,title="Reject sample",reason="test run")
        run=req(author,"POST","workflow/tasks/"+run["tasks"][0]["id"]+"/decision",action="complete",values={"test_ok":False},reason="test failed")
        self.assertEqual(run["state"],"rejected")
        self.assertEqual(len(run["tasks"]),1)
        self.assertEqual(req(author,"GET","workflow/runs/"+rid)["state"],"completed")
