"""Explicit local-development provisioning; never run against a customer database."""
import argparse
import getpass
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src.nexora import db
from src.nexora.config import Settings
from src.nexora.directory import directory, save, Role, Group, User, enforce_capacity
from src.nexora.auth import hash_password, event
from src.nexora.modules import catalogue

def provision(conn,org,digests):
    data=directory(conn,org)
    root=next((x["id"] for x in data["units"] if x["parent"] is None),None)
    if not root: raise ValueError("Create the organization root in administration first.")
    common=["core.workflow.read","core.workflow.task","core.asset.read","core.service.read","core.process.read","core.risk.read"]
    actors=[("workflow.author","طراحان فرایند آزمایشی",common+["core.workflow.design","core.workflow.start"]),
            ("workflow.reviewer","تأییدکنندگان فرایند آزمایشی",common+["core.workflow.publish"])]
    for username,group_name,permissions in actors:
        data=directory(conn,org)
        if any(u["username"]==username for u in data["users"]) or any(x["name"]==group_name for x in data["groups"]+data["roles"]):
            raise ValueError("Demo account or group already exists; no changes made. Manage existing accounts in identity settings.")
        meta=dict(revision=0,reason="Explicit local synthetic workflow test")
        role=save(conn,Role(name=group_name,permissions=permissions,**meta),org=org,actor="local-demo-setup")
        group=save(conn,Group(name=group_name,active=True,parents=[],roles=[role],**meta),org=org,actor="local-demo-setup")
        uid=save(conn,User(name=username,username=username,unit=root,active=True,groups=[group],**meta),org=org,actor="local-demo-setup")
        conn.execute("INSERT INTO nexora_core.credentials(person,digest,method,must_change) VALUES (%s,%s,'local',true)",(uid,digests[username]))
        event(conn,org,"local-demo-setup","demo_account_created",username)
    enforce_capacity(conn,org,{x["id"] for x in catalogue("integrated") if x["enabled"]})

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo",action="store_true",required=True)
    parser.add_argument("--db-name",choices=("nexora_db","nexora_dev"),default="nexora_db")
    parser.add_argument("--db-user",choices=("nexora_app",),default="nexora_app")
    parser.add_argument("--port",type=int,default=5432)
    args=parser.parse_args()
    if input("Only for your LOCAL SYNTHETIC development DB. Type CREATE DEMO: ")!="CREATE DEMO":return
    password=getpass.getpass("PostgreSQL password: ")
    digests={}
    for name in ("workflow.author","workflow.reviewer"):
        a=getpass.getpass(f"Initial password for {name} (12-128 characters): ")
        if a!=getpass.getpass("Repeat initial password: "):raise ValueError("Passwords differ.")
        digests[name]=hash_password(a)
    settings=Settings(db_enabled=True,db_name=args.db_name,db_user=args.db_user,db_port=args.port,db_password=password)
    with db.connect(settings) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(734191,2)")
        if db.schema_state(conn)[0]!="ready":raise ValueError("Run all migrations first.")
        org=conn.execute("SELECT id FROM nexora_core.organizations WHERE code='main'").fetchone()
        if not org:raise ValueError("Organization main not found.")
        provision(conn,org[0],digests)
    print("Created workflow.author and workflow.reviewer in main. Change each initial password at first login.")
if __name__=="__main__":
    try:main()
    except Exception as e:
        from fastapi import HTTPException
        print("Setup stopped:", e.detail if isinstance(e,HTTPException) else str(e) if isinstance(e,ValueError) else type(e).__name__)
        sys.exit(1)
