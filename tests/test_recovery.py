"""Offline image challenge and admin-verified account recovery tests."""
import base64
import os
import unittest
from unittest.mock import patch
from fastapi import HTTPException
from fastapi.testclient import TestClient
from src.nexora import captcha, db
from src.nexora.app import create_app
from src.nexora.config import Settings
from captcha_helpers import challenge

B="/api/v1/"
TEMP="Testing-only-temp-01!"
NEW="Testing-only-new-02!"
NEW2="Testing-only-reset-03!"

class CaptchaTests(unittest.TestCase):
    def test_images(self):
        title,imgs,answer=captcha.build_challenge()
        self.assertIn(title,captcha.KINDS.values())
        self.assertEqual(len(answer),3)
        self.assertEqual(len(imgs),9)
        for img in imgs:
            self.assertTrue(base64.b64decode(img.split(",")[1]).startswith(b"\x89PNG\r\n\x1a\n"))

    def test_replay_wrong_and_wrong_client(self):
        c=captcha.CaptchaStore()
        with patch("src.nexora.captcha.build_challenge",return_value=("قفل",["image"]*9,frozenset({1,3,7}))):
            token=c.issue("client")["id"]
            c.verify(token,[1,7,3],"client")
            with self.assertRaises(HTTPException):c.verify(token,[1,7,3],"client")
            token=c.issue("client")["id"]
            with self.assertRaises(HTTPException):c.verify(token,[1,3,3],"client")
            with self.assertRaises(HTTPException):c.verify(token,[1,7,3],"client")
            token=c.issue("client")["id"]
            with self.assertRaises(HTTPException):c.verify(token,[1,7,3],"other")

    def test_expiry_and_limit(self):
        c=captcha.CaptchaStore()
        with patch("src.nexora.captcha.build_challenge",return_value=("قفل",["image"]*9,frozenset({1,3,7}))):
            with patch("src.nexora.captcha.time.monotonic",return_value=1):
                token=c.issue("client")["id"]
                for _ in range(29):c.issue("client")
                with self.assertRaises(HTTPException) as error:c.issue("client")
                self.assertEqual(error.exception.status_code,429)
            with patch("src.nexora.captcha.time.monotonic",return_value=122):
                with self.assertRaises(HTTPException):c.verify(token,[1,7,3],"client")

@unittest.skipUnless(os.environ.get("NEXORA_TEST_PORT"),"Requires disposable nexora_recovery_test")
class RecoveryTests(unittest.TestCase):
    def test_recovery(self):
        settings=Settings(profile="integrated",db_enabled=True,db_name="nexora_recovery_test",db_port=int(os.environ["NEXORA_TEST_PORT"]),db_password=os.environ.get("NEXORA_TEST_PASSWORD",""))
        with patch.object(db,"MIGRATIONS",db.MIGRATIONS[:5]),patch.object(db,"VERSION",5),patch.object(db,"TABLES",db.TABLES[:39]):
            self.assertEqual(db.migrate(settings),"applied")
            with db.connect(settings) as conn:
                root=conn.execute("INSERT INTO nexora_core.units(org,name,parent) VALUES (1,'Old root',NULL) RETURNING id").fetchone()[0]
                uid=conn.execute("INSERT INTO nexora_core.people(org,name,username,unit,active) VALUES (1,'Old user','old.user',%s,true) RETURNING id",(root,)).fetchone()[0]
        self.assertEqual(db.health(settings)["schema_version"],5)
        self.assertEqual(db.health(settings)["status"],"migration_required")
        self.assertEqual(db.migrate(settings),"applied")
        self.assertEqual(db.migrate(settings),"already_applied")
        app=create_app(settings,identity_key="test-key")
        admin=TestClient(app,headers={"Authorization":"Bearer test-key","X-Nexora":"1"})
        user=TestClient(app,headers={"X-Nexora":"1"})
        other=TestClient(app,headers={"X-Nexora":"1"})
        def req(c,verb,path,expected=200,**kw):
            r=c.request(verb,B+path,**kw)
            self.assertEqual(r.status_code,expected,r.text)
            return r.json()
        snap=req(admin,"GET","identity")
        self.assertEqual(snap["users"][0]["id"],uid)
        req(admin,"POST",f"identity/users/{uid}/account",json=dict(revision=snap["revision"],reason="sample",method="local",password=TEMP))
        # Existing login must enforce challenge even via raw API.
        auth=dict(org="main",username="old.user",password=TEMP,method="local")
        req(user,"POST","auth/login",422,json=auth)
        c=challenge(user);bad={**c,"captcha_selection":[0,0,0]}
        req(user,"POST","auth/login",422,json={**auth,**bad})
        req(user,"POST","auth/login",422,json={**auth,**c})
        req(user,"POST","auth/login",json={**auth,**challenge(user)})
        req(user,"POST","auth/password",json=dict(current=TEMP,password=NEW))
        def ask(username):
            return req(other,"POST","auth/recovery/request",json=dict(org="main",username=username,**challenge(other)))
        self.assertEqual(ask("absent.user"),ask("old.user"))
        self.assertEqual(ask("old.user"),{"ok":True})
        req(other,"GET","auth/recovery/admin",401)
        req(user,"GET","auth/recovery/admin",403)
        items=req(admin,"GET","auth/recovery/admin")["items"]
        self.assertEqual(len(items),1)
        rid=items[0]["id"]
        path=f"auth/recovery/admin/{rid}/decision"
        req(admin,"POST",path,422,json=dict(approve=True,verified=False,reason="verified by personnel"))
        result=req(admin,"POST",path,json=dict(approve=True,verified=True,reason="verified by personnel"))
        code=result["code"]
        self.assertEqual(result["expires_in"],900)
        self.assertNotIn(code,str(req(admin,"GET","auth/recovery/admin")))
        with db.connect(settings) as conn:
            digest=conn.execute("SELECT code_hash FROM nexora_core.password_recovery WHERE id=%s",(rid,)).fetchone()[0]
            self.assertNotEqual(digest,code);self.assertEqual(len(digest),64)
        req(admin,"POST",path,409,json=dict(approve=True,verified=True,reason="verified again"))
        def reset(value,org="main",expected=200):
            return req(other,"POST","auth/recovery/reset",expected,json=dict(org=org,username="old.user",code=value,password=NEW2,**challenge(other)))
        reset(code,org="other",expected=422)
        reset("x"*40,expected=422)
        reset(code)
        req(user,"GET","auth/session",401)
        self.assertEqual(req(admin,"GET","auth/recovery/admin")["items"][0]["state"],"used")
        reset(code,expected=422)
        req(user,"POST","auth/login",401,json={**auth,"password":NEW,**challenge(user)})
        req(user,"POST","auth/login",json={**auth,"password":NEW2,**challenge(user)})
        # Issue a second code, expire it, and reject it.
        ask("old.user")
        rid2=req(admin,"GET","auth/recovery/admin")["items"][0]["id"]
        code2=req(admin,"POST",f"auth/recovery/admin/{rid2}/decision",json=dict(approve=True,verified=True,reason="verified by personnel"))["code"]
        with db.connect(settings) as conn:conn.execute("UPDATE nexora_core.password_recovery SET expires=now()-interval '1 minute' WHERE id=%s",(rid2,))
        reset(code2,expected=422)
        self.assertEqual(req(admin,"GET","auth/recovery/admin")["items"][0]["state"],"expired")
        ask("old.user")
        rid3=req(admin,"GET","auth/recovery/admin")["items"][0]["id"]
        req(admin,"POST",f"auth/recovery/admin/{rid3}/decision",json=dict(approve=False,verified=False,reason="request unverified"))
        self.assertEqual(req(admin,"GET","auth/recovery/admin")["items"][0]["state"],"rejected")
