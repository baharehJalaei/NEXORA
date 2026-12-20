import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from src.nexora.app import create_app
from src.nexora.config import Settings
from src.nexora.modules import catalogue, read_manifest, unavailable_selected, PLUGIN_ROOT

class ModuleRegistry(unittest.TestCase):
    def test_core_only_disables_workspaces(self):
        client=TestClient(create_app(Settings(profile="core")))
        for key in ("soc","hardening","pentest","grc"):
            self.assertEqual(client.get("/api/v1/workspace/"+key).status_code,404)

    def test_independent_profile(self):
        for key in ("soc","hardening","pentest","grc"):
            client=TestClient(create_app(Settings(profile=key)))
            rows=client.get("/api/v1/modules").json()["modules"]
            self.assertEqual({r["id"] for r in rows if r["enabled"]},{"core",key})
            r=client.get("/api/v1/workspace/"+key)
            self.assertEqual(r.status_code,200)
            self.assertFalse(r.json()["operational"])
            for other in ("soc","hardening","pentest","grc"):
                if other!=key:
                    self.assertEqual(client.get("/api/v1/workspace/"+other).status_code,404)

    def test_integrated(self):
        client=TestClient(create_app(Settings(profile="integrated")))
        self.assertEqual(sum(m["enabled"] for m in client.get("/api/v1/modules").json()["modules"]),5)
        for key in ("soc","hardening","pentest","grc"):
            self.assertEqual(client.get("/api/v1/workspace/"+key).status_code,200)

    def test_missing_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.assertEqual(unavailable_selected("soc",root),["soc"])
            self.assertEqual(unavailable_selected("core",root),[])
            self.assertEqual(sum(r["installed"] for r in catalogue("core",root)),1)

    def test_invalid_manifest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); d=root/"soc";d.mkdir()
            (d/"workspace.py").write_text("",encoding="utf-8")
            (d/"manifest.json").write_text('{"id":"wrong"}',encoding="utf-8")
            self.assertIsNone(read_manifest("soc",root)[0])
            self.assertEqual(unavailable_selected("soc",root),["soc"])

    def test_invalid_module_id(self):
        self.assertEqual(read_manifest("../core",PLUGIN_ROOT),(None,"unknown"))
        self.assertEqual(TestClient(create_app(Settings(profile="integrated"))).get("/api/v1/workspace/not-real").status_code,404)

    def test_missing_selected_fails_startup(self):
        with patch("src.nexora.app.unavailable_selected",return_value=["soc"]):
            with self.assertRaises(ValueError):
                create_app(Settings(profile="soc"))

    def test_readonly_no_mutation_endpoint(self):
        c=TestClient(create_app(Settings(profile="soc")))
        self.assertEqual(c.post("/api/v1/modules/soc",json={"enabled":False}).status_code,405)
