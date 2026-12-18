"""Executable offline prototype tests; not system acceptance."""
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / "tools"))
from design_probe import (DESIGN,FIXTURE,modules_valid,allowed,origin_allowed,manual_write,
                          freshness,select_value,IngestProbe,handoff_state,lab_action_allowed,closure_allowed)

NOW = "2026-12-18T10:30:00Z"


class DesignTests(unittest.TestCase):
    def test_all_profiles_standalone(self):
        for profile in DESIGN["profiles"].values():
            self.assertTrue(modules_valid(profile))
        self.assertFalse(modules_valid(["soc"]))
        self.assertFalse(modules_valid(["core","unknown"]))

    def test_allow_scope(self):
        self.assertTrue(allowed(["soc_analysts"],["core","soc"],"soc","read","SVC-001","asset.status"))

    def test_default_deny(self):
        self.assertFalse(allowed(["other"],["core","soc"],"soc","read","SVC-001","asset.status"))

    def test_out_of_scope(self):
        self.assertFalse(allowed(["soc_analysts"],["core","soc"],"soc","read","SVC-002","asset.status"))

    def test_deny_overrides(self):
        self.assertFalse(allowed(["soc_analysts","restricted"],["core","soc"],"soc","read","SVC-001","service.owner"))

    def test_disabled_module(self):
        self.assertFalse(allowed(["soc_analysts"],["core"],"soc","read","SVC-001","asset.status"))

    def test_manual_field_can_write(self):
        self.assertTrue(manual_write(["service_owners"],["core"],"SVC-001","service.description"))

    def test_api_field_cannot_write_even_with_policy(self):
        self.assertFalse(manual_write(["service_owners"],["core"],"SVC-001","asset.status"))
        self.assertTrue(origin_allowed("asset.status","api","SRC-ASSET"))
        self.assertFalse(origin_allowed("asset.status","api","SRC-MON"))

    def test_ai_not_source_of_truth(self):
        self.assertFalse(origin_allowed("service.description","ai"))

    def test_freshness(self):
        self.assertEqual(freshness("2026-12-18T10:20:00Z",NOW,600),"fresh")
        self.assertEqual(freshness("2026-12-18T10:19:59Z",NOW,600),"stale")
        self.assertEqual(freshness("2026-12-18T10:31:00Z",NOW,600),"invalid_future")

    def test_utc_required(self):
        with self.assertRaises(ValueError):
            freshness("2026-12-18T10:20:00",NOW,600)

    def test_repeat_identity(self):
        p = IngestProbe()
        a = p.put("SRC","asset","123","e1",{"status":"active"})
        self.assertEqual(p.put("SRC","asset","123","e1",{"status":"active"}),("duplicate",a[1]))
        self.assertEqual(p.put("SRC","asset","123","e2",{"status":"inactive"}),("existing",a[1]))
        self.assertEqual(len(p.objects),1)

    def test_replay_conflict(self):
        p = IngestProbe()
        p.put("SRC","asset","123","e1",{"status":"active"})
        self.assertEqual(p.put("SRC","asset","123","e1",{"status":"inactive"})[0],"conflict")

    def test_source_type_identity_independent(self):
        p = IngestProbe()
        a = p.put("SRC","asset","123","e1",{})[1]
        b = p.put("SRC","service","123","e2",{})[1]
        self.assertNotEqual(a,b)

    def sample(self, source, value, *, time="2026-12-18T10:29:00Z", origin="api"):
        return {"source":source,"value":value,"received_at":time,"freshness_seconds":300,"origin":origin}

    def test_source_precedence(self):
        a,b = self.sample("SRC-SVC","A"),self.sample("SRC-ASSET","B")
        self.assertEqual(select_value("service.owner",a,b,NOW),"retain")
        self.assertEqual(select_value("service.owner",b,a,NOW),"accept")

    def test_manual_fallback_no_overwrite(self):
        api = self.sample("SRC-SVC","A")
        manual = self.sample(None,"B",origin="manual")
        self.assertEqual(select_value("service.owner",api,manual,NOW),"retain")
        self.assertEqual(select_value("service.owner",None,manual,NOW),"accept")
        stale = self.sample("SRC-SVC","A",time="2026-12-18T09:00:00Z")
        self.assertEqual(select_value("service.owner",stale,manual,NOW),"accept")

    def test_stale_data(self):
        stale = self.sample("SRC-SVC","A",time="2026-12-18T09:00:00Z")
        self.assertEqual(select_value("service.owner",None,stale,NOW),"rejected_stale")

    def test_same_timestamp_conflict(self):
        a,b = self.sample("SRC-SVC","A"),self.sample("SRC-SVC","B")
        self.assertEqual(select_value("service.owner",a,b,NOW),"conflict")
        self.assertEqual(select_value("service.owner",a,a,NOW),"duplicate")

    def test_handoff_offline_module(self):
        self.assertEqual(handoff_state("soc","pentest",["incident","asset","service"],["core","soc"]),"waiting_module")

    def test_handoff_missing_evidence(self):
        self.assertEqual(handoff_state("pentest","grc",["finding","service"],["core","pentest","grc"]),"rejected_missing_contract")

    def test_handoff_pending_not_accepted(self):
        self.assertEqual(handoff_state("pentest","grc",["finding","evidence","service"],["core","pentest","grc"]),"pending")

    def gate(self):
        action = {"environment":"lab","package_hash":"pkg-v1","target_hash":"scope-v1","evidence_hash":"ev-v1"}
        approval = dict(action,type="human",decision="approved",actor="owner-1",reason="synthetic unit test",
                        issued_at="2026-12-18T10:00:00Z",expires_at="2026-12-18T11:00:00Z")
        cases = {k:"pass" for k in DESIGN["action_gate"]["required_lab_cases"]}
        return action,approval,cases

    def apply_gate(self, action,approval,cases,executor="engineer-1",**kw):
        opts = {"precheck":True,"rollback_ready":True}
        opts.update(kw)
        return lab_action_allowed(action,approval,cases,NOW,executor,**opts)

    def test_action_valid_synthetic_only(self):
        self.assertTrue(self.apply_gate(*self.gate()))

    def test_action_human_required(self):
        action,ap,cases = self.gate()
        ap["type"] = "ai"
        self.assertFalse(self.apply_gate(action,ap,cases))

    def test_action_lost_scope(self):
        action,ap,cases = self.gate()
        action["target_hash"] = "other"
        self.assertFalse(self.apply_gate(action,ap,cases))

    def test_action_lab_failure(self):
        action,ap,cases = self.gate()
        cases["rollback"]="fail"
        self.assertFalse(self.apply_gate(action,ap,cases))

    def test_action_expired(self):
        action,ap,cases = self.gate()
        ap["expires_at"]=NOW
        self.assertFalse(self.apply_gate(action,ap,cases))

    def test_action_separation(self):
        self.assertFalse(self.apply_gate(*self.gate(),executor="owner-1"))

    def test_action_no_production(self):
        action,ap,cases = self.gate()
        action["environment"]=ap["environment"]="production"
        self.assertFalse(self.apply_gate(action,ap,cases))

    def test_action_precheck_and_rollback(self):
        self.assertFalse(self.apply_gate(*self.gate(),precheck=False))
        self.assertFalse(self.apply_gate(*self.gate(),rollback_ready=False))

    def test_closure(self):
        self.assertTrue(closure_allowed("pass","pass","confirmed","approved","owner-1",["EVD-1"]))
        self.assertFalse(closure_allowed("not_run","pass","confirmed","approved","owner-1",["EVD-1"]))
        self.assertFalse(closure_allowed("pass","pass","confirmed","approved","owner-1",[]))
        self.assertFalse(closure_allowed("pass","pass","confirmed","pending","owner-1",["EVD-1"]))

    def test_fixture_not_operational_execution(self):
        f=json.loads(FIXTURE.read_text(encoding="utf-8"))
        by_id={o["id"]:o for o in f["objects"]}
        self.assertEqual(f["environment"],"synthetic")
        self.assertEqual(by_id["AI-001"]["status"],"mock_not_executed")
        self.assertEqual(by_id["CHG-001"]["status"],"blocked_pending_approval")
        self.assertFalse(closure_allowed(by_id["RET-001"]["status"],"not_run","unknown","pending",None,[]))


if __name__ == "__main__":
    unittest.main()
