#!/usr/bin/env python3
"""Contract checks for the synthetic discovery fixture; no network or actions."""
import copy
import json
import sys
from datetime import datetime
from pathlib import Path

def fail_if(condition, message):
    if condition:
        raise ValueError(message)

def collect_refs(value):
    """Only fields explicitly defined as entity references."""
    refs = []
    for k, v in value.items():
        if k in {"asset_id", "service_id", "evidence_id", "authorization_id"}:
            refs.append(v)
        if k in {"service_ids", "refs", "scope"}:
            refs.extend(v)
    return refs

def validate(d):
    fail_if(d.get("environment") != "synthetic", "Only synthetic fixtures allowed")
    all_objects = d["records"] + d["objects"]
    keyed = {x["id"]: x for x in all_objects}
    fail_if(len(keyed) != len(all_objects), "Duplicate entity IDs")
    sources = {x["id"]: x for x in d["sources"]}
    fail_if(len(sources) != len(d["sources"]), "Duplicate source IDs")
    external = set()
    now = datetime.fromisoformat(d["as_of"].replace("Z", "+00:00"))
    for r in d["records"]:
        fail_if(r["source_id"] not in sources, "Unknown source")
        key = (r["source_id"], r["external_id"])
        fail_if(key in external, "Duplicate external identity")
        external.add(key)
        receipt = datetime.fromisoformat(r["received_at"].replace("Z", "+00:00"))
        age = (now - receipt).total_seconds()
        fail_if(age < 0, "Receipt is in the future")
        fail_if(age > sources[r["source_id"]]["freshness_seconds"], "Fixture record stale")
        for ref in collect_refs(r["data"]):
            fail_if(ref not in keyed, "Unknown record relationship")
    for obj in d["objects"]:
        fail_if(obj.get("synthetic") is not True, "Non-synthetic object")
        for ref in collect_refs(obj):
            fail_if(ref not in keyed, "Unknown object relationship")
    for relation in d["relations"]:
        fail_if(relation["from"] not in keyed or relation["to"] not in keyed, "Broken graph edge")
    for handoff in d["handoffs"]:
        fail_if(any(x not in keyed for x in handoff["objects"]), "Broken handoff")
    traffic = keyed["MET-001"]["data"]
    for baseline, delta in [
        ("month_comparable_hour_mean", "delta_month_percent"),
        ("previous_day_same_hour_count", "delta_previous_day_percent"),
        ("previous_hour_count", "delta_previous_hour_percent")
    ]:
        fail_if(traffic[baseline] <= 0, "Invalid comparison baseline")
        calculated = (traffic["current_count"] / traffic[baseline] - 1) * 100
        fail_if(abs(calculated - traffic[delta]) > 0.015, "Traffic delta inconsistent")
    fail_if(keyed["AI-001"]["confidence"] is not None, "A mock analysis cannot claim confidence")
    fail_if(keyed["LAB-001"]["status"] != "sample_not_executed", "Lab must not claim execution")
    fail_if(keyed["APR-001"]["status"] != "pending", "Fixture must not authorize action")
    fail_if(keyed["CHG-001"]["status"] != "blocked_pending_approval", "Sensitive action not blocked")
    fail_if(keyed["RET-001"]["status"] != "not_run", "Retest must not claim execution")
    return len(d["records"]), len(d["objects"]), len(d["handoffs"])

def self_test(d):
    cases = [
        ("duplicate ID", lambda x: x["records"].append(copy.deepcopy(x["records"][0]))),
        ("missing ref", lambda x: x["relations"][0].update(to="MISSING")),
        ("bad source", lambda x: x["records"][0].update(source_id="MISSING")),
        ("incorrect delta", lambda x: next(r for r in x["records"] if r["id"]=="MET-001")["data"].update(delta_month_percent=5)),
        ("unapproved action", lambda x: next(r for r in x["objects"] if r["id"]=="CHG-001").update(status="executed")),
        ("fake AI confidence", lambda x: next(r for r in x["objects"] if r["id"]=="AI-001").update(confidence=0.9)),
        ("stale source", lambda x: x["records"][0].update(received_at="2026-12-15T00:00:00Z"))
    ]
    for name, mutate in cases:
        bad = copy.deepcopy(d)
        mutate(bad)
        try:
            validate(bad)
        except ValueError:
            print("PASS negative:", name)
        else:
            raise RuntimeError("Negated fixture accepted: " + name)

if __name__ == "__main__":
    default = Path(__file__).resolve().parents[1] / "fixtures" / "mock" / "v1" / "scenario.json"
    path = Path(sys.argv[1]) if len(sys.argv)>1 else default
    data = json.loads(path.read_text(encoding="utf-8"))
    counts = validate(data)
    print("PASS fixture:", counts, "(records, objects, handoffs)")
    self_test(data)
