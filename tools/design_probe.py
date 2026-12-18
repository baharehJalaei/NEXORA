"""Offline design-rule probe; synthetic only. Not a production auth, workflow or execution engine."""
from datetime import datetime
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DESIGN = json.loads((ROOT / "contracts/v1/design.json").read_text(encoding="utf-8"))
FIXTURE = ROOT / "fixtures/mock/v1/scenario.json"


def modules_valid(active):
    active = set(active)
    return "core" in active and all(
        m in DESIGN["modules"] and set(DESIGN["modules"][m]["required"]) <= active
        for m in active
    )


def allowed(groups, active, module, action, scope, field, policies=None):
    """Single-field, single-scope direct membership prototype. Default deny."""
    if not groups or not modules_valid(active) or module not in active:
        return False
    if isinstance(groups, str):
        return False
    policies = DESIGN["group_policy_examples"] if policies is None else policies
    rules = [r for r in policies if r["group"] in groups and r["module"] == module
             and r["action"] == action and r["scope"] == scope and field in r["fields"]]
    return not any(r["effect"] == "deny" for r in rules) and any(r["effect"] == "allow" for r in rules)


def origin_allowed(field, origin, source=None):
    rule = DESIGN["field_examples"].get(field)
    if not rule or origin == "ai":
        return False
    if origin == "manual":
        return rule["mode"] in ("manual", "hybrid") and source is None
    if origin == "api":
        return rule["mode"] in ("api", "hybrid") and source in rule["sources"]
    return False


def manual_write(groups, active, scope, field):
    return allowed(groups, active, "core", "write", scope, field) and origin_allowed(field,"manual")


def utc(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset().total_seconds() != 0:
        raise ValueError("UTC timestamp required")
    return dt


def freshness(received, as_of, seconds):
    gap = (utc(as_of) - utc(received)).total_seconds()
    if gap < 0:
        return "invalid_future"
    return "fresh" if gap <= seconds else "stale"


def select_value(field, current, incoming, as_of):
    """Return choice, not persistence. Conflicts preserve current. Sources may use equal ranks."""
    def rank(row):
        rule = DESIGN["field_examples"][field]
        return rule["sources"].get(row.get("source"), 10**6)
    if not origin_allowed(field, incoming["origin"], incoming.get("source")):
        return "rejected_origin"
    if freshness(incoming["received_at"], as_of, incoming["freshness_seconds"]) != "fresh":
        return "rejected_stale"
    if current is None:
        return "accept"
    cr, ir = rank(current), rank(incoming)
    existing_fresh = freshness(current["received_at"], as_of, current["freshness_seconds"]) == "fresh"
    # Manual fallback allowed only in absence of fresh, authoritative API data.
    if incoming["origin"] == "manual" and current["origin"] == "api" and existing_fresh:
        return "retain"
    if current.get("source") == incoming.get("source") and current["origin"] == incoming["origin"]:
        if utc(incoming["received_at"]) < utc(current["received_at"]):
            return "retain"
        if utc(incoming["received_at"]) == utc(current["received_at"]):
            return "duplicate" if current["value"] == incoming["value"] else "conflict"
        return "accept"
    if not existing_fresh or ir < cr:
        return "accept"
    if ir > cr:
        return "retain"
    return "conflict" if incoming["value"] != current["value"] else "retain"


class IngestProbe:
    """In-memory replay proof (no durability, no network)."""
    def __init__(self):
        self.events = {}
        self.objects = {}

    def put(self, source, kind, external, event, data):
        if not all(isinstance(v, str) and v for v in (source,kind,external,event)):
            raise ValueError("missing identity")
        event_key = (source,event)
        key = (source,kind,external)
        digest = hashlib.sha256(json.dumps([key,data], sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        if event_key in self.events:
            return ("duplicate" if self.events[event_key][0] == digest else "conflict", self.events[event_key][1])
        # Do not silently overwrite record on replay with a different event body:
        # timestamp/source precedence is intentionally outside this identity proof.
        if key in self.objects:
            obj_id = self.objects[key]
            self.events[event_key] = (digest,obj_id)
            return "existing",obj_id
        obj_id = f"object-{len(self.objects)+1}"
        self.objects[key] = obj_id
        self.events[event_key] = (digest,obj_id)
        return "created",obj_id


def handoff_state(sender, receiver, obj_types, active):
    if not modules_valid(active) or sender not in active:
        return "rejected_sender"
    spec = next((h for h in DESIGN["handoff_types"] if h["from"] == sender and h["to"] == receiver), None)
    if not spec or not set(spec["required_types"]) <= set(obj_types):
        return "rejected_missing_contract"
    return "pending" if receiver in active else "waiting_module"


def lab_action_allowed(action, approval, cases, now, executor, *, precheck, rollback_ready):
    """Pure synthetic gate: no implementation of execution, signature or auth."""
    gate = DESIGN["action_gate"]
    if action.get("environment") != gate["required_environment"] or precheck is not True or rollback_ready is not True:
        return False
    if not all(cases.get(k) == "pass" for k in gate["required_lab_cases"]):
        return False
    if approval.get("type") != "human" or approval.get("decision") != "approved":
        return False
    actor = approval.get("actor")
    if not actor or not executor or actor == executor or not approval.get("reason"):
        return False
    for field in ("environment","package_hash","target_hash","evidence_hash"):
        if not action.get(field) or approval.get(field) != action[field]:
            return False
    try:
        return utc(approval["issued_at"]) <= utc(now) < utc(approval["expires_at"])
    except (ValueError, KeyError, TypeError):
        return False


def closure_allowed(retest, verification, monitoring, decision, actor, evidence_ids):
    expected = DESIGN["action_gate"]["closure"]
    return bool(actor and evidence_ids and retest == expected["retest"]
                and verification == expected["verification"] and monitoring == expected["monitoring"]
                and decision == expected["decision"])


def report():
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    active = DESIGN["profiles"]["integrated"]
    assert fixture["environment"] == "synthetic"
    assert all(modules_valid(p) for p in DESIGN["profiles"].values())
    by_id = {o["id"]:o for o in fixture["records"] + fixture["objects"]}
    results = [{"from":h["from_module"],"to":h["to_module"],
                "state":handoff_state(h["from_module"],h["to_module"],
                    [by_id[i]["type"] for i in h["objects"]],active)} for h in fixture["handoffs"]]
    # The fixture contains pending/never-executed stages, never infer operational success.
    assert all(r["state"] == "pending" for r in results)
    print(json.dumps({"scenario":fixture["scenario_id"],"mode":"synthetic_design_only",
                     "valid_profiles":list(DESIGN["profiles"]), "handoffs":results,
                     "ai":by_id["AI-001"]["status"],"lab":by_id["LAB-001"]["status"],
                     "change":by_id["CHG-001"]["status"],"retest":by_id["RET-001"]["status"],
                     "report":by_id["REP-001"]["status"]}, ensure_ascii=False,indent=2))


if __name__ == "__main__":
    report()
