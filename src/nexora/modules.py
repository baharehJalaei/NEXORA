"""Trusted bundled manifests. Installed != selected != enabled != operational."""
import importlib
import json
from pathlib import Path
from . import VERSION
from .config import PROFILES

PLUGIN_ROOT = Path(__file__).parent / "plugins"
CORE_API_MAJOR = 1
MODULES = {
    "soc": "تحلیل و پاسخ امنیتی",
    "hardening": "سخت‌سازی و اصلاح",
    "pentest": "ارزیابی و آزمون نفوذ",
    "grc": "حاکمیت، ریسک و انطباق",
}

def read_manifest(module_id, root=PLUGIN_ROOT):
    """Only these build-time IDs are trusted; reject malformed/incompatible manifests."""
    if module_id not in MODULES:
        return None, "unknown"
    path = root / module_id / "manifest.json"
    if not path.is_file():
        return None, "not_installed"
    try:
        m = json.loads(path.read_text(encoding="utf-8"))
        if (m["id"] != module_id or type(m["core_api_major"]) is not int or
            m["core_api_major"] != CORE_API_MAJOR or m["depends_on"] != ["core"] or
            m["endpoint"] != f"/api/v1/workspace/{module_id}" or
            m["maturity"] != "scaffold" or
            not isinstance(m["description"], str) or not m["description"] or
            m["permissions"] != [f"{module_id}.workspace.read"] or
            m["migration"] != "none" or m["capabilities"] != ["workspace_metadata"] or
            not isinstance(m["version"], str) or not m["version"] or
            not isinstance(m["workflow"], list) or not all(isinstance(s, str) for s in m["workflow"]) or
            not (root / module_id / "workspace.py").is_file()):
            return None, "incompatible"
        return m, "ready"
    except (OSError, ValueError, KeyError, TypeError):
        return None, "invalid_manifest"

def catalogue(profile, root=PLUGIN_ROOT):
    if profile not in PROFILES:
        raise ValueError("Invalid profile")
    rows = [dict(id="core", name="هسته مشترک",
                 description="سلامت، هویت، کاتالوگ، فرایند، مسئولیت و ریسک پایه", version=VERSION,
                 implemented=True, maturity="scaffold", depends_on=[], selected=True,
                 installed=True, enabled=True, operational=False, health="ready",
                 permissions=[], workflow=[], migration="005_governance")]
    for key, name in MODULES.items():
        m, state = read_manifest(key, root)
        selected = profile in (key, "integrated")
        installed = m is not None
        enabled = selected and installed
        rows.append(dict(id=key, name=name, description=m["description"] if m else "بسته ماژول نصب نشده یا سازگار نیست",
                         version=m["version"] if m else None, implemented=False,
                         maturity="scaffold" if installed else "absent", depends_on=["core"],
                         selected=selected, installed=installed, enabled=enabled,
                         operational=False, health=state if not installed else ("ready" if enabled else "disabled"),
                         permissions=m.get("permissions", []) if m else [],
                         workflow=m.get("workflow", []) if m else [],
                         migration=m.get("migration", "none") if m else "none"))
    return rows

def unavailable_selected(profile, root=PLUGIN_ROOT):
    return [m["id"] for m in catalogue(profile, root) if m["selected"] and not m["enabled"]]

def workspace(module_id, profile):
    row = next((r for r in catalogue(profile) if r["id"] == module_id and r["id"] != "core"), None)
    if not row or not row["enabled"]:
        return None
    # ID comes from the fixed trusted catalogue, not a path or uploaded code.
    result = importlib.import_module(f".plugins.{module_id}.workspace", package=__package__).overview()
    return dict(result, name=row["name"], workflow=row["workflow"], version=row["version"], health=row["health"])
