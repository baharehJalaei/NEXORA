"""Build a target-specific, checksummed offline NEXORA development ZIP."""
from pathlib import Path
import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("soc", "hardening", "pentest", "grc")
PROFILES = ("core", *MODULES, "integrated")
def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
def target():
    return {"os": platform.system(), "arch": platform.machine().lower(),
            "python": f"{sys.version_info.major}.{sys.version_info.minor}"}
def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)
def copy_file(source, destination):
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"Missing/symlink input: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
def copy_files(source, dest, suffixes):
    for p in sorted(source.rglob("*")):
        if p.is_file() and p.suffix in suffixes and "__pycache__" not in p.parts:
            if any(parent.is_symlink() for parent in (p, *p.parents) if parent == source or source in parent.parents):
                raise ValueError("Symlink in source")
            copy_file(p, dest / p.relative_to(source))
def lock_wheels(wheelhouse):
    """The resolved closure is pinned and each wheel hashed for offline pip."""
    lines = []
    seen = set()
    for p in sorted(wheelhouse.glob("*.whl")):
        name, version, *_ = p.name.split("-")
        name = name.replace("_", "-").lower()
        if name in seen:
            raise ValueError(f"Multiple resolved wheels for {name}")
        seen.add(name)
        lines.append(f"{name}=={version} --hash=sha256:{digest(p)}")
    if not lines:
        raise ValueError("Empty wheelhouse")
    return "\n".join(lines)+"\n"
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="core")
    parser.add_argument("--output", type=Path, required=True, help="New ZIP path")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.suffix.lower() != ".zip" or output.exists():
        parser.error("Choose a new .zip file")
    from_version = (ROOT / "src/nexora/__init__.py").read_text(encoding="utf-8").split('VERSION = "')[1].split('"')[0]
    npm = shutil.which("npm.cmd" if platform.system()=="Windows" else "npm")
    if npm is None:
        parser.error("Node/npm required only on the build machine")
    output.parent.mkdir(parents=True, exist_ok=True)
    # npm ci uses the committed package lock. The build host may use an approved mirror.
    run(npm, "ci", cwd=ROOT/"frontend")
    run(npm, "run", "build", cwd=ROOT/"frontend")
    chosen = MODULES if args.profile == "integrated" else (() if args.profile == "core" else (args.profile,))
    with tempfile.TemporaryDirectory(prefix="nexora-build-") as tmp:
        stage = Path(tmp)/"NEXORA"
        stage.mkdir()
        runtime = ROOT/"src/nexora"
        core = stage/"src/nexora"
        for p in sorted(runtime.glob("*.py")):
            copy_file(p, core/p.name)
        copy_files(runtime/"migrations", core/"migrations", {".sql"})
        copy_file(runtime/"plugins/__init__.py", core/"plugins/__init__.py")
        for module in chosen:
            for filename in ("__init__.py", "manifest.json", "workspace.py"):
                if not (runtime/"plugins"/module/filename).is_file():
                    raise ValueError(f"Missing module package: {module}/{filename}")
            copy_files(runtime/"plugins"/module, core/"plugins"/module, {".py", ".json"})
        # The frontend build is strictly generated, not the development tree.
        for p in sorted((ROOT/"frontend/dist").rglob("*")):
            if p.is_file():
                copy_file(p, stage/"frontend/dist"/p.relative_to(ROOT/"frontend/dist"))
        copy_file(ROOT/"fixtures/mock/v1/scenario.json",stage/"fixtures/mock/v1/scenario.json")
        copy_file(ROOT/"deploy/install_offline.py",stage/"install_offline.py")
        copy_file(ROOT/"deploy/OFFLINE_README_FA.md",stage/"README_FA.md")
        wheels=stage/"wheelhouse";wheels.mkdir()
        run(sys.executable,"-m","pip","download","--only-binary=:all:","--dest",str(wheels),"-r",str(ROOT/"requirements.txt"))
        (stage/"requirements.lock").write_text(lock_wheels(wheels),encoding="utf-8")
        files={p.relative_to(stage).as_posix():digest(p) for p in sorted(stage.rglob("*")) if p.is_file()}
        manifest={"format":1,"product":"NEXORA","version":from_version,"profile":args.profile,
                  "target":target(),"modules":["core",*chosen],"files":files}
        (stage/"bundle-manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
        # No secrets, .venv, node_modules, .git, or customer data in the explicit allowlist.
        try:
            with zipfile.ZipFile(output,"x",compression=zipfile.ZIP_DEFLATED) as z:
                for p in sorted(stage.rglob("*")):
                    if p.is_file():
                        z.write(p,"NEXORA/"+p.relative_to(stage).as_posix())
            print(f"ZIP: {output}\nSHA256: {digest(output)}\nTarget: {target()}\nProfile: {args.profile}")
        except BaseException:
            output.unlink(missing_ok=True)
            raise
if __name__=="__main__":
    main()
