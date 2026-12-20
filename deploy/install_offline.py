"""Install a verified extracted NEXORA bundle without package servers."""
from pathlib import Path, PurePosixPath
import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent
def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()
def target():
    return {"os":platform.system(),"arch":platform.machine().lower(),
            "python":f"{sys.version_info.major}.{sys.version_info.minor}"}
def verify(root=ROOT, check_target=True):
    m=json.loads((root/"bundle-manifest.json").read_text(encoding="utf-8"))
    if m["format"]!=1 or m["product"]!="NEXORA":
        raise ValueError("Invalid bundle manifest")
    if check_target and m["target"]!=target():
        raise ValueError(f"Incompatible bundle target: expected {m['target']}; actual {target()}")
    expected=m["files"]
    if not isinstance(expected,dict) or not expected:
        raise ValueError("Empty file manifest")
    for rel, sha in expected.items():
        p=PurePosixPath(rel)
        if p.is_absolute() or ".." in p.parts or "\\" in rel or ":" in rel:
            raise ValueError("Unsafe bundle path")
        f=root.joinpath(*p.parts)
        if any(parent.is_symlink() for parent in (f,*f.parents) if parent==root or root in parent.parents):
            raise ValueError(f"Symlink: {rel}")
        if not f.is_file() or digest(f)!=sha:
            raise ValueError(f"Missing or modified file: {rel}")
    # Generated local runtime dirs are not source bundle contents.
    actual={p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()
            and p.relative_to(root).parts[0] not in (".venv","local-data")
            and "__pycache__" not in p.relative_to(root).parts
            and p.name!="bundle-manifest.json"}
    if actual!=set(expected):
        raise ValueError("Unexpected files in bundle; use a clean extraction")
    return m
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--verify-only",action="store_true")
    args=p.parse_args()
    m=verify()
    print("Bundle integrity OK:",m["version"],m["profile"])
    if args.verify_only:
        return
    envdir=ROOT/".venv"
    if envdir.exists():
        raise SystemExit("Environment already exists. Use a clean extraction for a new installation.")
    # No system install, admin privileges, or database changes.
    venv.EnvBuilder(with_pip=True).create(envdir)
    python=envdir/("Scripts/python.exe" if os.name=="nt" else "bin/python")
    env=os.environ.copy()
    # Ignore ambient pip settings and remote indexes. Explicit local wheelhouse only.
    env={k:v for k,v in env.items() if not k.startswith("PIP_")}
    env["PIP_CONFIG_FILE"]=os.devnull
    subprocess.run([str(python),"-m","pip","install","--no-index","--only-binary=:all:",
                    "--disable-pip-version-check","--require-hashes","--find-links",str(ROOT/"wheelhouse"),
                    "-r",str(ROOT/"requirements.lock")],cwd=ROOT,env=env,check=True)
    subprocess.run([str(python),"-m","pip","check"],cwd=ROOT,env=env,check=True)
    print("Offline install complete. Run:")
    print(f'"{python}" -m src.nexora.cli --profile {m["profile"]}')
if __name__=="__main__":
    main()
