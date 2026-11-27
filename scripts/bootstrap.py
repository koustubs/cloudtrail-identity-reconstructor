"""Create the project venv from hash-pinned locks and install p08-trace into it."""
import argparse
import json
import os
import platform
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCKS = ("requirements-build.lock", "requirements-dev.lock")


def git(*args):
    try:
        out = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip()


def venv_python(venv_dir):
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--venv", default=".venv", help="venv directory, relative to the current directory")
    ap.add_argument("--wheels", help="folder holding the pinned wheels, for setup without an index")
    ap.add_argument("--skip-dev", action="store_true", help="install only the build tool and the package")
    args = ap.parse_args(argv)

    venv_dir = Path(args.venv).resolve()
    if not (venv_dir / "pyvenv.cfg").exists():
        venv.EnvBuilder(with_pip=True).create(venv_dir)
    py = venv_python(venv_dir)

    pip = [str(py), "-m", "pip", "install", "--disable-pip-version-check", "--quiet",
           "--require-hashes", "--no-deps", "--only-binary=:all:"]
    if args.wheels:
        pip += ["--no-index", "--find-links", str(Path(args.wheels).resolve())]
    for lock in LOCKS[:1] if args.skip_dev else LOCKS:
        subprocess.run(pip + ["-r", str(ROOT / "scripts" / lock)], check=True)

    commit = git("rev-parse", "HEAD")
    dirty = bool(git("status", "--porcelain")) if commit else None
    info_path = ROOT / "src" / "p08_trace" / "_build_info.json"
    info_path.write_text(json.dumps({"source_commit": commit, "dirty": dirty}) + "\n", encoding="utf-8")

    subprocess.run([str(py), "-m", "pip", "install", "--disable-pip-version-check", "--quiet",
                    "--no-build-isolation", "--no-deps", "--no-index", str(ROOT)], check=True)

    probe = ("import json, sys, platform, importlib.metadata as m;"
             "print(json.dumps({'python': sys.version.split()[0], 'implementation': platform.python_implementation(),"
             "'packages': {d.metadata['Name']: d.version for d in m.distributions()}}))")
    env_info = json.loads(subprocess.run([str(py), "-c", probe], capture_output=True, text=True, check=True).stdout)
    record = {
        "venv": str(venv_dir),
        "os": platform.platform(),
        "machine": platform.machine(),
        "bootstrap_python": sys.version.split()[0],
        "source_commit": commit,
        "dirty": dirty,
        **env_info,
    }
    local = ROOT / ".local"
    local.mkdir(exist_ok=True)
    (local / "toolchain.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    sys.stdout.write(f"venv ready at {venv_dir}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
