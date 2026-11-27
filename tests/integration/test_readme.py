import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ROOT

SETUP = ("scripts/bootstrap.py", "-m pytest")


@pytest.mark.skipif(os.name == "nt", reason="README commands are written for a POSIX shell")
def test_readme_commands_run_as_written(tmp_path):
    blocks = re.findall(r"```bash\n(.*?)```", (ROOT / "README.md").read_text(), re.S)
    commands = [line for b in blocks for line in b.strip().splitlines() if line and not any(s in line for s in SETUP)]
    assert len(commands) >= 6
    (tmp_path / "lab").symlink_to(ROOT / "lab")
    (tmp_path / "tests").symlink_to(ROOT / "tests")
    (tmp_path / "scripts").symlink_to(ROOT / "scripts")
    (tmp_path / "evidence").symlink_to(ROOT / "evidence")
    (tmp_path / ".venv").symlink_to(Path(sys.executable).parent.parent)
    for cmd in commands:
        proc = subprocess.run(["bash", "-c", cmd], cwd=tmp_path, capture_output=True, text=True)
        assert proc.returncode == 0, f"{cmd}\n{proc.stdout}\n{proc.stderr}"
    check = json.loads((tmp_path / "out" / "check-001.json").read_text())
    assert check["failed"] == 0
    explain = next(c for c in commands if " explain " in c)
    assert "R1" in subprocess.run(["bash", "-c", explain], cwd=tmp_path, capture_output=True, text=True).stdout
