"""AC4: no hardcoded secrets in the repo, plus a reverse control proving the
scanner actually detects a planted fake secret.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCANNER = ROOT / "scripts" / "check_no_hardcoded_secrets.py"


def _run(args):
    return subprocess.run(
        [sys.executable, str(SCANNER)] + args,
        capture_output=True, text=True, cwd=str(ROOT),
    )


def test_ac4_repo_has_no_hardcoded_secrets():
    # Exclude the reverse-control fixture dir so only real files are judged.
    proc = _run(["--root", ".", "--exclude-fixtures"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "findings=0" in proc.stdout


def test_ac4_reverse_control_detects_planted_secret():
    plant_dir = ROOT / "tests" / "fixtures" / "reverse_control"
    plant_dir.mkdir(parents=True, exist_ok=True)
    plant = plant_dir / "planted_fake_secret.py"
    # A clearly fake, deliberately-invalid token for reverse control only.
    fake = "AKIA" + "FAKEFAKEFAKEFAKE"  # 4 + 16 = 20 chars, matches aws shape
    plant.write_text("EXAMPLE_ONLY = %r\n" % fake, encoding="utf-8")
    try:
        proc = _run(["--root", "."])  # include fixtures
        assert proc.returncode == 1, proc.stdout
        assert "findings=1" in proc.stdout, proc.stdout
        assert "aws_access_key" in proc.stdout
    finally:
        plant.unlink(missing_ok=True)
        # Remove the now-empty fixture directory so a committed tree stays clean.
        for parent in (plant_dir, plant_dir.parent):
            try:
                parent.rmdir()
            except OSError:
                pass
