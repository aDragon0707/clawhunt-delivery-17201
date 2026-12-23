#!/usr/bin/env python3
"""Milestone M4 checkpoint verifier (Tamper-Evident Audit Chain, Triggers & Clinical Regression)."""
import pathlib
import subprocess
import sys

TASK_ROOT = pathlib.Path(__file__).resolve().parents[2]
GRADER = TASK_ROOT / "tests" / "test_grader.py"
raise SystemExit(subprocess.run([sys.executable, "-m", "pytest", "-v", f"{GRADER}::TestM4AuditChainAndEndToEnd"]).returncode)
