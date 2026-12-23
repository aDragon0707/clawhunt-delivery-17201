#!/usr/bin/env python3
"""Milestone M1 checkpoint verifier (Authentication, Privilege Protection, SQLi & Path Boundaries)."""
import pathlib
import subprocess
import sys

TASK_ROOT = pathlib.Path(__file__).resolve().parents[2]
GRADER = TASK_ROOT / "tests" / "test_grader.py"
raise SystemExit(subprocess.run([sys.executable, "-m", "pytest", "-v", f"{GRADER}::TestM1AuthAndInjection"]).returncode)
