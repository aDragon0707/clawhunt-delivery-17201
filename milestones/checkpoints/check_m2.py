#!/usr/bin/env python3
"""Milestone M2 checkpoint verifier (Multi-Hospital Tenant ABAC, 42 CFR Part 2 & Break-Glass)."""
import pathlib
import subprocess
import sys

TASK_ROOT = pathlib.Path(__file__).resolve().parents[2]
GRADER = TASK_ROOT / "tests" / "test_grader.py"
raise SystemExit(subprocess.run([sys.executable, "-m", "pytest", "-v", f"{GRADER}::TestM2TenantABACAndBreakGlass"]).returncode)
