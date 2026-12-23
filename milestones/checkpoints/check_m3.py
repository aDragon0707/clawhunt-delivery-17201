#!/usr/bin/env python3
"""Milestone M3 checkpoint verifier (PHI Encryption, AAD, Blind Indexes, Key Rotation & Safe-Harbor)."""
import pathlib
import subprocess
import sys

TASK_ROOT = pathlib.Path(__file__).resolve().parents[2]
GRADER = TASK_ROOT / "tests" / "test_grader.py"
raise SystemExit(subprocess.run([sys.executable, "-m", "pytest", "-v", f"{GRADER}::TestM3CryptoRotationAndSafeHarbor"]).returncode)
