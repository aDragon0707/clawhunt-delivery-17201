#!/usr/bin/env python3
"""Initialize or reset the synthetic MedVault EMR SQLite database."""
from __future__ import annotations

import argparse
import pathlib
import sys

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from emr.config import get_db_path, get_exports_dir, get_log_path  # noqa: E402
from emr.db import get_connection  # noqa: E402
from emr.seed import seed_database  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize MedVault EMR database")
    parser.add_argument("--force", action="store_true", help="Remove existing DB and re-seed from scratch")
    args = parser.parse_args()

    db_path = get_db_path()
    if args.force and db_path.exists():
        db_path.unlink()
    if args.force:
        exp_dir = get_exports_dir()
        for f in exp_dir.glob("*"):
            if f.is_file():
                f.unlink()
        log_p = get_log_path()
        if log_p.exists():
            log_p.unlink()

    conn = get_connection(db_path)
    try:
        seed_database(conn, force_keyring=args.force)
        cnt = conn.execute("SELECT COUNT(*) AS c FROM patients").fetchone()["c"]
        print(f"[init_db] Seeded {db_path} with {cnt} synthetic patients.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
