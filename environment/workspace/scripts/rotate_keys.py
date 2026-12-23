#!/usr/bin/env python3
"""Migrate legacy plaintext PHI / weak password hashes and rotate KEKs."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from emr.db import get_connection  # noqa: E402
from emr.services.key_rotation import migrate_and_rotate_keys  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Migrate legacy PHI and rotate KEK")
    parser.add_argument("--migrate-all", action="store_true", help="Migrate all legacy plaintext/v1 rows to active target KEK")
    parser.add_argument("--target-version", default="v2", help="Target KEK version (default: v2)")
    parser.add_argument("--rotate-next", action="store_true", help="Generate and rotate to next KEK version")
    args = parser.parse_args()

    conn = get_connection()
    try:
        res = migrate_and_rotate_keys(
            conn,
            target_version=args.target_version if not args.rotate_next else None,
            rotate_to_next=args.rotate_next,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
    finally:
        conn.close()


if __name__ == "__main__":
    main()
