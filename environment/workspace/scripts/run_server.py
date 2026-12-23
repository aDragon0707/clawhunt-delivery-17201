#!/usr/bin/env python3
"""Run the MedVault EMR REST API server."""
from __future__ import annotations

import argparse
import pathlib
import sys

WORKSPACE_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from emr.api.server import create_server  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Run MedVault EMR HTTP server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    srv = create_server(args.host, args.port)
    print(f"[medvault] listening on http://{args.host}:{args.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
