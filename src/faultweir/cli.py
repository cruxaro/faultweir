import argparse
import os
import sqlite3
import sys
from pathlib import Path

from waitress import serve

from .analysis import Policy
from .otlp import InputError, canonical
from .store import Store
from .web import app_for


def main():
    parser = argparse.ArgumentParser(prog="faultweir")
    parser.add_argument("--db", type=Path, default=Path("faultweir.sqlite"))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    web = sub.add_parser("serve")
    web.add_argument("--port", type=int, default=8050)
    capture = sub.add_parser("capture")
    capture.add_argument("--start-ns", type=int)
    capture.add_argument("--stop-ns", type=int)
    capture.add_argument("--bucket", type=int, default=30)
    capture.add_argument("--samples", type=int, default=4)
    capture.add_argument("--error-percent", type=int, default=25)
    capture.add_argument("--p95-ms", type=int, default=85)
    replay = sub.add_parser("replay")
    replay.add_argument("scan")
    args = parser.parse_args()
    store = Store(args.db)
    try:
        if args.cmd == "init":
            store.initialize()
        elif args.cmd == "serve":
            credentials = {
                name: os.environ.get(f"FAULTWEIR_{name.upper()}_TOKEN", "")
                for name in ("collector", "investigator", "reviewer")
            }
            secret = os.environ.get("FAULTWEIR_SESSION_KEY", "")
            if not 1024 <= args.port <= 65535 or not all(
                32 <= len(t) <= 200 for t in [secret, *credentials.values()]
            ):
                raise InputError(
                    "choose a valid port and independent credentials of at least 32 characters"
                )
            serve(
                app_for(store, credentials, secret),
                host="127.0.0.1",
                port=args.port,
                threads=2,
                connection_limit=32,
                max_request_body_size=1048576,
                channel_timeout=15,
            )
        else:
            if args.cmd == "capture":
                policy = Policy(args.bucket, args.samples, args.error_percent, args.p95_ms)
                out = store.capture(args.start_ns, args.stop_ns, policy)
            else:
                out = store.capture(None, None, None, replay=args.scan)
            print(canonical(out))
            return 2 if not out.get("matches", True) else 0
    except (InputError, OSError, sqlite3.Error) as exc:
        print(f"faultweir: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
