#!/usr/bin/env python3
"""Backup / restore the PhishGuard SQLite database.

Usage:
    python scripts/backup.py create [--db PATH] [--dest DIR]
    python scripts/backup.py list [--dest DIR]
    python scripts/backup.py restore BACKUP_FILE [--db PATH]

Restore verifies the manifest SHA-256 and SQLite integrity before
replacing the target database.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import observability  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create")
    create.add_argument("--db")
    create.add_argument("--dest")
    listing = sub.add_parser("list")
    listing.add_argument("--dest")
    restore = sub.add_parser("restore")
    restore.add_argument("backup_file")
    restore.add_argument("--db")
    args = parser.parse_args(argv)
    try:
        if args.command == "create":
            result = observability.create_backup(args.db, args.dest)
        elif args.command == "list":
            result = {"backups": observability.list_backups(args.dest)}
        else:
            result = observability.restore_backup(args.backup_file, args.db)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
