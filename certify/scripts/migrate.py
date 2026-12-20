"""Database migration command.

Usage (from the project folder):

    python -m certify.scripts.migrate --dry-run   # review only; real DB untouched
    python -m certify.scripts.migrate             # verified backup, then migrate
    python -m certify.scripts.migrate --restore backups/<file>.db

Passwords and password hashes are never printed.
"""

import argparse
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import certify.database.connection as connection_module
from certify.database import migrations


def _print_report(path):
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row

    try:
        tables = {
            r["name"] for r in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")
        }

        if "migration_review" not in tables:
            return

        reviews = connection.execute("""
            SELECT r.user_id, u.username, r.legacy_role, r.new_role,
                   r.is_active_after, r.note
            FROM migration_review r
            LEFT JOIN users u ON u.user_id = r.user_id
            ORDER BY r.user_id
        """).fetchall()

        print(f"\nAccount review ({len(reviews)} legacy accounts):")
        print("-" * 78)

        for row in reviews:
            state = "ACTIVE  " if row["is_active_after"] else "INACTIVE"
            print(f"#{row['user_id']:<4} {row['username']:<20} "
                  f"{row['legacy_role']:>8} -> {row['new_role']:<17} {state}")
            print(f"       {row['note']}")

        print("-" * 78)

    finally:
        connection.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="CERTIFY database migration")
    parser.add_argument("--db", help="database file (default: storage/certify.db)")
    parser.add_argument("--dry-run", action="store_true",
                        help="migrate a temporary copy and show the report")
    parser.add_argument("--restore", metavar="BACKUP",
                        help="restore a backup file over the database")
    args = parser.parse_args(argv)

    if args.db:
        connection_module.DATABASE_PATH = Path(args.db)

    path = Path(connection_module.DATABASE_PATH)

    if args.restore:
        restored = migrations.restore_backup(args.restore, path)
        print(f"Restored {restored} from {args.restore}.")
        return 0

    if not path.exists():
        print(f"No database at {path}; it will be created when you start "
              "the application.")
        return 0

    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row

    try:
        version = migrations.current_version(connection)
        tables = {r["name"] for r in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        connection.close()

    if version == 0 and "users" in tables:
        version = 1

    print(f"Database: {path}")
    print(f"Current schema version: {version}; latest: {migrations.LATEST_VERSION}")

    if version >= migrations.LATEST_VERSION:
        print("Already up to date. Nothing to do.")
        return 0

    if args.dry_run:
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / path.name
            shutil.copy2(path, copy)
            migrations.run_migrations(copy, backup=False)
            print("\nDRY RUN: the real database was not changed.")
            _print_report(copy)
        return 0

    try:
        from certify.database.schema import create_tables
        summary = migrations.run_migrations(path)
    except migrations.MigrationError as error:
        print(f"\nMIGRATION FAILED: {error}", file=sys.stderr)
        return 1

    print(f"Backup (verified): {summary['backup']}")
    print(f"Applied migrations: {summary['applied']}")
    _print_report(path)
    print("\nDone. To undo: python -m certify.scripts.migrate --restore "
          f"\"{summary['backup']}\"")
    return 0


if __name__ == "__main__":
    sys.exit(main())
