"""
[INPUT]: Uses the explicit desktop data root and an operator-selected SQLite file.
[OUTPUT]: Imports legacy data or stages a rollback copy in an empty destination.
[POS]: Provides a local operator entry point before native file selection is available.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from argparse import ArgumentParser
from pathlib import Path
import os


def main() -> int:
    parser = ArgumentParser(description="Prepare a DrishtiNet desktop workspace")
    parser.add_argument("operation", choices=["import-legacy", "restore-backup"])
    parser.add_argument("source", type=Path)
    args = parser.parse_args()
    root = os.environ.get("DRISHTI_DESKTOP_DATA_ROOT")
    if os.environ.get("APP_ENV") != "desktop-release" or not root:
        parser.error("Select desktop-release and an explicit DRISHTI_DESKTOP_DATA_ROOT")

    from .workspace import WORKSPACE_FAILURES, import_legacy, restore_backup

    try:
        if args.operation == "import-legacy":
            version = import_legacy(args.source, root).schema_version
        else:
            version = restore_backup(args.source, root)
    except WORKSPACE_FAILURES as exc:
        parser.exit(1, f"Workspace preparation failed ({getattr(exc, 'code', 'workspace_storage_unavailable')}).\n")
    print(f"Prepared workspace schema v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
