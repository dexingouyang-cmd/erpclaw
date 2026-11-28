"""Migration 061: add the erpclaw_access_policy marker table (X-01c).

Fresh installs gain the table from ``init_schema`` (``MODULE_TABLES``);
this migration brings an upgraded install to the same shape. The table
holds a single row (``id = 'default'``) saying whether an access
provider is required for this database (design A-4.3.10.3.61 V2
section 1.7).

``MIGRATION_DATA_CLASS`` is ``"none"``: one new, empty table is ensured;
no value an install held is rewritten, no row is added and none is
removed. A fresh table has no ``'default'`` row, which the core
``erpclaw_lib.access`` marker read treats as "marker absent" (allow
when no provider is found); the row is only written by the setup
``access-require-provider --on`` action.

The run is idempotent: ``CREATE TABLE IF NOT EXISTS`` plus a
column-shape check, so re-running is a no-op. ``report_only`` writes
nothing and returns ``would_create`` / ``already_present``.
"""
import argparse
import importlib.util
import os
import sys

# Data class: one new, empty table is ensured; no existing value is
# rewritten, no row is added and none is removed.
MIGRATION_DATA_CLASS = "none"

# Deployed-lib bootstrap, guarded: production has nothing pre-imported so this
# resolves the installed lib, while a caller that already bound a tree (tests,
# the module runner inside a worktree) keeps its binding (ADR-0034 step 2d).
if importlib.util.find_spec("erpclaw_lib") is None:  # pragma: no cover - env-dependent
    sys.path.insert(0, os.path.join(
        os.path.expanduser(os.environ.get("ERPCLAW_HOME", "~/.openclaw/erpclaw")), "lib"))

from erpclaw_lib import seam  # noqa: E402
from erpclaw_lib.db import get_connection  # noqa: E402
from erpclaw_lib.paths import db_default  # noqa: E402

DEFAULT_DB_PATH = db_default()

TABLE_NAME = "erpclaw_access_policy"

# DDL identical to the MODULE_TABLES entry in init_schema.py (V2 section 1.7).
DDL = """
CREATE TABLE IF NOT EXISTS erpclaw_access_policy (
    id              TEXT PRIMARY KEY,
    provider_required INTEGER NOT NULL DEFAULT 0,
    provider_name   TEXT,
    updated_at      TEXT
)
"""

EXPECTED_COLUMNS = {"id", "provider_required", "provider_name", "updated_at"}


def run_migration(db_path=None, report_only=False):
    path = db_path or os.environ.get("ERPCLAW_DB_PATH", DEFAULT_DB_PATH)
    present = seam.table_exists(TABLE_NAME, path)
    if report_only:
        print("  %s: %s." % (TABLE_NAME,
                             "already present" if present else "would be created"))
        print("  report-only: nothing was written.")
        return {"would_create": [] if present else [TABLE_NAME],
                "already_present": [TABLE_NAME] if present else [],
                "report_only": True}
    conn = get_connection(path)
    try:
        conn.execute(DDL)
        conn.commit()
    finally:
        conn.close()
    columns = set(seam.column_names(TABLE_NAME, path))
    if not EXPECTED_COLUMNS <= columns:
        raise RuntimeError(
            "erpclaw_access_policy does not match its declaration: "
            "STRUCTURE")
    print("  %s: ensured." % TABLE_NAME)
    return {"created": [] if present else [TABLE_NAME],
            "already_present": [TABLE_NAME] if present else [],
            "report_only": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Migration 061: add the erpclaw_access_policy marker table")
    parser.add_argument("--db-path", default=DEFAULT_DB_PATH)
    parser.add_argument("--report-only", action="store_true",
                        help="State what the real run would add; write nothing.")
    args = parser.parse_args()
    run_migration(args.db_path, report_only=args.report_only)
    print("erpclaw-setup migration 061 "
          + ("report complete (no writes)." if args.report_only else "complete."))
