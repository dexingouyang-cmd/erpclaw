"""Tests for the marker-table empty state (X-01c, A-4.3.10.3.66 step 3).

Design basis: A-4.3.10.3.61 V2 sections 1.7 and 3.6, option (b). Once
the X-01c migration has run (or a fresh database was built from
``init_schema``), the ``erpclaw_access_policy`` table exists but holds
zero rows. That state must read as "marker off" (closed), NOT as a
read failure:

- ``access._read_provider_required`` returns ``False``;
- ``period.period_provider_present`` returns ``False``;
- with no provider, both hooks take their no-provider default (allow
  for access, the core ``accounts_frozen_till_date`` check for period).

The negative control proves the two states stay distinguishable: if
the table itself is missing, the same reads are a refusal
(``provider_policy_unreadable`` / fail-closed present), not "off".

Test databases live under tmp_path (TMPDIR=$W/tmp in this task); no /tmp.
Run with the local pytest shim (no pytest installed on this machine):
  python3 run_pytest.py --tests-dir <setup tests> --module test_marker_empty.py
"""
import importlib.util
import os
import sqlite3
import sys
import uuid

import pytest

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

import setup_helpers  # noqa: E402  (binds erpclaw_lib to this tree)
from erpclaw_lib import access, period  # noqa: E402

_MIGRATION_PATH = os.path.join(
    os.path.dirname(_TESTS_DIR), "migrations", "061_access_policy_table.py")


@pytest.fixture
def _reset_marker(monkeypatch, tmp_path):
    """Fresh resolver state per test; provider env vars unset by default.

    NOTE: requested explicitly by every test below, NOT autouse: the
    local pytest shim (run_pytest.py) only resolves fixtures named as
    test parameters and silently ignores autouse=True.
    """
    access._reset_cache()
    monkeypatch.delenv("ERPCLAW_ACCESS_PROVIDER_PATH", raising=False)
    monkeypatch.delenv("ERPCLAW_LOCALIZATION_COMMON_PATH", raising=False)
    yield
    access._reset_cache()


def _company(conn, frozen=None, currency="USD"):
    cid = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO company (id, name, abbr, default_currency, "
        "accounts_frozen_till_date, fiscal_year_start_month) "
        "VALUES (?, ?, ?, ?, ?, 1)",
        (cid, "Marker Co", "MC", currency, frozen))
    return cid


def _load_migration_061():
    spec = importlib.util.spec_from_file_location(
        "migration_061_access_policy_table", _MIGRATION_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _marker_row_count(conn):
    return conn.execute(
        "SELECT COUNT(*) FROM erpclaw_access_policy").fetchone()[0]


class TestMarkerEmpty:
    def test_table_exists_but_empty(self, conn, _reset_marker):
        assert _marker_row_count(conn) == 0

    def test_access_marker_reads_closed(self, conn, _reset_marker):
        assert access._read_provider_required(conn) is False

    def test_period_marker_reads_closed(self, conn, _reset_marker):
        assert period.period_provider_present(conn) is False

    def test_access_allows_without_provider(self, conn, _reset_marker):
        cid = _company(conn)
        assert access.require_company_access(
            conn, cid, "post") == (None, "no-provider")

    def test_period_default_allows_unfrozen(self, conn, _reset_marker):
        cid = _company(conn, frozen=None)
        assert period.assert_period_open(conn, cid, "2026-06-01") is None


class TestMarkerMissingIsFailure:
    def test_access_marker_missing_is_unreadable(self, conn, _reset_marker):
        conn.execute("DROP TABLE erpclaw_access_policy")
        conn.commit()
        with pytest.raises(access.AccessDenied,
                           match="provider_policy_unreadable"):
            access._read_provider_required(conn)

    def test_period_marker_missing_is_present(self, conn, _reset_marker):
        conn.execute("DROP TABLE erpclaw_access_policy")
        conn.commit()
        assert period.period_provider_present(conn) is True


class TestMigration061:
    def test_migration_idempotent_on_fresh_db(self, conn, db_path,
                                              _reset_marker):
        mig = _load_migration_061()
        result = mig.run_migration(db_path)
        assert result["already_present"] == ["erpclaw_access_policy"]
        assert result["created"] == []

    def test_migration_creates_missing_table(self, conn, db_path,
                                             _reset_marker):
        conn.execute("DROP TABLE erpclaw_access_policy")
        conn.commit()
        mig = _load_migration_061()
        result = mig.run_migration(db_path)
        assert result["created"] == ["erpclaw_access_policy"]
        assert _marker_row_count(conn) == 0
        assert access._read_provider_required(conn) is False
