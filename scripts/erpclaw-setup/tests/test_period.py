"""Tests for the core accounting-period interface (X-02, A-4.3.10.3.63).

Design basis: A-4.3.10.3.61 V2 section 3. The provider used here is
always a test double (object or a local fake module file under
tmp_path): the real common period provider is exercised by the
common suite (test_a43_phase1.py, test_a431022_reversal_date.py)
and by the provider-equivalence probe, not by these tests.

Marker semantics (V2 sections 1.7 and 3.6, option (b)): the marker
table ``erpclaw_access_policy`` exists in every test DB (init_schema),
empty; a missing table is a refusal (``provider_policy_unreadable``),
not an absent marker. The no-provider default scenario therefore
needs the table present with no row (or ``provider_required`` 0).

Test databases live under tmp_path (TMPDIR=$W/tmp in this task); no /tmp.
Run with the local pytest shim (no pytest installed on this machine):
  python3 run_pytest.py --tests-dir <setup tests> --module test_period.py
"""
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
from erpclaw_lib.gl_posting import validate_gl_entries  # noqa: E402
from setup_helpers import call_action, ns, is_error, is_ok, load_db_query  # noqa: E402

setup_mod = load_db_query()


@pytest.fixture
def _reset_period(monkeypatch, tmp_path):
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


# -- helpers -------------------------------------------------------------------

def _company(conn, frozen=None, currency="USD"):
    cid = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO company (id, name, abbr, default_currency, "
        "accounts_frozen_till_date, fiscal_year_start_month) "
        "VALUES (?, ?, ?, ?, ?, 1)",
        (cid, "Period Co", "PC", currency, frozen))
    return cid


def _fiscal_year(conn, company_id, start="2026-01-01", end="2026-12-31",
                 is_closed=0):
    fy = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO fiscal_year (id, name, start_date, end_date, "
        "is_closed, company_id) VALUES (?, ?, ?, ?, ?, ?)",
        (fy, "FY2026-%s" % company_id[:8], start, end, is_closed,
         company_id))
    return fy


def _marker(conn, required):
    conn.execute(
        "INSERT OR REPLACE INTO erpclaw_access_policy "
        "(id, provider_required, provider_name, updated_at) "
        "VALUES ('default', ?, NULL, '')", (1 if required else 0,))
    conn.commit()


def _drop_marker_table(conn):
    conn.execute("DROP TABLE erpclaw_access_policy")
    conn.commit()


class PeriodError(Exception):
    """Test double named exactly like common's exception (duck-typed).

    The name must match exactly: period.py detects the provider's
    PeriodError by type(exc).__name__ == "PeriodError".
    """

    def __init__(self, code):
        self.code = code
        super().__init__(code)


class NoPostableDate(ValueError):
    """Test double named exactly like the provider's NoPostableDate.

    The name must match exactly: period.py detects it by
    type(exc).__name__ == "NoPostableDate".
    """


class _FakeProvider:
    """Configurable period provider double."""

    def __init__(self, assert_result="allow", next_result="2026-07-01",
                 assert_error=None, next_error=None):
        self.assert_result = assert_result
        self.next_result = next_result
        self.assert_error = assert_error
        self.next_error = next_error
        self.assert_calls = []
        self.next_calls = []

    def assert_period_open_in_txn(self, conn, company_id, posting_date):
        self.assert_calls.append((company_id, posting_date))
        if self.assert_error is not None:
            raise self.assert_error
        return None

    def next_postable_date_in_txn(self, conn, company_id, floor_date):
        self.next_calls.append((company_id, floor_date))
        if self.next_error is not None:
            raise self.next_error
        return self.next_result


# -- assert_period_open: default implementation --------------------------------

class TestAssertDefault:
    def test_frozen_line_refuses(self, conn, _reset_period):
        cid = _company(conn, frozen="2026-06-15")
        with pytest.raises(ValueError, match="GL Validation Step 10b Failed"):
            period.assert_period_open(conn, cid, "2026-06-15")
        with pytest.raises(ValueError, match="GL Validation Step 10b Failed"):
            period.assert_period_open(conn, cid, "2026-06-01")

    def test_after_frozen_line_allows(self, conn, _reset_period):
        cid = _company(conn, frozen="2026-06-15")
        assert period.assert_period_open(conn, cid, "2026-06-16") is None

    def test_null_frozen_allows(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        assert period.assert_period_open(conn, cid, "2026-01-01") is None

    def test_missing_company_refuses(self, conn, _reset_period):
        with pytest.raises(ValueError, match="GL Validation Step 10b Failed"):
            period.assert_period_open(conn, "no-such-company", "2026-06-01")

    def test_hook_does_not_commit(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        conn.commit()
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO company (id, name, abbr, default_currency) "
            "VALUES (?, 'Uncommitted', 'UC', 'USD')", (uuid.uuid4().hex,))
        assert period.assert_period_open(conn, cid, "2026-06-01") is None
        # Still inside the caller's transaction: rollback must remove it.
        assert conn.in_transaction
        conn.rollback()
        row = conn.execute(
            "SELECT COUNT(*) FROM company WHERE name = 'Uncommitted'"
        ).fetchone()
        assert row[0] == 0

    def test_autocommit_without_begin_refuses(self, conn, db_path, _reset_period):
        cid = _company(conn, frozen=None)
        conn.commit()
        auto = sqlite3.connect(db_path)
        auto.isolation_level = None
        try:
            with pytest.raises(
                    ValueError, match="active caller transaction"):
                period.assert_period_open(auto, cid, "2026-06-01")
        finally:
            auto.close()


# -- assert_period_open: marker --------------------------------------------------

class TestAssertMarker:
    def test_marker_on_no_provider_refuses(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        _marker(conn, True)
        with pytest.raises(
                ValueError, match="provider_required_but_missing"):
            period.assert_period_open(conn, cid, "2026-06-01")

    def test_marker_off_uses_default(self, conn, _reset_period):
        cid = _company(conn, frozen="2026-06-15")
        _marker(conn, False)
        with pytest.raises(ValueError, match="GL Validation Step 10b Failed"):
            period.assert_period_open(conn, cid, "2026-06-01")
        assert period.assert_period_open(conn, cid, "2026-06-16") is None

    def test_marker_table_missing_refuses(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        _drop_marker_table(conn)
        with pytest.raises(
                ValueError, match="provider_policy_unreadable"):
            period.assert_period_open(conn, cid, "2026-06-01")


# -- assert_period_open: provider ------------------------------------------------

class TestAssertProvider:
    def test_provider_allow_forwarded(self, conn, _reset_period):
        cid = _company(conn, frozen="2026-06-15")
        fake = _FakeProvider()
        period.register_period_provider("fake", fake)
        assert period.assert_period_open(conn, cid, "2026-06-01") is None
        assert fake.assert_calls == [(cid, "2026-06-01")]

    def test_provider_period_error_keeps_code(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        fake = _FakeProvider(assert_error=PeriodError("within_frozen_line"))
        period.register_period_provider("fake", fake)
        with pytest.raises(ValueError) as ei:
            period.assert_period_open(conn, cid, "2026-06-01")
        # R-5 exact message: prefix + code only (the generic
        # provider-error branch would add "period guard unavailable ...").
        assert str(ei.value) == (
            "GL Validation Step 10b Failed: within_frozen_line")

    def test_provider_other_error_is_provider_error(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        fake = _FakeProvider(assert_error=RuntimeError("boom"))
        period.register_period_provider("fake", fake)
        with pytest.raises(ValueError, match="provider error"):
            period.assert_period_open(conn, cid, "2026-06-01")

    def test_provider_missing_member_refuses(self, conn, _reset_period):
        cid = _company(conn, frozen=None)

        class _AssertOnlyProvider:
            def assert_period_open_in_txn(
                    self, conn, company_id, posting_date):
                return None

        period.register_period_provider("fake", _AssertOnlyProvider())
        with pytest.raises(ValueError, match="provider_missing_member"):
            period.assert_period_open(conn, cid, "2026-06-01")


# -- next_postable_date: default implementation -----------------------------------

class TestNextDefault:
    def test_today_preferred(self, conn, _reset_period):
        from datetime import date as _date, timedelta as _td
        today = _date.today()
        cid = _company(conn, frozen=None)
        _fiscal_year(conn, cid,
                     start=today.replace(month=1, day=1).isoformat(),
                     end=today.replace(month=12, day=31).isoformat())
        got = period.next_postable_date(
            conn, cid, today.replace(month=1, day=1).isoformat())
        assert got == today.isoformat()

    def test_floor_after_today_returns_earliest(self, conn, _reset_period):
        from datetime import date as _date, timedelta as _td
        today = _date.today()
        cid = _company(conn, frozen=None)
        _fiscal_year(conn, cid,
                     start=today.replace(month=1, day=1).isoformat(),
                     end=(today + _td(days=365)).isoformat())
        floor = (today + _td(days=10)).isoformat()
        assert period.next_postable_date(conn, cid, floor) == floor

    def test_floor_moves_past_frozen_line(self, conn, _reset_period):
        from datetime import date as _date, timedelta as _td
        today = _date.today()
        cid = _company(conn, frozen=(today + _td(days=5)).isoformat())
        _fiscal_year(conn, cid,
                     start=today.replace(month=1, day=1).isoformat(),
                     end=(today + _td(days=365)).isoformat())
        expected = (today + _td(days=6)).isoformat()
        assert period.next_postable_date(
            conn, cid, today.isoformat()) == expected

    def test_no_covering_year_raises(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        with pytest.raises(period.NoPostableDate):
            period.next_postable_date(conn, cid, "2026-01-01")

    def test_closed_year_only_raises(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        _fiscal_year(conn, cid, is_closed=1)
        with pytest.raises(period.NoPostableDate):
            period.next_postable_date(conn, cid, "2026-01-01")

    def test_missing_company_raises(self, conn, _reset_period):
        with pytest.raises(ValueError, match="next_postable_date failed"):
            period.next_postable_date(conn, "no-such-company", "2026-01-01")


# -- next_postable_date: provider ---------------------------------------------------

class TestNextProvider:
    def test_provider_value_forwarded(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        fake = _FakeProvider(next_result="2026-07-04")
        period.register_period_provider("fake", fake)
        assert period.next_postable_date(conn, cid, "2026-06-01") == "2026-07-04"
        assert fake.next_calls == [(cid, "2026-06-01")]

    def test_provider_no_postable_date_translated(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        fake = _FakeProvider(next_error=NoPostableDate("none"))
        period.register_period_provider("fake", fake)
        with pytest.raises(period.NoPostableDate):
            period.next_postable_date(conn, cid, "2026-06-01")

    def test_provider_other_error_is_value_error(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        fake = _FakeProvider(next_error=RuntimeError("boom"))
        period.register_period_provider("fake", fake)
        with pytest.raises(ValueError, match="provider error"):
            period.next_postable_date(conn, cid, "2026-06-01")


# -- legacy variable ---------------------------------------------------------------

class TestLegacyVariable:
    def test_legacy_only_refuses(self, conn, monkeypatch, tmp_path, _reset_period):
        cid = _company(conn, frozen=None)
        monkeypatch.setenv(
            "ERPCLAW_LOCALIZATION_COMMON_PATH", str(tmp_path / "db_query.py"))
        with pytest.raises(ValueError, match="legacy_provider_env"):
            period.assert_period_open(conn, cid, "2026-06-01")

    def test_both_vars_new_wins(self, conn, monkeypatch, tmp_path, _reset_period):
        cid = _company(conn, frozen="2026-06-15")
        fake_src = (
            "def require_company_access_in_txn(conn, os_account, company_id,\n"
            "                                  permission, claim=None, request_id=None):\n"
            "    return ('op-1', 'role:operator')\n"
            "\n"
            "def require_system_access_in_txn(conn, os_account, permission,\n"
            "                                 claim=None, request_id=None):\n"
            "    return ('op-1', 'system_admin')\n"
            "\n"
            "def assert_period_open_in_txn(conn, company_id, posting_date):\n"
            "    return None\n"
            "\n"
            "def next_postable_date_in_txn(conn, company_id, floor_date):\n"
            "    return floor_date\n"
        )
        mod_path = tmp_path / "db_query.py"
        mod_path.write_text(fake_src)
        monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", str(mod_path))
        monkeypatch.setenv(
            "ERPCLAW_LOCALIZATION_COMMON_PATH", str(tmp_path / "other.py"))
        # Provider allows even inside the frozen line: the new var wins
        # and the legacy refusal does not fire.
        assert period.assert_period_open(conn, cid, "2026-06-01") is None


# -- update_company freeze write -----------------------------------------------------

class TestUpdateCompanyFreeze:
    def test_write_succeeds_without_provider(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        result = call_action(setup_mod.update_company, conn, ns(
            company_id=cid, accounts_frozen_till_date="2026-06-15"))
        assert is_ok(result), result
        row = conn.execute(
            "SELECT accounts_frozen_till_date FROM company WHERE id = ?",
            (cid,)).fetchone()
        assert row[0] == "2026-06-15"

    def test_write_refused_with_provider(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        period.register_period_provider("fake", _FakeProvider())
        result = call_action(setup_mod.update_company, conn, ns(
            company_id=cid, accounts_frozen_till_date="2026-06-15"))
        assert is_error(result), result
        assert "冻结线由本地化模块管理，请用 period-freeze" in result["message"]
        row = conn.execute(
            "SELECT accounts_frozen_till_date FROM company WHERE id = ?",
            (cid,)).fetchone()
        assert row[0] is None

    def test_write_refused_with_marker_on(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        _marker(conn, True)
        result = call_action(setup_mod.update_company, conn, ns(
            company_id=cid, accounts_frozen_till_date="2026-06-15"))
        assert is_error(result), result
        assert "冻结线由本地化模块管理，请用 period-freeze" in result["message"]
        row = conn.execute(
            "SELECT accounts_frozen_till_date FROM company WHERE id = ?",
            (cid,)).fetchone()
        assert row[0] is None

    def test_other_fields_still_writable_with_provider(self, conn, _reset_period):
        cid = _company(conn, frozen=None)
        period.register_period_provider("fake", _FakeProvider())
        result = call_action(setup_mod.update_company, conn, ns(
            company_id=cid, name="Renamed Co"))
        assert is_ok(result), result
        row = conn.execute(
            "SELECT name FROM company WHERE id = ?", (cid,)).fetchone()
        assert row[0] == "Renamed Co"


# -- gl call-site integration (default implementation) --------------------------------

class TestGlCallSite:
    def _seed_posting_env(self, conn, frozen=None):
        cid = _company(conn, frozen=frozen)
        _fiscal_year(conn, cid)
        # Step 6 requires a cost_center_id on P&L legs and Step 8
        # requires the cost center to exist, so seed a real one.
        cc_id = uuid.uuid4().hex
        conn.execute(
            "INSERT INTO cost_center (id, name, company_id, is_group) "
            "VALUES (?, 'Main', ?, 0)", (cc_id, cid))
        conn.execute(
            "INSERT INTO account (id, company_id, name, account_number, "
            "root_type, account_type, is_group, currency) "
            "VALUES (?, ?, 'Cash', '1001', 'asset', 'cash', 0, 'USD')",
            (uuid.uuid4().hex, cid))
        conn.execute(
            "INSERT INTO account (id, company_id, name, account_number, "
            "root_type, account_type, is_group, currency) "
            "VALUES (?, ?, 'Revenue', '4001', 'income', 'income', 0, 'USD')",
            (uuid.uuid4().hex, cid))
        conn.commit()
        rows = conn.execute(
            "SELECT id FROM account WHERE company_id = ? ORDER BY "
            "account_number", (cid,)).fetchall()
        return cid, rows[0][0], rows[1][0], cc_id

    def test_validate_refuses_frozen_default(self, conn, _reset_period):
        cid, cash, revenue, cc_id = self._seed_posting_env(
            conn, frozen="2026-06-15")
        entries = [
            {"account_id": cash, "debit": "100", "credit": "0"},
            {"account_id": revenue, "debit": "0", "credit": "100",
             "cost_center_id": cc_id},
        ]
        with pytest.raises(ValueError, match="GL Validation Step 10b Failed"):
            validate_gl_entries(conn, entries, cid, "2026-06-01")

    def test_validate_allows_after_frozen_default(self, conn, _reset_period):
        cid, cash, revenue, cc_id = self._seed_posting_env(
            conn, frozen="2026-06-15")
        entries = [
            {"account_id": cash, "debit": "100", "credit": "0"},
            {"account_id": revenue, "debit": "0", "credit": "100",
             "cost_center_id": cc_id},
        ]
        validate_gl_entries(conn, entries, cid, "2026-06-16")
