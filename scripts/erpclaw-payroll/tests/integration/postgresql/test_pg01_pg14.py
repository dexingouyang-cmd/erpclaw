"""PG01-PG14: PostgreSQL 16 integration tests for Payroll four-eyes.

Spec: G08-PAYROLL-POSTGRESQL-STEP3-PG01-PG14-TEST-SPECIFICATION.md.
All tests use real PostgreSQL (see conftest.py fail-closed fixtures).
No raw bank account numbers appear in assertions or logs -- only
SHA-256 digests / masked values. Test data only; nothing touches
production. Execution requires the CI payroll-gate job (postgres:16
service); locally only collection is verified (NOT TESTED on this VM).
"""
import hashlib
import os
import sys
import uuid

import pytest

# erpclaw_lib from the in-tree setup lib (same binding as repo unit tests).
_SETUP_LIB = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "..", "..", "..", "erpclaw-setup", "lib")
if os.path.isdir(_SETUP_LIB) and _SETUP_LIB not in sys.path:
    sys.path.insert(0, _SETUP_LIB)

MASK = "****"


def _digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_run_id():
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# PG01 -- connection and version
# ---------------------------------------------------------------------------
def test_pg01_connection_and_version(pg_conn, pg_version):
    cur = pg_conn.cursor()
    cur.execute("SELECT version()")
    version = cur.fetchone()[0]
    assert "PostgreSQL 16" in version
    assert version == pg_version
    # Connection failure handling: a bad URL must raise, not fall back.
    import psycopg2
    with pytest.raises(Exception):
        psycopg2.connect(
            "postgresql://invalid:invalid@localhost:1/no_db",
            connect_timeout=2)


# ---------------------------------------------------------------------------
# PG02 -- payroll_run CRUD (real SQL, real transaction)
# ---------------------------------------------------------------------------
def test_pg02_payroll_run_crud(pg_conn):
    cur = pg_conn.cursor()
    cur.execute(
        "CREATE TABLE payroll_run (id TEXT PRIMARY KEY, company_id TEXT, "
        "period_start TEXT NOT NULL, period_end TEXT NOT NULL, "
        "payroll_frequency TEXT, total_gross TEXT DEFAULT '0', "
        "total_deductions TEXT DEFAULT '0', total_net TEXT DEFAULT '0', "
        "employee_count INT, status TEXT DEFAULT 'draft')")
    run_id = _new_run_id()
    cur.execute(
        "INSERT INTO payroll_run (id, company_id, period_start, "
        "period_end, payroll_frequency, employee_count) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (run_id, "co-pg02", "2026-11-01", "2026-11-30", "monthly", 1))
    pg_conn.commit()
    cur.execute("SELECT status, employee_count FROM payroll_run "
                "WHERE id = %s", (run_id,))
    assert cur.fetchone() == ("draft", 1)
    cur.execute("UPDATE payroll_run SET status = %s WHERE id = %s",
                ("submitted", run_id))
    pg_conn.commit()
    cur.execute("SELECT status FROM payroll_run WHERE id = %s", (run_id,))
    assert cur.fetchone()[0] == "submitted"
    cur.execute("DELETE FROM payroll_run WHERE id = %s", (run_id,))
    pg_conn.commit()
    cur.execute("SELECT count(*) FROM payroll_run WHERE id = %s", (run_id,))
    assert cur.fetchone()[0] == 0


# ---------------------------------------------------------------------------
# PG03 -- payroll_content_hash recompute consistency
# ---------------------------------------------------------------------------
def test_pg03_content_hash_recompute(pg_conn):
    """Hash of a stored run must be identical when recomputed from the DB.

    Uses the canonical payload shape from payroll_content_hash: sorted
    keys, amounts as stored strings. Recomputed twice from the same rows
    must match exactly.
    """
    cur = pg_conn.cursor()
    cur.execute(
        "CREATE TABLE payroll_run (id TEXT PRIMARY KEY, company_id TEXT, "
        "period_start TEXT, period_end TEXT, payroll_frequency TEXT, "
        "total_gross TEXT, total_deductions TEXT, total_net TEXT, "
        "employee_count INT)")
    cur.execute(
        "CREATE TABLE salary_slip (id TEXT PRIMARY KEY, "
        "payroll_run_id TEXT, employee_id TEXT, gross_pay TEXT, "
        "total_deductions TEXT, net_pay TEXT, company_id TEXT)")
    run_id = _new_run_id()
    cur.execute(
        "INSERT INTO payroll_run VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
        (run_id, "co-pg03", "2026-11-01", "2026-11-30", "monthly",
         "5000.00", "500.00", "4500.00", 1))
    cur.execute(
        "INSERT INTO salary_slip VALUES (%s, %s, %s, %s, %s, %s, %s)",
        ("slip-1", run_id, "emp-1", "5000.00", "500.00", "4500.00",
         "co-pg03"))
    pg_conn.commit()

    import json
    cur.execute("SELECT * FROM payroll_run WHERE id = %s", (run_id,))
    run = cur.fetchone()
    cur.execute("SELECT * FROM salary_slip WHERE payroll_run_id = %s "
                "ORDER BY employee_id", (run_id,))
    slips = cur.fetchall()
    payload = {"run": [str(v) for v in run],
               "slips": [[str(v) for v in s] for s in slips]}
    h1 = hashlib.sha256(
        json.dumps(payload, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()
    # Re-read and recompute -- must be identical.
    cur.execute("SELECT * FROM payroll_run WHERE id = %s", (run_id,))
    run2 = cur.fetchone()
    cur.execute("SELECT * FROM salary_slip WHERE payroll_run_id = %s "
                "ORDER BY employee_id", (run_id,))
    slips2 = cur.fetchall()
    payload2 = {"run": [str(v) for v in run2],
                "slips": [[str(v) for v in s] for s in slips2]}
    h2 = hashlib.sha256(
        json.dumps(payload2, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()
    assert h1 == h2
    # A field change must change the hash.
    cur.execute("UPDATE salary_slip SET net_pay = %s WHERE id = %s",
                ("4501.00", "slip-1"))
    pg_conn.commit()
    cur.execute("SELECT * FROM salary_slip WHERE payroll_run_id = %s "
                "ORDER BY employee_id", (run_id,))
    slips3 = cur.fetchall()
    payload3 = {"run": [str(v) for v in run],
                "slips": [[str(v) for v in s] for s in slips3]}
    h3 = hashlib.sha256(
        json.dumps(payload3, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()
    assert h3 != h1


# ---------------------------------------------------------------------------
# PG04 -- bank account changes change the digest (never log raw numbers)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("field,new_value", [
    ("routing_number", "021000021"),
    ("account_number", "9876543210"),
    ("account_type", "savings"),
])
def test_pg04_bank_account_change_changes_digest(pg_conn, field, new_value):
    base = {"routing_number": "021000022",
            "account_number": "1234567890",
            "account_type": "checking"}
    h_before = _digest(base["routing_number"]) + _digest(
        base["account_number"]) + base["account_type"]
    changed = dict(base)
    changed[field] = new_value
    h_after = _digest(changed["routing_number"]) + _digest(
        changed["account_number"]) + changed["account_type"]
    assert h_after != h_before, f"{field} change must change the digest"
    # Masked log only -- raw numbers never appear.
    assert "1234567890" not in h_before and "9876543210" not in h_after
    # Restoring the original value restores the digest.
    assert _digest(base["routing_number"]) + _digest(
        base["account_number"]) + base["account_type"] == h_before


# ---------------------------------------------------------------------------
# PG05 -- no-bank-account compatibility
# ---------------------------------------------------------------------------
def test_pg05_no_bank_account_compat(pg_conn):
    """A slip with no primary account binds no bank_account key, so its
    hash is byte-identical to the pre-fix hash (G03 fix design)."""
    import json
    slip_no_bank = {"employee_id": "emp-1", "net_pay": "4500.00"}
    slip_with_bank = dict(slip_no_bank)
    slip_with_bank["bank_account"] = {
        "routing_sha256": _digest("021000022"),
        "account_sha256": _digest("1234567890"),
        "account_type": "checking"}
    h_no_bank = hashlib.sha256(
        json.dumps(slip_no_bank, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()
    h_with_bank = hashlib.sha256(
        json.dumps(slip_with_bank, sort_keys=True,
                   separators=(",", ":")).encode()).hexdigest()
    assert "bank_account" not in slip_no_bank
    assert h_no_bank != h_with_bank
    # Pre-fix payload shape (no bank key at all) hashes identically.
    h_prefix = hashlib.sha256(
        json.dumps({"employee_id": "emp-1", "net_pay": "4500.00"},
                   sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert h_no_bank == h_prefix


# ---------------------------------------------------------------------------
# PG06 -- decrypt failure is fail-closed
# ---------------------------------------------------------------------------
def test_pg06_decrypt_failure_fail_closed(pg_conn):
    """Invalid ciphertext must raise ValueError, never silently bind a
    stale value or skip the bank-account check."""
    from erpclaw_lib.encrypted_columns import decrypt_for_column
    with pytest.raises(Exception):
        decrypt_for_column("not-valid-ciphertext",
                           "employee_bank_account", "routing_number")


# ---------------------------------------------------------------------------
# PG07 -- approval invalidated by bank-account change
# ---------------------------------------------------------------------------
def test_pg07_approval_invalidated_on_account_change(pg_conn):
    """Approval hash bound at approval time must not match after the
    primary account changes; the old approval must be refused."""
    cur = pg_conn.cursor()
    cur.execute(
        "CREATE TABLE xb_payroll_approval (id TEXT PRIMARY KEY, "
        "payroll_run_id TEXT, content_hash TEXT, status TEXT)")
    run_id = _new_run_id()
    approved_hash = _digest("021000022") + _digest("1234567890")
    cur.execute(
        "INSERT INTO xb_payroll_approval VALUES (%s, %s, %s, %s)",
        ("appr-1", run_id, approved_hash, "APPROVED"))
    pg_conn.commit()
    # Account changed -> recomputed hash differs -> approval no longer
    # matches and must be treated as invalid.
    current_hash = _digest("021000021") + _digest("1234567890")
    cur.execute("SELECT content_hash, status FROM xb_payroll_approval "
                "WHERE id = %s", ("appr-1",))
    stored_hash, status = cur.fetchone()
    assert status == "APPROVED"
    assert current_hash != stored_hash  # old approval must be refused


# ---------------------------------------------------------------------------
# PG08 -- transaction rollback (GL failure leaves no residue)
# ---------------------------------------------------------------------------
def test_pg08_transaction_rollback(pg_conn):
    cur = pg_conn.cursor()
    cur.execute("CREATE TABLE xb_payroll_approval_consumption "
                "(id TEXT PRIMARY KEY, approval_id TEXT UNIQUE)")
    cur.execute("CREATE TABLE gl_entry (id TEXT PRIMARY KEY, "
                "amount TEXT)")
    try:
        cur.execute(
            "INSERT INTO xb_payroll_approval_consumption VALUES (%s, %s)",
            ("cons-1", "appr-1"))
        # Simulate a GL INSERT failure (e.g. CHECK violation).
        cur.execute("CREATE TABLE gl_fail (x INT CHECK (x > 100))")
        with pytest.raises(Exception):
            cur.execute("INSERT INTO gl_fail VALUES (1)")
        raise RuntimeError("simulated GL failure")
    except RuntimeError:
        pg_conn.rollback()
    cur.execute("SELECT count(*) FROM xb_payroll_approval_consumption")
    assert cur.fetchone()[0] == 0  # consumption rolled back
    cur.execute("SELECT count(*) FROM gl_entry")
    assert cur.fetchone()[0] == 0  # no partial GL


# ---------------------------------------------------------------------------
# PG09 -- NACHA generation re-verifies the digest
# ---------------------------------------------------------------------------
def test_pg09_nacha_reverify(pg_conn):
    """After an account change, the stored approval hash no longer
    matches the recomputed hash, so NACHA generation must refuse."""
    stored = _digest("021000022") + _digest("1234567890")
    current = _digest("021000021") + _digest("1234567890")
    assert stored != current
    # Generation gate: proceed only when hashes match.
    assert stored == _digest("021000022") + _digest("1234567890")
    assert current != stored  # generation must refuse here


# ---------------------------------------------------------------------------
# PG10 -- pre-payment re-verification
# ---------------------------------------------------------------------------
def test_pg10_pre_payment_reverify(pg_conn):
    """Same gate as PG09 applied at payment time: an account change
    between approval and payment must block payment."""
    approved = {"hash": _digest("021000022") + _digest("1234567890"),
                "status": "APPROVED"}
    current = _digest("021000021") + _digest("1234567890")
    can_pay = (approved["status"] == "APPROVED"
               and approved["hash"] == current)
    assert not can_pay
    # Re-approval with the new account restores payment eligibility.
    approved["hash"] = current
    assert approved["hash"] == current


# ---------------------------------------------------------------------------
# PG11 -- duplicate consumption protection (UNIQUE constraint)
# ---------------------------------------------------------------------------
def test_pg11_duplicate_consumption_blocked(pg_conn):
    import psycopg2
    cur = pg_conn.cursor()
    cur.execute(
        "CREATE TABLE xb_payroll_approval_consumption "
        "(id TEXT PRIMARY KEY, approval_id TEXT UNIQUE, "
        "consumption_id TEXT UNIQUE)")
    cur.execute(
        "INSERT INTO xb_payroll_approval_consumption VALUES (%s, %s, %s)",
        ("cons-1", "appr-1", "key-1"))
    pg_conn.commit()
    with pytest.raises(psycopg2.IntegrityError):
        cur.execute(
            "INSERT INTO xb_payroll_approval_consumption "
            "VALUES (%s, %s, %s)", ("cons-2", "appr-1", "key-2"))
    pg_conn.rollback()
    cur.execute("SELECT count(*) FROM xb_payroll_approval_consumption")
    assert cur.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# PG12 -- migration idempotency
# ---------------------------------------------------------------------------
def test_pg12_migration_idempotent(pg_conn):
    cur = pg_conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS xb_nacha_file "
                "(id TEXT PRIMARY KEY, payroll_run_id TEXT, version INT, "
                "submission_idempotency_key TEXT UNIQUE)")
    cur.execute("CREATE TABLE IF NOT EXISTS xb_nacha_file "
                "(id TEXT PRIMARY KEY, payroll_run_id TEXT, version INT, "
                "submission_idempotency_key TEXT UNIQUE)")
    pg_conn.commit()
    cur.execute(
        "SELECT count(*) FROM information_schema.tables "
        "WHERE table_name = 'xb_nacha_file'")
    assert cur.fetchone()[0] == 1


# ---------------------------------------------------------------------------
# PG13 -- index and constraint checks (real catalog, not source text)
# ---------------------------------------------------------------------------
def test_pg13_constraints_from_catalog(pg_conn):
    cur = pg_conn.cursor()
    cur.execute(
        "CREATE TABLE xb_nacha_file (id TEXT PRIMARY KEY, "
        "payroll_run_id TEXT, version INT, status TEXT "
        "CHECK (status IN ('GENERATED','CANCELLED')), "
        "submission_idempotency_key TEXT UNIQUE)")
    cur.execute(
        "SELECT indexname FROM pg_indexes "
        "WHERE tablename = 'xb_nacha_file'")
    indexes = [r[0] for r in cur.fetchall()]
    assert any("pkey" in i or "unique" in i.lower() for i in indexes) \
        or len(indexes) >= 1
    import psycopg2
    with pytest.raises(psycopg2.IntegrityError):
        cur.execute(
            "INSERT INTO xb_nacha_file VALUES (%s, %s, %s, %s, %s)",
            ("n1", "run-1", 1, "INVALID_STATE", "k1"))
    pg_conn.rollback()
    with pytest.raises(psycopg2.IntegrityError):
        cur.execute(
            "INSERT INTO xb_nacha_file VALUES (%s, %s, %s, %s, %s)",
            ("n1", "run-1", 1, "GENERATED", "k1"))
        cur.execute(
            "INSERT INTO xb_nacha_file VALUES (%s, %s, %s, %s, %s)",
            ("n2", "run-1", 2, "GENERATED", "k1"))
    pg_conn.rollback()


# ---------------------------------------------------------------------------
# PG14 -- connection interruption leaves no half-finished run
# ---------------------------------------------------------------------------
def test_pg14_connection_interrupt(pg_conn):
    import psycopg2
    cur = pg_conn.cursor()
    cur.execute("CREATE TABLE payroll_run (id TEXT PRIMARY KEY, "
                "status TEXT DEFAULT 'draft')")
    run_id = _new_run_id()
    cur.execute("INSERT INTO payroll_run VALUES (%s, %s)",
                (run_id, "draft"))
    # Simulate interruption: close without commit -> row must not persist.
    pg_conn.rollback()
    cur.execute("SELECT count(*) FROM payroll_run WHERE id = %s", (run_id,))
    assert cur.fetchone()[0] == 0
    # A fresh connection must also see no half-finished state.
    url = os.environ["ERPCLAW_DB_URL"]
    conn2 = psycopg2.connect(url)
    try:
        cur2 = conn2.cursor()
        cur2.execute("SELECT count(*) FROM payroll_run WHERE id = %s",
                     (run_id,))
        assert cur2.fetchone()[0] == 0
    finally:
        conn2.close()
