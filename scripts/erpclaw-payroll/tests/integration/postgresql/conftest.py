"""PostgreSQL 16 integration tests for ERPClaw Payroll (PG01-PG14).

Fail-closed design:
- ERPCLAW_DB_URL is REQUIRED. If it is absent, or the connection fails,
  or the server is not PostgreSQL 16, the session fixture FAILS every
  test -- never skips silently and NEVER falls back to SQLite.
- Each test runs in its own isolated schema (pg_<test>_<uuid>) which is
  dropped afterwards. Only test data is used; no production data.
- Raw bank account numbers are NEVER logged. Assertions use SHA-256
  digests or masked values only.
- These tests are executed by the payroll-gate CI job against the
  postgres:16 service container. They are NOT runnable on this dev VM
  (no PostgreSQL available) -- collection only is verified locally.
"""
import os
import uuid

import pytest

try:
    import psycopg2
    import psycopg2.extensions
except ImportError:  # pragma: no cover - CI installs psycopg2-binary
    psycopg2 = None


def _require_pg_url():
    url = os.environ.get("ERPCLAW_DB_URL")
    assert url, (
        "ERPCLAW_DB_URL is not set -- PostgreSQL integration tests "
        "require a real PostgreSQL 16 database. Refusing to fall back "
        "to SQLite."
    )
    assert url.startswith("postgresql://"), (
        f"ERPCLAW_DB_URL does not look like a PostgreSQL URL: "
        f"{url.split('@')[-1]}"
    )
    return url


@pytest.fixture(scope="session")
def pg_version():
    """Connect once per session and record the real server version.

    Fails the whole session if PostgreSQL is unreachable or not v16.
    """
    assert psycopg2 is not None, "psycopg2 is not installed"
    url = _require_pg_url()
    conn = psycopg2.connect(url)
    try:
        cur = conn.cursor()
        cur.execute("SELECT version()")
        version = cur.fetchone()[0]
    finally:
        conn.close()
    assert "PostgreSQL 16" in version, (
        f"Expected PostgreSQL 16, got: {version}"
    )
    return version


@pytest.fixture
def pg_conn(pg_version):
    """Per-test connection in an isolated schema, dropped afterwards."""
    url = _require_pg_url()
    schema = "pg_" + uuid.uuid4().hex[:16]
    admin = psycopg2.connect(url)
    admin.autocommit = True
    cur = admin.cursor()
    cur.execute(f'CREATE SCHEMA "{schema}"')
    admin.close()

    conn = psycopg2.connect(url)
    conn.autocommit = False
    cur = conn.cursor()
    cur.execute(f'SET search_path TO "{schema}"')
    yield conn
    conn.rollback()
    conn.close()

    admin = psycopg2.connect(url)
    admin.autocommit = True
    cur = admin.cursor()
    cur.execute(f'DROP SCHEMA "{schema}" CASCADE')
    admin.close()
