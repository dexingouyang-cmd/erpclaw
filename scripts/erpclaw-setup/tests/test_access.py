"""Tests for the core access-control interface (X-01, A-4.3.10.3.62 step 3).

Design basis: A-4.3.10.3.61 V2 sections 1.1-1.7. The provider used here is
always a test double (object or a local fake module file under tmp_path):
the real common in-txn guards are being written on a parallel track and
are NOT a dependency of these tests. Only the resolver's file-loading
paths are exercised against real files.

V2 literal semantics under test (section 1.7): the marker table
``erpclaw_access_policy`` does not exist yet in this step (created in
step 7, X-01c), so a marker read failure -- including "table does not
exist" -- is a refusal (``provider_policy_unreadable``), not an absent
marker. The no-provider allow scenario therefore needs the marker table
created first with ``provider_required`` set to 0.

Test databases live under tmp_path (TMPDIR=$W/tmp in this task); no /tmp.
Run with the local pytest shim (no pytest installed on this machine):
  python3 run_pytest.py --basetemp $W/tmp/shim-pytest <this file>
or with real pytest.
"""
import os
import re
import sqlite3
import sys
import types

import pytest

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

import setup_helpers  # noqa: E402  (binds erpclaw_lib to this tree)
from erpclaw_lib import access  # noqa: E402
from erpclaw_lib import actor  # noqa: E402


# -- Test doubles -------------------------------------------------------------

class PermissionDenied(Exception):
    """Test double named exactly like common's exception (duck-typed).

    access.py detects the provider's denial by class name plus a
    ``reason_code`` attribute, never by importing common's type.
    """

    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


_ALLOW_MODULE_SRC = '''\
class PermissionDenied(Exception):
    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    return ("op-1", "role:operator")


def require_system_access_in_txn(conn, os_account, permission,
                                 claim=None, request_id=None):
    return ("op-1", "system_admin")
'''

_HOME_MODULE_SRC = _ALLOW_MODULE_SRC.replace('"op-1"', '"op-home"')
_MODULE_TABLE_SRC = _ALLOW_MODULE_SRC.replace('"op-1"', '"op-module"')
_ENV_MODULE_SRC = _ALLOW_MODULE_SRC.replace('"op-1"', '"op-env"')
_OTHER_MODULE_SRC = _ALLOW_MODULE_SRC.replace('"op-1"', '"op-other"')

_DENY_MODULE_SRC = '''\
class PermissionDenied(Exception):
    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    raise PermissionDenied("operator_not_registered")


def require_system_access_in_txn(conn, os_account, permission,
                                 claim=None, request_id=None):
    raise PermissionDenied("operator_not_registered")
'''

_BOOM_MODULE_SRC = '''\
class PermissionDenied(Exception):
    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    raise RuntimeError("provider blew up")


def require_system_access_in_txn(conn, os_account, permission,
                                 claim=None, request_id=None):
    raise RuntimeError("provider blew up")
'''

_EXIT_MODULE_SRC = '''\
class PermissionDenied(Exception):
    def __init__(self, reason_code):
        self.reason_code = reason_code
        super().__init__(reason_code)


def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    raise SystemExit(3)


def require_system_access_in_txn(conn, os_account, permission,
                                 claim=None, request_id=None):
    raise SystemExit(3)
'''

_KI_MODULE_SRC = _EXIT_MODULE_SRC.replace(
    "raise SystemExit(3)", "raise KeyboardInterrupt()")

_MISSING_MEMBER_SRC = '''\
def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    return ("op-1", "role:operator")
'''

_MALFORMED_MODULE_SRC = '''\
def require_company_access_in_txn(conn, os_account, company_id, permission,
                                  claim=None, request_id=None):
    return "not-a-tuple"


def require_system_access_in_txn(conn, os_account, permission,
                                 claim=None, request_id=None):
    return ("op-1", "system_admin")
'''


def _write_module(directory, source, filename="db_query.py"):
    path = os.path.join(str(directory), "scripts", filename)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(source)
    return path


def _write_home_provider(home_dir, source):
    path = os.path.join(str(home_dir), "modules",
                        "erpclaw-localization-common", "scripts", "db_query.py")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(source)
    return path


def _make_conn(tmp_path, name="t.sqlite", policy="missing",
               module_install_path=None):
    """Fresh sqlite3 connection. ``policy``: missing | absent | 0 | 1."""
    path = str(tmp_path / name)
    conn = sqlite3.connect(path)
    if policy != "missing":
        conn.execute(
            "CREATE TABLE erpclaw_access_policy ("
            "id TEXT PRIMARY KEY, provider_required INTEGER NOT NULL "
            "DEFAULT 0, provider_name TEXT, updated_at TEXT)")
        if policy in (0, 1):
            conn.execute(
                "INSERT INTO erpclaw_access_policy (id, provider_required) "
                "VALUES ('default', ?)", (policy,))
    if module_install_path is not None:
        conn.execute(
            "CREATE TABLE erpclaw_module (name TEXT, install_path TEXT, "
            "install_status TEXT)")
        conn.execute(
            "INSERT INTO erpclaw_module (name, install_path, "
            "install_status) VALUES ('erpclaw-localization-common', ?, "
            "'installed')", (module_install_path,))
    conn.commit()
    return conn


def _denied_code(call):
    """Run ``call``; return the AccessDenied reason_code, or fail."""
    try:
        call()
    except access.AccessDenied as exc:
        return exc.reason_code
    raise AssertionError("expected AccessDenied, call succeeded")


def _object_provider(calls=None, company_result=("op-1", "role:operator"),
                     system_result=("op-1", "system_admin")):
    def company(conn, os_account, company_id, permission,
                claim=None, request_id=None):
        if calls is not None:
            calls.append(("company", os_account, company_id, permission,
                          claim, request_id))
        return company_result

    def system(conn, os_account, permission, claim=None, request_id=None):
        if calls is not None:
            calls.append(("system", os_account, permission, claim, request_id))
        return system_result

    return types.SimpleNamespace(
        require_company_access_in_txn=company,
        require_system_access_in_txn=system)


class _RecordingConn:
    """sqlite3 connection wrapper that fails loudly on commit/rollback."""

    def __init__(self, real):
        self._real = real
        self.commits = 0
        self.rollbacks = 0

    def commit(self):
        self.commits += 1
        raise AssertionError("access must not commit")

    def rollback(self):
        self.rollbacks += 1
        raise AssertionError("access must not roll back")

    def __getattr__(self, name):
        return getattr(self._real, name)


# -- Per-test isolation ---------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_access(monkeypatch, tmp_path):
    access._reset_cache()
    monkeypatch.delenv("ERPCLAW_ACCESS_PROVIDER_PATH", raising=False)
    monkeypatch.delenv("ERPCLAW_LOCALIZATION_COMMON_PATH", raising=False)
    monkeypatch.delenv("ERPCLAW_HOME", raising=False)
    monkeypatch.setenv("ERPCLAW_HOME", str(tmp_path / "home"))
    yield
    access._reset_cache()
    monkeypatch.delenv("ERPCLAW_ACCESS_PROVIDER_PATH", raising=False)
    monkeypatch.delenv("ERPCLAW_LOCALIZATION_COMMON_PATH", raising=False)


# -- Vocabulary and helpers -----------------------------------------------------

def test_permission_vocabulary_is_exactly_the_16_in_use():
    assert access.PERMISSIONS == frozenset((
        "read", "draft", "hr_write", "hr_read", "payroll_write",
        "payroll_read", "post", "bank_read", "tax_write", "bank_write",
        "audit_read", "payroll_approve", "tax_read",
        "system_audit_read", "system_identity_read",
        "system_credential_read"))
    assert len(access.COMPANY_PERMISSIONS) == 13
    assert len(access.SYSTEM_PERMISSIONS) == 3
    assert access.COMPANY_PERMISSIONS | access.SYSTEM_PERMISSIONS \
        == access.PERMISSIONS
    assert "close" not in access.PERMISSIONS  # common-only, not core v1


def test_current_os_account_matches_actor_and_never_raises():
    assert access.current_os_account() == actor.os_account()
    assert access.current_os_account() is None or isinstance(
        access.current_os_account(), str)


def test_access_denied_carries_reason_code_in_str():
    exc = access.AccessDenied("operator_not_registered")
    assert exc.reason_code == "operator_not_registered"
    assert "operator_not_registered" in str(exc)


# -- Explicit registration ------------------------------------------------------

def test_registered_provider_company_and_system_allow(tmp_path):
    conn = _make_conn(tmp_path)
    access.register_access_provider("fake", _object_provider())
    assert access.require_company_access(conn, "c1", "read") == (
        "op-1", "role:operator")
    assert access.require_system_access(conn, "system_audit_read") == (
        "op-1", "system_admin")
    conn.close()


def test_register_same_name_is_idempotent_first_registration_stands(tmp_path):
    conn = _make_conn(tmp_path)
    first = _object_provider(company_result=("op-first", "via-first"))
    second = _object_provider(company_result=("op-second", "via-second"))
    access.register_access_provider("fake", first)
    access.register_access_provider("fake", second)  # no error
    assert access.require_company_access(conn, "c1", "read") == (
        "op-first", "via-first")
    conn.close()


def test_register_different_name_raises_value_error():
    access.register_access_provider("one", _object_provider())
    try:
        access.register_access_provider("two", _object_provider())
    except ValueError:
        return
    raise AssertionError("expected ValueError for a second provider name")


def test_get_access_provider_is_read_only_no_resolution(
        tmp_path, monkeypatch):
    assert access.get_access_provider() == (None, None)
    mod_dir = tmp_path / "common-mod"
    _write_module(mod_dir, _ALLOW_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH",
                       os.path.join(str(mod_dir), "scripts", "db_query.py"))
    # Still (None, None): get must not trigger resolution.
    assert access.get_access_provider() == (None, None)
    conn = _make_conn(tmp_path)
    assert access.require_company_access(conn, "c1", "read") == (
        "op-1", "role:operator")
    name, provider = access.get_access_provider()
    assert name == "erpclaw-localization-common"
    assert provider is not None
    conn.close()


# -- R-7 unknown permission -------------------------------------------------------

def test_unknown_permission_company_does_not_call_provider(tmp_path):
    conn = _make_conn(tmp_path)
    calls = []
    access.register_access_provider("fake", _object_provider(calls))
    code = _denied_code(
        lambda: access.require_company_access(conn, "c1", "close"))
    assert code == "unknown_permission"
    assert calls == []
    conn.close()


def test_unknown_permission_system_and_crossed_sets(tmp_path):
    conn = _make_conn(tmp_path)
    access.register_access_provider("fake", _object_provider())
    # Company-only permission through the system entry.
    assert _denied_code(
        lambda: access.require_system_access(conn, "read")
    ) == "unknown_permission"
    # System-only permission through the company entry.
    assert _denied_code(
        lambda: access.require_company_access(
            conn, "c1", "system_audit_read")
    ) == "unknown_permission"
    conn.close()


# -- R-1 no provider: allow / marker / marker-read failure ------------------------

def test_no_provider_allow_when_marker_off(tmp_path, capsys):
    conn = _make_conn(tmp_path, policy=0)
    assert access.require_company_access(conn, "c1", "read") == (
        None, "no-provider")
    assert access.require_system_access(conn, "system_audit_read") == (
        None, "no-provider")
    out, err = capsys.readouterr()
    assert out == ""
    assert err.count("provider_not_found") == 1  # one line per process
    assert "allowing without policy check" in err
    conn.close()


def test_no_provider_allow_when_marker_row_absent(tmp_path):
    conn = _make_conn(tmp_path, policy="absent")
    assert access.require_company_access(conn, "c1", "read") == (
        None, "no-provider")
    conn.close()


def test_no_provider_deny_when_marker_on(tmp_path):
    conn = _make_conn(tmp_path, policy=1)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_required_but_missing"
    assert _denied_code(
        lambda: access.require_system_access(conn, "system_audit_read")
    ) == "provider_required_but_missing"
    conn.close()


def test_no_provider_deny_when_marker_table_missing(tmp_path):
    # V2 section 1.7, literal: "table does not exist" is an unknown state,
    # not an absent marker, so the marker read failure refuses.
    conn = _make_conn(tmp_path, policy="missing")
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_policy_unreadable"
    conn.close()


def test_no_provider_allow_does_not_commit_or_roll_back(tmp_path):
    conn = _make_conn(tmp_path, policy=0)
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t (v) VALUES ('pending')")
    proxy = _RecordingConn(conn)
    assert access.require_company_access(proxy, "c1", "read") == (
        None, "no-provider")
    assert proxy.commits == 0 and proxy.rollbacks == 0
    assert conn.in_transaction  # pending write still uncommitted
    reader = sqlite3.connect(str(tmp_path / "t.sqlite"))
    assert reader.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0
    reader.close()
    conn.close()


# -- Resolution paths: module table, $ERPCLAW_HOME, env override ------------------

def test_resolve_via_module_table(tmp_path):
    mod_dir = tmp_path / "common-mod"
    _write_module(mod_dir, _MODULE_TABLE_SRC)
    conn = _make_conn(tmp_path, module_install_path=str(mod_dir))
    assert access.require_company_access(conn, "c1", "read") == (
        "op-module", "role:operator")
    assert access.get_access_provider()[0] == "erpclaw-localization-common"
    conn.close()


def test_module_table_beats_home_fallback(tmp_path):
    mod_dir = tmp_path / "common-mod"
    _write_module(mod_dir, _MODULE_TABLE_SRC)
    _write_home_provider(tmp_path / "home", _HOME_MODULE_SRC)
    conn = _make_conn(tmp_path, module_install_path=str(mod_dir))
    assert access.require_company_access(conn, "c1", "read") == (
        "op-module", "role:operator")
    conn.close()


def test_resolve_via_home_fallback(tmp_path):
    _write_home_provider(tmp_path / "home", _HOME_MODULE_SRC)
    conn = _make_conn(tmp_path)  # no erpclaw_module table at all
    assert access.require_company_access(conn, "c1", "read") == (
        "op-home", "role:operator")
    conn.close()


def test_env_override_is_the_only_path(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    env_path = _write_module(mod_dir, _ENV_MODULE_SRC)
    other_dir = tmp_path / "other-mod"
    _write_module(other_dir, _OTHER_MODULE_SRC)
    _write_home_provider(tmp_path / "home", _HOME_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", env_path)
    conn = _make_conn(tmp_path, module_install_path=str(other_dir))
    assert access.require_company_access(conn, "c1", "read") == (
        "op-env", "role:operator")
    conn.close()


def test_env_override_missing_file_is_hard_deny_no_fallback(
        tmp_path, monkeypatch):
    # A good provider sits on the home fallback path; it must NOT be used.
    _write_home_provider(tmp_path / "home", _HOME_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH",
                       str(tmp_path / "does-not-exist" / "db_query.py"))
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_load_failed"
    conn.close()


# -- R-2 / R-3 / R-4 ---------------------------------------------------------------

def test_r2_spec_invalid_for_unknown_suffix(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, "x = 1\n", filename="db_query.txt")
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_spec_invalid"
    conn.close()


def test_r3_exec_module_raises(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, 'raise RuntimeError("import boom")\n')
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_load_failed"
    conn.close()


def test_r4_missing_member_in_loaded_module(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, _MISSING_MEMBER_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_missing_member"
    conn.close()


def test_r4_missing_member_in_registered_object(tmp_path):
    conn = _make_conn(tmp_path)
    partial = types.SimpleNamespace(
        require_company_access_in_txn=lambda *a, **k: ("op-1", "x"))
    access.register_access_provider("fake", partial)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_missing_member"
    conn.close()


# -- R-5 / R-6 / R-8 ------------------------------------------------------------------

def test_r5_provider_permission_denied_reason_code_passes_through(tmp_path):
    conn = _make_conn(tmp_path)

    def deny_company(conn, os_account, company_id, permission,
                     claim=None, request_id=None):
        raise PermissionDenied("operator_not_registered")

    def deny_system(conn, os_account, permission,
                    claim=None, request_id=None):
        raise PermissionDenied("operator_not_registered")

    provider = types.SimpleNamespace(
        require_company_access_in_txn=deny_company,
        require_system_access_in_txn=deny_system)
    access.register_access_provider("fake", provider)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "operator_not_registered"
    assert _denied_code(
        lambda: access.require_system_access(conn, "system_audit_read")
    ) == "operator_not_registered"
    conn.close()


def test_r5_provider_denied_via_loaded_module(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, _DENY_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "operator_not_registered"
    conn.close()


def test_r6_provider_other_exception(tmp_path):
    conn = _make_conn(tmp_path)

    def boom(*args, **kwargs):
        raise RuntimeError("provider blew up")

    provider = types.SimpleNamespace(
        require_company_access_in_txn=boom,
        require_system_access_in_txn=boom)
    access.register_access_provider("fake", provider)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_error"
    conn.close()


def test_r6_provider_malformed_return(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, _MALFORMED_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_error"
    conn.close()


def test_r8_systemexit_propagates(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, _EXIT_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    try:
        access.require_company_access(conn, "c1", "read")
    except SystemExit as exc:
        assert exc.code == 3
    else:
        raise AssertionError("expected SystemExit to propagate")
    conn.close()


def test_r8_keyboardinterrupt_propagates(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, _KI_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    try:
        access.require_company_access(conn, "c1", "read")
    except KeyboardInterrupt:
        pass
    else:
        raise AssertionError("expected KeyboardInterrupt to propagate")
    conn.close()


# -- Failure cache, forwarding, stdout -------------------------------------------------

def test_load_failure_is_cached_no_second_exec(tmp_path, monkeypatch):
    count_path = str(tmp_path / "load-count.txt")
    source = ("with open(%r, 'a', encoding='utf-8') as fh:\n"
              "    fh.write('loaded\\n')\n"
              "raise RuntimeError('import boom')\n" % count_path)
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, source)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_load_failed"
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_load_failed"
    with open(count_path, encoding="utf-8") as fh:
        assert len(fh.readlines()) == 1  # loaded exactly once
    conn.close()


def test_cached_failure_does_not_block_explicit_registration(
        tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, 'raise RuntimeError("import boom")\n')
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "provider_load_failed"
    access.register_access_provider("fake", _object_provider())
    assert access.require_company_access(conn, "c1", "read") == (
        "op-1", "role:operator")
    conn.close()


def test_provider_receives_os_account_claim_request_id(tmp_path):
    conn = _make_conn(tmp_path)
    calls = []
    access.register_access_provider("fake", _object_provider(calls))
    access.require_company_access(conn, "c7", "post", claim={"k": "v"},
                                  request_id="req-123")
    kind, os_account, company_id, permission, claim, request_id = calls[0]
    assert kind == "company"
    assert os_account == actor.os_account()
    assert company_id == "c7" and permission == "post"
    assert claim == {"k": "v"}
    assert request_id == "req-123"
    access.require_company_access(conn, "c7", "read")
    assert re.fullmatch(r"[0-9a-f]{32}", calls[1][5]) is not None
    conn.close()


def test_no_commit_or_rollback_on_provider_allow(tmp_path):
    conn = _make_conn(tmp_path)
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t (v) VALUES ('pending')")
    proxy = _RecordingConn(conn)
    access.register_access_provider("fake", _object_provider())
    assert access.require_company_access(proxy, "c1", "read") == (
        "op-1", "role:operator")
    assert proxy.commits == 0 and proxy.rollbacks == 0
    assert conn.in_transaction  # pending write still uncommitted
    reader = sqlite3.connect(str(tmp_path / "t.sqlite"))
    assert reader.execute("SELECT COUNT(*) FROM t").fetchone()[0] == 0
    reader.close()
    conn.close()


def test_stdout_stays_clean_on_allow_and_deny(tmp_path, capsys):
    conn = _make_conn(tmp_path, policy=0)
    access.require_company_access(conn, "c1", "read")
    _denied_code(lambda: access.require_company_access(conn, "c1", "close"))
    out, _err = capsys.readouterr()
    assert out == ""
    conn.close()


# -- Legacy variable (distribution-only transitional, remove after I-3) ---

def test_legacy_env_only_is_refused(tmp_path, monkeypatch, capsys):
    # Only the legacy variable is set: refuse as R-2 legacy_provider_env,
    # and say on stderr which variable to use instead.
    mod_dir = tmp_path / "legacy-mod"
    legacy_path = _write_module(mod_dir, _ALLOW_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_LOCALIZATION_COMMON_PATH", legacy_path)
    monkeypatch.delenv("ERPCLAW_ACCESS_PROVIDER_PATH", raising=False)
    conn = _make_conn(tmp_path, policy=0)
    assert _denied_code(
        lambda: access.require_company_access(conn, "c1", "read")
    ) == "legacy_provider_env"
    _out, err = capsys.readouterr()
    assert "ERPCLAW_ACCESS_PROVIDER_PATH" in err
    assert "ERPCLAW_LOCALIZATION_COMMON_PATH" in err
    conn.close()


def test_legacy_env_ignored_when_new_env_set(tmp_path, monkeypatch):
    # Both variables set: only the new variable is used. The legacy
    # file is syntactically broken, so using it would refuse R-3;
    # the call must succeed through the new-variable provider instead.
    legacy_dir = tmp_path / "legacy-mod"
    legacy_path = _write_module(legacy_dir, "def broken(:\n")
    env_dir = tmp_path / "env-mod"
    env_path = _write_module(env_dir, _ENV_MODULE_SRC)
    monkeypatch.setenv("ERPCLAW_LOCALIZATION_COMMON_PATH", legacy_path)
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", env_path)
    conn = _make_conn(tmp_path)
    assert access.require_company_access(conn, "c1", "read") == (
        "op-env", "role:operator")
    conn.close()


# -- provider_attr (transitional, P-07 replaces this) ---------------------------

def _attr_provider(**attrs):
    provider = _object_provider()
    for key, value in attrs.items():
        setattr(provider, key, value)
    return provider


def test_provider_attr_returns_callable_attribute(tmp_path):
    conn = _make_conn(tmp_path)
    seen = []

    def content_hash(c, run_id):
        seen.append(run_id)
        return "hash:" + run_id

    access.register_access_provider(
        "fake", _attr_provider(payroll_content_hash=content_hash))
    proxy = _RecordingConn(conn)
    fn = access.provider_attr(proxy, "payroll_content_hash")
    assert fn is content_hash
    assert fn(proxy, "run-1") == "hash:run-1"
    assert seen == ["run-1"]
    assert proxy.commits == 0 and proxy.rollbacks == 0
    conn.close()


def test_provider_attr_returns_none_without_provider(tmp_path, capsys):
    conn = _make_conn(tmp_path, policy=0)
    assert access.provider_attr(conn, "payroll_content_hash") is None
    _out, err = capsys.readouterr()
    assert err == ""
    conn.close()


def test_provider_attr_broken_provider_is_refused(tmp_path, monkeypatch):
    mod_dir = tmp_path / "env-mod"
    path = _write_module(mod_dir, "def broken(:\n")
    monkeypatch.setenv("ERPCLAW_ACCESS_PROVIDER_PATH", path)
    conn = _make_conn(tmp_path)
    assert _denied_code(
        lambda: access.provider_attr(conn, "payroll_content_hash")
    ) == "provider_load_failed"
    conn.close()


def test_provider_attr_missing_attribute_returns_none(tmp_path):
    conn = _make_conn(tmp_path)
    access.register_access_provider("fake", _object_provider())
    assert access.provider_attr(conn, "payroll_content_hash") is None
    assert access.provider_attr(conn, "no_such_attr") is None
    conn.close()
