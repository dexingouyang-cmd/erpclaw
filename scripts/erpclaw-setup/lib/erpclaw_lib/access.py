"""Core access-control interface (X-01).

Design basis: A-4.3.10.3.61 V2 section 1.1-1.7, under Upstream Integration
Spec v1.0. Where this module and the design disagree, the task book wins.

Contract
--------
* Permission vocabulary: the 16 permission names actually used at core
  call sites. Anything else is refused as ``unknown_permission`` before any
  provider is consulted.
* ``require_company_access`` / ``require_system_access`` never commit and
  never roll back the caller's connection; a refusal raises
  :class:`AccessDenied` carrying a ``reason_code``. The provider's own
  ``PermissionDenied`` is translated by the adapter with its
  ``reason_code`` passed through unchanged.
* Provider resolution is lazy (first guard call in the process), in the
  same order as the 12 existing loaders: explicit registration, then the
  ``erpclaw_module`` table ``install_path`` (with ``scripts/db_query.py``
  appended), then ``$ERPCLAW_HOME/modules/erpclaw-localization-common/
  scripts/db_query.py``. Only one test-only override variable is
  recognised: ``ERPCLAW_ACCESS_PROVIDER_PATH``; when it is set, only that
  path is tried, and a missing or unloadable file is a hard refusal, never
  a silent skip.
* Refusal rules R-1 to R-8 (design section 1.5):

  - R-1: no provider found on any path. If the ``erpclaw_access_policy``
    marker says a provider is required, refuse
    ``provider_required_but_missing``; if the marker is absent (no row)
    or off (``provider_required`` is 0), allow and return
    ``(None, "no-provider")``, writing one stderr line per process.
  - R-2: a candidate file exists but no spec/loader can be built for it
    -> refuse ``provider_spec_invalid``. Classified under R-2 as well:
    the legacy variable ``ERPCLAW_LOCALIZATION_COMMON_PATH`` is set
    while ``ERPCLAW_ACCESS_PROVIDER_PATH`` is not -> refuse
    ``legacy_provider_env`` (distribution-only transitional check,
    remove after I-3; exclude from upstream patch).
  - R-3: ``exec_module`` raises any ``Exception`` -> refuse
    ``provider_load_failed``.
  - R-4: loaded, but a required protocol member is missing -> refuse
    ``provider_missing_member``.
  - R-5: the provider raises ``PermissionDenied`` -> refuse, with its
    ``reason_code`` passed through unchanged.
  - R-6: the provider raises any other ``Exception`` -> refuse
    ``provider_error``.
  - R-7: permission name outside the core vocabulary -> refuse
    ``unknown_permission`` without calling the provider.
  - R-8: ``SystemExit`` / ``KeyboardInterrupt`` (including a provider
    calling ``err()``) propagate unchanged; only ``Exception`` is caught.

* Marker semantics, as fixed by V2 section 1.7 (literal reading): the
  marker is read from ``erpclaw_access_policy`` (row ``id='default'``,
  column ``provider_required``) on the same connection, as a pure SELECT.
  A read failure -- the table does not exist, or the database is not
  readable -- is a refusal (``provider_policy_unreadable``), NOT an
  absent marker. "Table does not exist" is an unknown state, not
  "marker does not exist". Consequently, in a database where the marker
  table has not been created yet (it is created in step 7, X-01c), the
  no-provider allow path is unreachable: the marker read fails first and
  the call is refused. Tests that need the no-provider allow scenario
  must first create the marker table and set ``provider_required`` to 0.
* Diagnostics go to stderr only; this module never writes to stdout.
* Resolution results -- success, load failure, and the R-1 marker
  decision -- are cached for the life of the process. Explicit
  registration is consulted before the cache, so a registered provider
  always wins. ``_reset_cache`` clears all of it; it exists for tests.
"""

import importlib.util
import os
import sys
import uuid

from erpclaw_lib import actor as _actor

__all__ = [
    "AccessDenied",
    "PERMISSIONS",
    "COMPANY_PERMISSIONS",
    "SYSTEM_PERMISSIONS",
    "current_os_account",
    "register_access_provider",
    "get_access_provider",
    "require_company_access",
    "require_system_access",
]

# -- Permission vocabulary (design section 1.1: 16 names, call-site actuals) --

COMPANY_PERMISSIONS = frozenset((
    "read",
    "draft",
    "hr_write",
    "hr_read",
    "payroll_write",
    "payroll_read",
    "post",
    "bank_read",
    "tax_write",
    "bank_write",
    "audit_read",
    "payroll_approve",
    "tax_read",
))

SYSTEM_PERMISSIONS = frozenset((
    "system_audit_read",
    "system_identity_read",
    "system_credential_read",
))

PERMISSIONS = COMPANY_PERMISSIONS | SYSTEM_PERMISSIONS

# Protocol members a provider must supply (design sections 1.3 and 2.1).
_REQUIRED_MEMBERS = (
    "require_company_access_in_txn",
    "require_system_access_in_txn",
)

_PROVIDER_MODULE_NAME = "erpclaw-localization-common"
_PROVIDER_FILE = os.path.join("scripts", "db_query.py")
_PROVIDER_ENV_OVERRIDE = "ERPCLAW_ACCESS_PROVIDER_PATH"
_LEGACY_PROVIDER_ENV = "ERPCLAW_LOCALIZATION_COMMON_PATH"
_HOME_ENV = "ERPCLAW_HOME"
_HOME_DEFAULT = os.path.expanduser("~/.openclaw/erpclaw")

# Reason codes for refusals raised by this module itself (R-5 passes the
# provider's own reason_code through unchanged instead).
REASON_UNKNOWN_PERMISSION = "unknown_permission"
REASON_PROVIDER_REQUIRED_BUT_MISSING = "provider_required_but_missing"
REASON_PROVIDER_POLICY_UNREADABLE = "provider_policy_unreadable"
REASON_PROVIDER_SPEC_INVALID = "provider_spec_invalid"
REASON_PROVIDER_LOAD_FAILED = "provider_load_failed"
REASON_PROVIDER_MISSING_MEMBER = "provider_missing_member"
REASON_PROVIDER_ERROR = "provider_error"
REASON_LEGACY_PROVIDER_ENV = "legacy_provider_env"


class AccessDenied(Exception):
    """Refusal from the core access interface.

    Carries ``reason_code`` (a stable string, see R-1..R-7). This is the
    core-side exception, deliberately distinct from the provider's
    ``PermissionDenied``: the core must not import the provider's
    exception type (that would reverse the dependency direction).
    """

    def __init__(self, reason_code, message=None):
        self.reason_code = reason_code
        super().__init__(message or reason_code)

    def __str__(self):
        return "%s: %s" % (self.reason_code, super().__str__())


class _LoadFailed(Exception):
    """Internal marker: a candidate file exists but no spec/loader (R-2)."""


# -- Registry / caches (per process; every action is a fresh process) --------

_registered = None        # (name, provider) from register_access_provider
_resolved = None          # (name, provider) once file resolution succeeds
_cached_failure = None    # AccessDenied once resolution/refusal is cached
_no_provider_warned = False


def _reset_cache():
    """Clear registration, resolution cache and failure cache (tests only)."""
    global _registered, _resolved, _cached_failure, _no_provider_warned
    _registered = None
    _resolved = None
    _cached_failure = None
    _no_provider_warned = False


def _diag(message):
    """Write one diagnostic line to stderr; never raises, never stdout."""
    try:
        sys.stderr.write("erpclaw-access: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def current_os_account():
    """Current OS account. Never raises; None, a name, or ``"uid:<n>"``.

    Thin wrapper over ``erpclaw_lib.actor.os_account()``.
    """
    try:
        return _actor.os_account()
    except Exception:
        return None


def register_access_provider(name, provider):
    """Register the access provider explicitly (tests / provider main()).

    Re-registering the same name is idempotent (the first registration
    stands). Registering a different name while one is already known
    raises ``ValueError``: v1 has a single provider.
    """
    global _registered
    if not isinstance(name, str) or not name:
        raise ValueError("provider name must be a non-empty string")
    if provider is None:
        raise ValueError("provider must not be None")
    known = _registered or _resolved
    if known is not None:
        if known[0] == name:
            return None
        raise ValueError(
            "access provider already registered as %r; v1 allows one" % known[0])
    _registered = (name, provider)
    return None


def get_access_provider():
    """Return ``(name, provider)`` or ``(None, None)``.

    Read-only: never triggers resolution.
    """
    if _registered is not None:
        return _registered
    if _resolved is not None:
        return _resolved
    return (None, None)


# -- Marker table (design section 1.7) ---------------------------------------

def _read_provider_required(conn):
    """Read the ``erpclaw_access_policy`` marker on the same connection.

    Returns ``True`` when the marker row exists and ``provider_required``
    is truthy, ``False`` when the row is absent or the flag is 0.
    Raises :class:`AccessDenied` with
    ``provider_policy_unreadable`` when the read itself fails (table
    missing, database unreadable). Pure SELECT; no write.
    """
    try:
        row = conn.execute(
            "SELECT provider_required FROM erpclaw_access_policy "
            "WHERE id = 'default'"
        ).fetchone()
    except Exception as exc:
        _diag("policy marker unreadable: %s: %s" % (type(exc).__name__, exc))
        raise AccessDenied(
            REASON_PROVIDER_POLICY_UNREADABLE,
            "access policy marker could not be read: %s: %s"
            % (type(exc).__name__, exc))
    if row is None:
        return False
    return bool(row[0])


# -- Provider loading (design sections 1.3 and 1.5) ---------------------------

def _load_candidate(path):
    """Load one candidate provider file; the whole load is one try block.

    Returns the loaded module. Raises :class:`AccessDenied` (R-2/R-3/R-4)
    on any failure; ``SystemExit`` / ``KeyboardInterrupt`` propagate (R-8).
    """
    try:
        spec = importlib.util.spec_from_file_location(
            "erpclaw_access_provider", path)
        if spec is None or spec.loader is None:
            raise _LoadFailed("no spec/loader for %s" % path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except _LoadFailed as exc:
        _diag("provider load failed (R-2 spec invalid): %s" % exc)
        raise AccessDenied(
            REASON_PROVIDER_SPEC_INVALID,
            "access provider spec invalid: %s" % exc)
    except Exception as exc:
        _diag("provider load failed (R-3 exec): %s: %s"
              % (type(exc).__name__, exc))
        raise AccessDenied(
            REASON_PROVIDER_LOAD_FAILED,
            "access provider could not be loaded: %s: %s"
            % (type(exc).__name__, exc))
    missing = [m for m in _REQUIRED_MEMBERS
               if not callable(getattr(module, m, None))]
    if missing:
        _diag("provider load failed (R-4 missing members): %s"
              % ", ".join(missing))
        raise AccessDenied(
            REASON_PROVIDER_MISSING_MEMBER,
            "access provider is missing required members: %s"
            % ", ".join(missing))
    return module


def _check_provider_members(provider, where):
    """Duck-type check for an explicitly registered provider (R-4)."""
    missing = [m for m in _REQUIRED_MEMBERS
               if not callable(getattr(provider, m, None))]
    if missing:
        _diag("provider rejected (R-4 missing members at %s): %s"
              % (where, ", ".join(missing)))
        raise AccessDenied(
            REASON_PROVIDER_MISSING_MEMBER,
            "access provider is missing required members: %s"
            % ", ".join(missing))


def _candidate_paths(conn):
    """Ordered candidate file paths, or the single override path.

    Returns ``(paths, override_only)``. When the override variable is set,
    only that one path is returned and a missing/unloadable file is a hard
    refusal, never a silent skip.
    """
    override = os.environ.get(_PROVIDER_ENV_OVERRIDE)
    if override:
        return ([override], True)
    paths = []
    try:
        row = conn.execute(
            "SELECT install_path FROM erpclaw_module WHERE name = ? "
            "AND install_status = 'installed'",
            (_PROVIDER_MODULE_NAME,),
        ).fetchone()
        if row and row[0]:
            paths.append(os.path.join(row[0], _PROVIDER_FILE))
    except Exception:
        # Same as today's loaders: a failed module-table lookup just
        # yields no candidate from this path.
        pass
    home = os.environ.get(_HOME_ENV, _HOME_DEFAULT)
    paths.append(os.path.join(
        home, "modules", _PROVIDER_MODULE_NAME, _PROVIDER_FILE))
    return (paths, False)


def _load_provider(conn):
    """Load the provider module, without any marker decision.

    Shared by :func:`_resolve_provider` and :func:`provider_attr`.
    Returns ``(name, provider, tried)`` where ``tried`` is the list of
    candidate paths examined, or ``(None, None, tried)`` when no
    provider file exists on any candidate path. Raises
    :class:`AccessDenied` for R-2/R-3/R-4 load failures (via
    :func:`_load_candidate`) and for the legacy-variable refusal
    (``legacy_provider_env``). Never reads the marker table and never
    writes the R-1 allow line. Consults the shared ``_registered`` /
    ``_resolved`` / ``_cached_failure`` caches.
    """
    global _resolved
    if _registered is not None:
        return (_registered[0], _registered[1], [])
    if _resolved is not None:
        return (_resolved[0], _resolved[1], [])
    if _cached_failure is not None:
        cached = _cached_failure
        raise AccessDenied(
            cached.reason_code,
            cached.args[0] if cached.args else cached.reason_code)
    # distribution-only transitional, remove after I-3; exclude from
    # upstream patch. The legacy variable names the provider file the
    # old loaders read; this module no longer reads it. Refuse (R-2)
    # instead of silently ignoring it, so a stale setup fails loudly
    # instead of running unguarded. When the new variable is also set,
    # only the new variable is used and this check does not fire.
    if (os.environ.get(_LEGACY_PROVIDER_ENV)
            and not os.environ.get(_PROVIDER_ENV_OVERRIDE)):
        _diag("legacy %s is set but %s is not; set %s to the provider "
              "file instead" % (_LEGACY_PROVIDER_ENV,
                                _PROVIDER_ENV_OVERRIDE,
                                _PROVIDER_ENV_OVERRIDE))
        raise AccessDenied(
            REASON_LEGACY_PROVIDER_ENV,
            "legacy provider variable %s is set; use %s instead"
            % (_LEGACY_PROVIDER_ENV, _PROVIDER_ENV_OVERRIDE))
    paths, override_only = _candidate_paths(conn)
    tried = []
    for path in paths:
        tried.append(path)
        if override_only and not os.path.isfile(path):
            _diag("provider load failed (R-3 override missing): %s" % path)
            raise AccessDenied(
                REASON_PROVIDER_LOAD_FAILED,
                "access provider override file does not exist: %s" % path)
        if not os.path.isfile(path):
            continue
        # A candidate that exists but cannot be loaded is "found but
        # broken": hard refusal, never fall through to the next path.
        module = _load_candidate(path)
        _resolved = (_PROVIDER_MODULE_NAME, module)
        return (_resolved[0], _resolved[1], tried)
    return (None, None, tried)


def _resolve_provider(conn):
    """Resolve (and cache) the provider for this process.

    Returns ``(name, provider)`` or ``(None, None)`` for a clean R-1
    allow. Raises :class:`AccessDenied` for R-1 with the marker on,
    marker-read failure, and R-2/R-3/R-4 load failures.
    """
    global _resolved, _cached_failure
    try:
        name, provider, tried = _load_provider(conn)
        if provider is not None:
            return (name, provider)
        # R-1: no provider file found on any path. Read the marker before
        # allowing; a marker read failure is itself a refusal (V2 1.7).
        if _read_provider_required(conn):
            _diag("provider required by marker but missing (R-1); "
                  "tried: %s" % ", ".join(tried))
            raise AccessDenied(
                REASON_PROVIDER_REQUIRED_BUT_MISSING,
                "access provider is required by erpclaw_access_policy "
                "but no provider was found; tried: %s" % ", ".join(tried))
        _resolved = (None, None)
        return _resolved
    except AccessDenied as exc:
        # Cache the refusal (load failures and R-1 decisions alike) so
        # the process never retries a broken module load; the cached
        # failure is never confused with a successful resolution.
        _cached_failure = exc
        raise


# -- Forwarding to the provider (design sections 1.2 and 1.5) -----------------

def _is_provider_denied(exc):
    """True when ``exc`` is the provider's PermissionDenied (duck-typed).

    The core must not import the provider's exception type, so detection
    is by class name plus a ``reason_code`` attribute.
    """
    return (type(exc).__name__ == "PermissionDenied"
            and isinstance(getattr(exc, "reason_code", None), str))


def _forward(provider, method_name, args, kwargs):
    """Call a provider in-txn method and translate its outcome (R-5/R-6).

    Returns the provider's ``(operator_id, granted_via_or_role)`` 2-tuple
    unchanged. A provider ``PermissionDenied`` keeps its ``reason_code``
    (R-5); any other ``Exception`` becomes ``provider_error`` (R-6).
    ``SystemExit`` / ``KeyboardInterrupt`` propagate (R-8).
    """
    method = getattr(provider, method_name)
    try:
        result = method(*args, **kwargs)
    except Exception as exc:
        if _is_provider_denied(exc):
            raise AccessDenied(exc.reason_code, str(exc))
        _diag("provider %s failed (R-6): %s: %s"
              % (method_name, type(exc).__name__, exc))
        raise AccessDenied(
            REASON_PROVIDER_ERROR,
            "access provider %s failed: %s: %s"
            % (method_name, type(exc).__name__, exc))
    if not isinstance(result, tuple) or len(result) != 2:
        _diag("provider %s returned a malformed result (R-6): %r"
              % (method_name, result))
        raise AccessDenied(
            REASON_PROVIDER_ERROR,
            "access provider %s returned a malformed result" % method_name)
    return result


def _no_provider_allow():
    """The R-1 allow path: one stderr line per process, then allow."""
    global _no_provider_warned
    if not _no_provider_warned:
        _no_provider_warned = True
        _diag("access provider: none \u2014 allowing without policy check "
              "(provider_not_found)")
    return (None, "no-provider")


def _request_id(request_id):
    return request_id if request_id is not None else uuid.uuid4().hex


def require_company_access(conn, company_id, permission, *,
                           claim=None, request_id=None):
    """Company-level access check. Never commits, never rolls back.

    Success returns ``(operator_id, granted_via)``; refusal raises
    :class:`AccessDenied`. With no provider and the marker off/absent,
    returns ``(None, "no-provider")``.
    """
    if permission not in COMPANY_PERMISSIONS:
        raise AccessDenied(
            REASON_UNKNOWN_PERMISSION,
            "unknown permission: %r" % (permission,))
    _name, provider = _resolve_provider(conn)
    if provider is None:
        return _no_provider_allow()
    _check_provider_members(provider, "require_company_access")
    return _forward(
        provider, "require_company_access_in_txn",
        (conn, current_os_account(), company_id, permission),
        {"claim": claim, "request_id": _request_id(request_id)})


def require_system_access(conn, permission, *, claim=None, request_id=None):
    """System-level access check. Never commits, never rolls back.

    Success returns ``(operator_id, role)``; refusal raises
    :class:`AccessDenied`. With no provider and the marker off/absent,
    returns ``(None, "no-provider")``.
    """
    if permission not in SYSTEM_PERMISSIONS:
        raise AccessDenied(
            REASON_UNKNOWN_PERMISSION,
            "unknown permission: %r" % (permission,))
    _name, provider = _resolve_provider(conn)
    if provider is None:
        return _no_provider_allow()
    _check_provider_members(provider, "require_system_access")
    return _forward(
        provider, "require_system_access_in_txn",
        (conn, current_os_account(), permission),
        {"claim": claim, "request_id": _request_id(request_id)})


# -- Transitional provider attributes (P-07 replaces this) -------------------

def provider_attr(conn, name):
    """Return one callable attribute of the provider, or ``None``.

    Transitional helper for provider functions that are not access
    guards (for example ``payroll_content_hash``) until P-07 defines
    a core interface for them. Resolution reuses
    :func:`_load_provider` (same candidate paths, same failure cache,
    R-2/R-3/R-4 unchanged): a broken provider is still refused, never
    silently skipped. When no provider is found, or the provider has
    no callable attribute of that name, returns ``None``. Never reads
    the marker table, never writes an extra stderr line, never commits
    or rolls back. A load failure is cached like any other resolution
    failure, so a later guard call in the same process sees the same
    refusal instead of retrying the load.
    """
    global _cached_failure
    try:
        _name, provider, _tried = _load_provider(conn)
    except AccessDenied as exc:
        _cached_failure = exc
        raise
    if provider is None:
        return None
    attr = getattr(provider, name, None)
    return attr if callable(attr) else None
