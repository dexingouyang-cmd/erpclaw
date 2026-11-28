"""Core accounting-period interface (X-02).

Design basis: A-4.3.10.3.61 V2 section 3, under Upstream Integration
Spec v1.0. Where this module and the design disagree, the task book wins.
Shape mirrors ``erpclaw_lib.access`` (X-01).

Contract
--------
* Two hooks, both in-transaction only, never commit and never roll back
  the caller's connection; a refusal raises :class:`ValueError` (or
  :class:`NoPostableDate`, a ``ValueError`` subclass, for the
  no-postable-date case of :func:`next_postable_date`).
* ``assert_period_open(conn, company_id, posting_date)``: the posting
  date must fall in an OPEN/REOPENED period and after the freeze line.
  Failure messages carry the fixed prefix
  ``"GL Validation Step 10b Failed: "`` (V2 section 3.2). The
  provider's ``PeriodError`` code is kept as the message suffix.
* ``next_postable_date(conn, company_id, floor_date)``: the earliest
  postable date ``>= floor_date`` in an OPEN/REOPENED period, preferring
  today; raises :class:`NoPostableDate` when there is none. This hook
  never calls ``err()``: the "no date means refuse" policy stays in the
  caller's shell (journals ``_resolve_reversal_date``), which turns
  ``NoPostableDate`` into the BR-JR-03 error text.
* Provider protocol members (V2 section 3.4, ``_in_txn`` naming after
  the access interface): ``assert_period_open_in_txn`` and
  ``next_postable_date_in_txn``.
* One registry, one marker mechanism (V2 sections 3.4 and 3.6): provider
  resolution and the marker read are shared with ``erpclaw_lib.access``
  -- this module delegates to ``access._load_provider`` (same candidate
  paths, same ``ERPCLAW_ACCESS_PROVIDER_PATH`` override, same legacy
  variable check, same R-2/R-3/R-4 failure cache) and to
  ``access._read_provider_required`` (same ``erpclaw_access_policy``
  table, same ``provider_required`` column). No second registry, no
  second marker table, no second migration. The shared registry means
  ``register_period_provider`` is ``register_access_provider``: one
  provider module serves both interfaces.
* Marker semantics, option (b) (V2 section 3.6): no provider and the
  marker absent (no row) or off (``provider_required`` is 0) -> the
  core default implementation below runs, no refusal. Marker on
  (``provider_required`` is 1) while the provider is missing or fails
  to load -> refusal. A marker read failure (table missing, database
  unreadable) is a refusal (``provider_policy_unreadable``), NOT an
  absent marker -- the same literal reading as access section 1.7.
* Default implementations (V2 section 3.5): ``assert_period_open``
  reads core ``company.accounts_frozen_till_date`` only (NULL/empty
  allows; ``posting_date <= frozen`` refuses; missing company row
  refuses fail-closed); no ``context_role`` exemption is restored.
  ``next_postable_date`` first moves the floor past the freeze line,
  then derives from unclosed ``fiscal_year`` rows (today if it falls
  in one and is ``>= floor``, else the earliest ``max(start, floor)``).
  Both defaults are read-only: no ``xb_period_policy`` write-touch,
  no writes of any kind. The old core guard's second transaction check
  (gl_posting gp:179-182, re-verifying ``in_transaction`` after the
  write-touch) has no counterpart here because there is no write-touch
  to verify; the first check (autocommit without BEGIN refuses before
  any write) is kept in the hook wrapper.
* Diagnostics go to stderr only; this module never writes to stdout.
* Refusal rules R-1 to R-8 are the access rules, reused, not reinvented:
  R-1 no provider (marker decides default vs refuse), R-2 spec invalid
  (including the legacy-variable refusal ``legacy_provider_env``),
  R-3 load failure, R-4 missing protocol member, R-5 provider
  ``PeriodError`` passed through as the suffix, R-6 any other provider
  exception, R-8 ``SystemExit`` / ``KeyboardInterrupt`` propagate.
  ``AccessDenied`` raised by the shared loader is translated to
  ``ValueError`` with the reason code kept in the message, so callers
  can distinguish "no provider" from "provider refused".
"""

import os
import sys
from datetime import date as _date, timedelta as _td

from erpclaw_lib import access as _access

__all__ = [
    "NoPostableDate",
    "register_period_provider",
    "get_period_provider",
    "period_provider_present",
    "assert_period_open",
    "next_postable_date",
]

# Protocol members a provider must supply (V2 section 3.4).
_REQUIRED_MEMBERS = (
    "assert_period_open_in_txn",
    "next_postable_date_in_txn",
)

# Failure prefixes. The assert hook's prefix is fixed by V2 section 3.2;
# the next_postable_date hook has no fixed prefix in the design.
_PREFIX_ASSERT = "GL Validation Step 10b Failed"
_PREFIX_NEXT = "next_postable_date failed"


class NoPostableDate(ValueError):
    """No postable date exists at or after the floor date.

    A ``ValueError`` subclass, so a caller catching ``ValueError`` still
    sees the failure, while the journals shell can distinguish it from
    a provider/table error (which means "guard will decide") and turn
    it into the BR-JR-03 refusal. The provider signals the same case
    with its own ``NoPostableDate`` class (duck-typed by class name,
    the same pattern access uses for ``PermissionDenied``): the core
    must not import the provider's exception type.
    """


def _diag(message):
    """Write one diagnostic line to stderr; never raises, never stdout."""
    try:
        sys.stderr.write("erpclaw-period: %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


# -- Registry (shared with access: one provider module, V2 section 3.4) -----

def register_period_provider(name, provider):
    """Register the period provider explicitly (tests / provider main()).

    Delegates to ``access.register_access_provider``: v1 has a single
    provider module, shared by the access and period interfaces.
    Re-registering the same name is idempotent; a different name while
    one is known raises ``ValueError``.
    """
    return _access.register_access_provider(name, provider)


def get_period_provider():
    """Return ``(name, provider)`` or ``(None, None)``.

    Read-only: never triggers resolution. Delegates to
    ``access.get_access_provider`` (shared registry).
    """
    return _access.get_access_provider()


def period_provider_present(conn):
    """True when a period provider (or the require-provider marker) is on.

    Used by setup ``update_company`` to refuse direct writes of
    ``accounts_frozen_till_date`` while the localization module owns
    the freeze line. Any resolution failure counts as present
    (fail-closed): a broken provider file must not open a bypass, and
    an unreadable marker is an unknown state, not "marker off".
    Never commits, never rolls back.
    """
    _name, provider = get_period_provider()
    if provider is not None:
        return True
    try:
        _name, found, _tried = _access._load_provider(conn)
    except _access.AccessDenied:
        return True
    if found is not None:
        return True
    try:
        return bool(_access._read_provider_required(conn))
    except _access.AccessDenied:
        return True


# -- Provider resolution (shared loader; R-1 to R-8 via access) --------------

def _translate_denied(exc, prefix):
    """Translate a shared-loader ``AccessDenied`` to ``ValueError``.

    The reason code is kept in the message so "no provider" and
    "provider refused" stay distinguishable (V2 section 3.6).
    """
    return ValueError("%s: %s (%s)" % (
        prefix,
        exc.args[0] if exc.args else exc.reason_code,
        exc.reason_code))


def _check_period_members(provider, prefix):
    """Duck-type check for the period protocol members (R-4)."""
    missing = [m for m in _REQUIRED_MEMBERS
               if not callable(getattr(provider, m, None))]
    if missing:
        _diag("period provider rejected (R-4 missing members): %s"
              % ", ".join(missing))
        raise ValueError(
            "%s: period provider is missing required members: %s "
            "(provider_missing_member)" % (prefix, ", ".join(missing)))


def _resolve_period_provider(conn, prefix):
    """Resolve (and cache, via access) the period provider.

    Returns ``(name, provider)`` or ``(None, None)`` for the clean R-1
    case (no provider, marker off/absent -> default implementation).
    Raises ``ValueError`` for R-1 with the marker on, marker-read
    failure, and R-2/R-3/R-4 load failures.
    """
    try:
        name, provider, _tried = _access._load_provider(conn)
    except _access.AccessDenied as exc:
        raise _translate_denied(exc, prefix)
    if provider is not None:
        _check_period_members(provider, prefix)
        return (name, provider)
    # R-1: no provider file found on any path. Read the marker before
    # falling back to the default implementation; a marker read failure
    # is itself a refusal (V2 sections 1.7 and 3.6).
    try:
        required = _access._read_provider_required(conn)
    except _access.AccessDenied as exc:
        raise _translate_denied(exc, prefix)
    if required:
        _diag("period provider required by marker but missing (R-1)")
        raise ValueError(
            "%s: period provider is required by erpclaw_access_policy "
            "but no provider was found (provider_required_but_missing)"
            % prefix)
    return (None, None)


def _is_period_error(exc):
    """True when ``exc`` is the provider's ``PeriodError`` (duck-typed).

    The core must not import the provider's exception type, so
    detection is by class name (the access ``_is_provider_denied``
    pattern).
    """
    return type(exc).__name__ == "PeriodError"


def _is_no_postable_date(exc):
    """True when ``exc`` is the provider's ``NoPostableDate`` (duck-typed)."""
    return (type(exc).__name__ == "NoPostableDate"
            and isinstance(exc, ValueError))


# -- Default implementations (V2 section 3.5; read-only) ---------------------

def _default_assert_period_open(conn, company_id, posting_date):
    """Core default: ``company.accounts_frozen_till_date`` only.

    Missing company row refuses fail-closed; NULL/empty freeze allows;
    ``posting_date <= frozen`` refuses. No ``context_role`` exemption.
    Pure SELECT; no write-touch, no commit, no rollback.
    """
    row = conn.execute(
        "SELECT accounts_frozen_till_date FROM company WHERE id = ?",
        (company_id,)).fetchone()
    if row is None:
        raise ValueError(
            "%s: company %s not found (fail-closed)"
            % (_PREFIX_ASSERT, company_id))
    frozen = row[0]
    if frozen and posting_date <= frozen:
        raise ValueError(
            "%s: posting date %s is within the frozen line "
            "(frozen through %s)"
            % (_PREFIX_ASSERT, posting_date, frozen))
    return None


def _default_next_postable_date(conn, company_id, floor_date):
    """Core default: freeze line, then unclosed ``fiscal_year`` rows.

    Floor first moves past the freeze line (``frozen + 1 day``), then
    today is preferred when it falls in an unclosed fiscal year at or
    after the floor, else the earliest ``max(start_date, floor)``.
    Raises :class:`NoPostableDate` when no fiscal year covers any date
    at or after the floor. Pure SELECT; no writes.
    """
    row = conn.execute(
        "SELECT accounts_frozen_till_date FROM company WHERE id = ?",
        (company_id,)).fetchone()
    if row is None:
        raise ValueError(
            "%s: company %s not found (fail-closed)"
            % (_PREFIX_NEXT, company_id))
    floor = floor_date
    frozen = row[0]
    if frozen:
        floor = max(
            floor,
            (_date.fromisoformat(frozen) + _td(days=1)).isoformat())
    years = conn.execute(
        "SELECT start_date, end_date FROM fiscal_year "
        "WHERE company_id = ? AND is_closed = 0 ORDER BY start_date",
        (company_id,)).fetchall()
    today = _date.today().isoformat()
    for start, end in years:
        cand = max(start, floor)
        if today >= cand and today <= end:
            return today
    for start, end in years:
        cand = max(start, floor)
        if cand <= end:
            return cand
    raise NoPostableDate(
        "no postable date at or after %s for company %s"
        % (floor, company_id))


# -- Hooks --------------------------------------------------------------------

def _require_caller_transaction(conn, prefix):
    """Transaction precondition (core guard gp:162-166, carried over).

    On an autocommit connection (``isolation_level=None``) without an
    explicit BEGIN, refuse before any read or write. Under deferred
    isolation the caller owns the transaction; the hook never opens
    one of its own.
    """
    if not conn.in_transaction and conn.isolation_level is None:
        raise ValueError(
            "%s: period guard requires an active caller transaction "
            "(autocommit connection without BEGIN refused before any "
            "write)" % prefix)


def assert_period_open(conn, company_id, posting_date):
    """Period hook 1 (V2 section 3.2). Never commits, never rolls back.

    Success returns ``None``; refusal raises ``ValueError`` with the
    fixed ``"GL Validation Step 10b Failed: "`` prefix. With no
    provider and the marker off/absent, the core default implementation
    (``company.accounts_frozen_till_date``) decides.
    """
    _require_caller_transaction(conn, _PREFIX_ASSERT)
    _name, provider = _resolve_period_provider(conn, _PREFIX_ASSERT)
    if provider is None:
        return _default_assert_period_open(conn, company_id, posting_date)
    try:
        provider.assert_period_open_in_txn(conn, company_id, posting_date)
    except Exception as exc:
        if _is_period_error(exc):
            # R-5: the provider's PeriodError code is the suffix.
            raise ValueError("%s: %s" % (_PREFIX_ASSERT, exc))
        _diag("period provider assert_period_open failed (R-6): %s: %s"
              % (type(exc).__name__, exc))
        raise ValueError(
            "%s: period guard unavailable (provider error): %s: %s"
            % (_PREFIX_ASSERT, type(exc).__name__, exc))
    return None


def next_postable_date(conn, company_id, floor_date):
    """Period hook 2 (V2 section 3.3). Never commits, never rolls back.

    Returns the ISO date string of the earliest postable date at or
    after ``floor_date`` in an OPEN/REOPENED period (today preferred).
    Raises :class:`NoPostableDate` when there is none, and
    ``ValueError`` for provider/table failures. Never calls ``err()``.
    With no provider and the marker off/absent, the core default
    implementation (freeze line + unclosed ``fiscal_year``) decides.
    """
    _name, provider = _resolve_period_provider(conn, _PREFIX_NEXT)
    if provider is None:
        return _default_next_postable_date(conn, company_id, floor_date)
    try:
        return provider.next_postable_date_in_txn(
            conn, company_id, floor_date)
    except Exception as exc:
        if _is_no_postable_date(exc):
            raise NoPostableDate(str(exc))
        _diag("period provider next_postable_date failed (R-6): %s: %s"
              % (type(exc).__name__, exc))
        raise ValueError(
            "%s: provider error: %s: %s"
            % (_PREFIX_NEXT, type(exc).__name__, exc))
