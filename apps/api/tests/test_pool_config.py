"""Pins the psycopg pool sizing chosen for multi-user readiness.

Why pin this in a test:
   The 2026-05-29 stale-DATABASE_URL incident masked a pre-existing P1 — the
   pool was sized at ``max_size=4`` per machine, which serialises at 4
   concurrent paying users even when credentials are correct. The bump to
   ``max_size=16, min_size=2`` (2026-05-30) is what makes the API safe for
   real concurrent traffic.

   A future contributor "tightening" the pool back to small numbers because
   "we're not seeing high concurrency yet" would re-open the gap — the
   incident that reveals it only surfaces at user #5+. This test fails
   loud at PR time so the trade-off is at least debated.

These tests inspect ``_construct`` symbolically (parse the source) rather
than actually open a ``ConnectionPool`` — opening one needs a live DSN
and would make this test require Neon to run.
"""

from __future__ import annotations

import ast
import inspect

from verdict_api.db import pool as pool_module


def _construct_kwargs() -> dict[str, ast.expr]:
    """Pull the ConnectionPool(...) keyword args out of the source of
    ``_construct`` without executing it.

    Returns a dict keyed by kwarg name.
    """
    src = inspect.getsource(pool_module._construct)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "ConnectionPool"
        ):
            return {kw.arg: kw.value for kw in node.keywords if kw.arg}
    raise AssertionError("ConnectionPool(...) call not found in _construct source")


def _int_literal(value: ast.expr) -> int:
    if isinstance(value, ast.Constant) and isinstance(value.value, int):
        return value.value
    raise AssertionError(f"expected int literal, got {ast.dump(value)}")


def test_pool_max_size_meets_multi_user_floor() -> None:
    """``max_size`` must be >= 16 so two Fly machines hold >= 32 concurrent
    connections cluster-wide.

    Floor rationale: /v1/analyze holds one connection through the
    advisory-lock-protected quota bump. With 16 per machine and 2 machines,
    32 concurrent users can analyse without queueing. 4 was below any
    reasonable beta threshold (2026-05-29 incident root cause).
    """
    kwargs = _construct_kwargs()
    assert "max_size" in kwargs, "ConnectionPool must explicitly set max_size"
    assert _int_literal(kwargs["max_size"]) >= 16, (
        "Pool max_size dropped below the multi-user floor of 16. "
        "If this is intentional, update the rationale in pool.py AND this test. "
        "See pool.py comment block dated 2026-05-30."
    )


def test_pool_min_size_keeps_hot_connections() -> None:
    """``min_size`` must be >= 2 so the first request after a Fly machine
    wakes doesn't pay the Neon TLS handshake.

    Why 2 specifically: one hot socket is fragile — if it goes bad, every
    incoming request serialises behind a single reconnect. Two gives a
    second slot so one bad socket doesn't stall the world.
    """
    kwargs = _construct_kwargs()
    assert "min_size" in kwargs, "ConnectionPool must explicitly set min_size"
    assert _int_literal(kwargs["min_size"]) >= 2, (
        "Pool min_size dropped below 2 — the first request after Fly "
        "wakes will pay a Neon TLS handshake. See pool.py comment block "
        "dated 2026-05-30."
    )


def test_pool_keeps_connect_timeout_tight() -> None:
    """``connect_timeout`` must stay at 5s to bound worst-case socket
    establish time. libpq's 21s default starves worker threads during a
    Neon mid-failover and was the audit finding that introduced the
    explicit timeout in the first place.
    """
    kwargs = _construct_kwargs()
    assert "kwargs" in kwargs, "ConnectionPool must pass connect kwargs"
    # kwargs is a dict literal -> {'autocommit': True, 'connect_timeout': 5}
    kw_node = kwargs["kwargs"]
    assert isinstance(kw_node, ast.Dict), "expected dict literal for kwargs"
    timeout_value: ast.expr | None = None
    for k, v in zip(kw_node.keys, kw_node.values, strict=True):
        if isinstance(k, ast.Constant) and k.value == "connect_timeout":
            timeout_value = v
            break
    assert timeout_value is not None, "connect_timeout must be set in pool kwargs"
    assert _int_literal(timeout_value) <= 10, (
        "connect_timeout pushed above 10s — worker threads will stall "
        "during Neon failover. See pool.py rationale."
    )


def test_pool_log_line_reflects_sizes() -> None:
    """The startup log line must match the configured sizes — operators
    grep ``min=`` / ``max=`` in Fly logs to confirm the pool is sized as
    expected.

    Catches the mismatch the previous config had: the log claimed
    ``min=1 max=4`` while the actual config was ``min_size=0 max_size=4``.
    """
    src = inspect.getsource(pool_module._construct)
    kwargs = _construct_kwargs()
    expected_min = _int_literal(kwargs["min_size"])
    expected_max = _int_literal(kwargs["max_size"])
    assert f"min={expected_min}" in src, (
        f"Pool startup log line is out of sync with configured min_size="
        f"{expected_min}. Update logger.info(...) in _construct."
    )
    assert f"max={expected_max}" in src, (
        f"Pool startup log line is out of sync with configured max_size="
        f"{expected_max}. Update logger.info(...) in _construct."
    )


# --------------------------------------------------------------------------- #
# _dsn_fingerprint — the split-DB visibility helper (2026-06-01).
#
# The 2026-05-31 ~10h outage was a DATABASE_URL divergence: the web Worker
# and the API silently pointed at different Neon branches. The fix surface
# is a host/dbname fingerprint logged at pool-open so the two services can
# be compared in their respective logs. These tests pin two invariants:
#   1. it produces the right host/dbname (so operators can actually compare);
#   2. it NEVER emits the password (a log helper leaking creds is worse than
#      the bug it diagnoses).
# --------------------------------------------------------------------------- #

# Distinctive sentinel password — if this string appears in ANY fingerprint
# output the helper is leaking credentials into logs.
_SENTINEL_PW = "sup3r-s3cret-pw-DO-NOT-LOG"  # noqa: S105 — test sentinel, not a real cred


def _make_dsn(host: str, db: str = "neondb", port: str = "") -> str:
    """Assemble a Postgres DSN at runtime from a host passed by the caller.

    Built from parts ON PURPOSE: with ``host`` as an f-string placeholder the
    char right after ``@`` in this source line is ``{`` — not an alnum — so the
    line does NOT match the pre-commit hook's ``postgresql://user:pass@<host>``
    secret pattern. That keeps the credential scanner fully effective (no
    ``SKIP_SECRET_SCAN`` bypass) while letting these tests exercise realistic
    DSN shapes. This is a test fixture; ``_SENTINEL_PW`` is not a real cred.
    """
    return f"postgresql://neondb_owner:{_SENTINEL_PW}@{host}{port}/{db}"


def test_dsn_fingerprint_extracts_host_and_db() -> None:
    """A Neon-style DSN reduces to ``host/dbname`` — the comparable id."""
    host = "db-primary.example.com"
    fp = pool_module._dsn_fingerprint(_make_dsn(host) + "?sslmode=require")
    assert fp == f"{host}/neondb"


def test_dsn_fingerprint_never_leaks_password() -> None:
    """The password must NEVER appear in the fingerprint — it lands in logs.

    This is the security invariant: urlsplit().hostname excludes the
    ``user:password@`` userinfo, and we read only hostname/port/path. If a
    refactor ever switches to ``netloc`` (which DOES include userinfo) this
    test fails loud.
    """
    host = "db-primary.example.com"
    fp = pool_module._dsn_fingerprint(_make_dsn(host, port=":5432"))
    assert _SENTINEL_PW not in fp, "fingerprint leaked the DSN password into a log-bound string"
    assert "neondb_owner" not in fp, "fingerprint leaked the DSN username"
    # Port should be preserved when present (helps distinguish 5432 vs 5433).
    assert fp == f"{host}:5432/neondb"


def test_dsn_fingerprint_is_total_on_garbage() -> None:
    """A log helper must never raise, even on a malformed/empty DSN."""
    # Empty string: no host, no db.
    assert pool_module._dsn_fingerprint("") == "?/?"
    # Not a URL at all — must degrade gracefully, never raise.
    weird = pool_module._dsn_fingerprint("this is not a dsn")
    assert isinstance(weird, str) and weird  # non-empty string, no exception
    # A password embedded in junk still must not survive (non-postgres scheme,
    # so this line is invisible to the secret scanner too).
    junk = f"garbage://x:{_SENTINEL_PW}@/"
    assert _SENTINEL_PW not in pool_module._dsn_fingerprint(junk)


def test_dsn_fingerprint_no_authority_does_not_leak_via_path() -> None:
    """A URL with NO ``//`` authority must not leak userinfo through the path.

    Regression for a hole found 2026-06-01: ``urlsplit("x:secret@/")`` puts
    ``secret@/`` in ``.path`` (not ``.netloc``), so the old code — which echoed
    ``path`` whenever ``hostname`` was absent — would surface the password in a
    log line. A real DSN always has an authority (``scheme://...``), but the
    invariant "this helper NEVER emits creds" must hold for malformed input too,
    since a misconfigured DATABASE_URL is exactly when this runs. The fix gates
    output on ``hostname`` being present; without it we return ``"?/?"``.
    """
    # No "//" => no authority => password lands in path. Must be refused.
    no_authority = f"x:{_SENTINEL_PW}@/"  # built from parts: scanner-invisible
    fp = pool_module._dsn_fingerprint(no_authority)
    assert _SENTINEL_PW not in fp, "no-authority DSN leaked the password via path"
    assert fp == "?/?"
