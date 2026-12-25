"""Coverage for ``verdict_api.db.cache``.

The cache module is best-effort by design — every error path must return
gracefully (None / no-op) instead of bubbling a 500 up through the route.
These tests assert that contract end-to-end.

We mock at the ``get_pool`` / ``run_db`` seam (same pattern test_cti_enrichment
uses) so no real Postgres is required. The sync workers themselves are
exercised indirectly via the public coroutines; their retry logic is covered
by a dedicated test that scripts run_db to raise once then succeed.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import pytest

from verdict_api.db import cache as cache_module
from verdict_api.db.cache import (
    CURRENT_SCHEMA_VERSION,
    DEFAULT_TTL_SECONDS,
    _encode_for_cache,
    _summary_for_logging,
    bump_hit,
    get_cached,
    put_cached,
)
from verdict_api.schemas.analysis import AnalysisResult, FileType

# --------------------------------------------------------------------------- #
# Fixtures                                                                    #
# --------------------------------------------------------------------------- #

_FAKE_SHA = "a" * 64
_FAKE_DETECT = FileType(detected="unknown", magic_hex="deadbeef", confidence="fallback")


def _minimal_result(**overrides: Any) -> AnalysisResult:
    kw: dict[str, Any] = {
        "sha256": _FAKE_SHA,
        "size_bytes": 128,
        "filename": "sample.bin",
        "content_type": "application/octet-stream",
        "received_at": datetime.now(UTC),
        "file_type": _FAKE_DETECT,
        "latency_ms": 42,
    }
    kw.update(overrides)
    return AnalysisResult(**kw)


class _FakePool:
    """Stand-in for psycopg ConnectionPool.

    The sync workers never run in these tests — we patch ``run_db`` to bypass
    them and assert the public-API behaviour. The pool object only needs to be
    a non-None sentinel so ``get_pool() is None`` short-circuits don't fire.
    """


# --------------------------------------------------------------------------- #
# Helpers to patch the (get_pool, run_db) seam                                #
# --------------------------------------------------------------------------- #


def _patch_pool(monkeypatch: pytest.MonkeyPatch, pool: Any) -> None:
    async def fake_get_pool() -> Any:
        return pool

    monkeypatch.setattr(cache_module, "get_pool", fake_get_pool)


def _patch_run_db(monkeypatch: pytest.MonkeyPatch, behaviour) -> dict[str, Any]:
    """Patch run_db with ``behaviour`` (sync callable) and capture call args.

    Returns a recorder dict the test can inspect.
    """
    recorder: dict[str, Any] = {"calls": []}

    async def fake_run_db(fn, *args, **kwargs):
        recorder["calls"].append({"fn": fn, "args": args, "kwargs": kwargs})
        return behaviour(*args, **kwargs)

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)
    return recorder


# --------------------------------------------------------------------------- #
# Sha256 short-circuit — never touches the DB                                 #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_get_cached_malformed_sha_returns_none_without_db(monkeypatch):
    # If get_pool gets called we've already failed the assertion.
    async def fake_get_pool():
        raise AssertionError("malformed sha must short-circuit before pool lookup")

    monkeypatch.setattr(cache_module, "get_pool", fake_get_pool)

    assert await get_cached("") is None
    assert await get_cached("not-a-hash") is None
    assert await get_cached("A" * 64) is None  # uppercase not allowed by regex
    assert await get_cached("g" * 64) is None  # non-hex char


@pytest.mark.asyncio
async def test_bump_hit_malformed_sha_returns_silently_without_db(monkeypatch):
    async def fake_get_pool():
        raise AssertionError("malformed sha must short-circuit before pool lookup")

    monkeypatch.setattr(cache_module, "get_pool", fake_get_pool)

    # All paths must complete cleanly (no raise) and skip the pool entirely.
    await bump_hit("")
    await bump_hit("zzz")
    await bump_hit("F" * 64)  # uppercase rejected by lowercase-only regex


@pytest.mark.asyncio
async def test_put_cached_malformed_sha_returns_silently_without_db(monkeypatch):
    # AnalysisResult itself enforces the sha shape, so to exercise the cache's
    # defence-in-depth check we have to construct a valid model and then
    # mutate the field. model_construct() skips validation.
    bad = AnalysisResult.model_construct(
        sha256="not-a-hash",
        size_bytes=0,
        filename=None,
        content_type=None,
        received_at=datetime.now(UTC),
        file_type=_FAKE_DETECT,
        latency_ms=1,
    )

    async def fake_get_pool():
        raise AssertionError("malformed sha must short-circuit before pool lookup")

    monkeypatch.setattr(cache_module, "get_pool", fake_get_pool)

    # Must not raise; must not touch the pool.
    await put_cached(bad)


# --------------------------------------------------------------------------- #
# Pool unavailable                                                            #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_get_cached_returns_none_when_pool_unavailable(monkeypatch):
    _patch_pool(monkeypatch, None)
    # run_db would assert if called — but we don't even need to patch it,
    # since the pool=None branch should return before run_db is reached.

    async def fake_run_db(*a, **kw):
        raise AssertionError("run_db must not be reached when pool is None")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    assert await get_cached(_FAKE_SHA) is None


@pytest.mark.asyncio
async def test_put_cached_returns_silently_when_pool_unavailable(monkeypatch):
    _patch_pool(monkeypatch, None)

    async def fake_run_db(*a, **kw):
        raise AssertionError("run_db must not be reached when pool is None")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    # Must not raise.
    await put_cached(_minimal_result())


@pytest.mark.asyncio
async def test_bump_hit_returns_silently_when_pool_unavailable(monkeypatch):
    _patch_pool(monkeypatch, None)

    async def fake_run_db(*a, **kw):
        raise AssertionError("run_db must not be reached when pool is None")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    await bump_hit(_FAKE_SHA)


# --------------------------------------------------------------------------- #
# get_cached — happy path + miss path                                         #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_get_cached_round_trips_through_pydantic(monkeypatch):
    """A scripted DB row deserialises back into the original AnalysisResult."""
    original = _minimal_result()
    blob = json.loads(original.model_dump_json())

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff):
        # Module passes sha256 and ttl_cutoff positionally to run_db, which
        # then forwards them as positional args to _sync_get.
        assert sha256 == _FAKE_SHA
        assert isinstance(ttl_cutoff, datetime)
        return {
            "result": blob,
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 1,
        }

    _patch_run_db(monkeypatch, fake_sync_get)

    out = await get_cached(_FAKE_SHA)
    assert out is not None
    assert out.sha256 == original.sha256
    assert out.size_bytes == original.size_bytes
    assert out.filename == original.filename
    assert out.content_type == original.content_type
    assert out.file_type.detected == "unknown"


@pytest.mark.asyncio
async def test_get_cached_returns_none_on_cache_miss(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff):
        return None  # the worker returns None when the SQL fetchone is None

    _patch_run_db(monkeypatch, fake_sync_get)

    assert await get_cached(_FAKE_SHA) is None


@pytest.mark.asyncio
async def test_get_cached_passes_ttl_cutoff_relative_to_now(monkeypatch):
    """Custom ``ttl_seconds`` must be reflected in the SQL parameter."""
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff):
        captured["cutoff"] = ttl_cutoff
        captured["sha"] = sha256
        return None

    _patch_run_db(monkeypatch, fake_sync_get)

    await get_cached(_FAKE_SHA, ttl_seconds=60)

    cutoff = captured["cutoff"]
    now = datetime.now().astimezone()
    delta = (now - cutoff).total_seconds()
    # Allow generous slack for slow CI — the contract is "approximately 60s ago".
    assert 55 <= delta <= 65, f"ttl_cutoff drifted: delta={delta}s"


@pytest.mark.asyncio
async def test_get_cached_treats_corrupted_blob_as_miss(monkeypatch):
    """A row whose JSONB fails AnalysisResult validation is a miss, not a 500."""
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff):
        return {
            # Missing required fields — model_validate will raise ValidationError.
            "result": {"sha256": _FAKE_SHA, "broken": True},
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 1,
        }

    _patch_run_db(monkeypatch, fake_sync_get)

    assert await get_cached(_FAKE_SHA) is None


@pytest.mark.asyncio
async def test_get_cached_swallows_db_exceptions(monkeypatch):
    """A DB error in the worker must not propagate out of the cache layer."""
    _patch_pool(monkeypatch, _FakePool())

    async def fake_run_db(*a, **kw):
        raise RuntimeError("neon connection reset")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    assert await get_cached(_FAKE_SHA) is None


@pytest.mark.asyncio
async def test_get_cached_handles_nonsense_blob_shape(monkeypatch):
    """If the DB hands back something that isn't even a dict for ``result``,
    we treat it as miss rather than crash on the ValidationError path."""
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff):
        return {
            "result": "this is not a dict",  # AnalysisResult.model_validate will reject
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 1,
        }

    _patch_run_db(monkeypatch, fake_sync_get)
    assert await get_cached(_FAKE_SHA) is None


# --------------------------------------------------------------------------- #
# put_cached                                                                  #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_put_cached_passes_correct_params(monkeypatch):
    """The UPSERT params dict must carry sha + size + jsonb blob + version."""
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_put(pool, params):
        captured.update(params)

    _patch_run_db(monkeypatch, fake_sync_put)

    result = _minimal_result(size_bytes=999)
    await put_cached(result, filename_hint="  malware.exe  ")

    assert captured["sha256"] == _FAKE_SHA
    assert captured["size_bytes"] == 999
    assert captured["filename_hint"] == "malware.exe"  # trimmed
    assert captured["schema_version"] == CURRENT_SCHEMA_VERSION
    # JSONB column gets a JSON string the SQL casts via ``::jsonb``.
    blob = json.loads(captured["result"])
    assert blob["sha256"] == _FAKE_SHA
    assert blob["size_bytes"] == 999


@pytest.mark.asyncio
async def test_put_cached_trims_filename_hint_to_255(monkeypatch):
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_put(pool, params):
        captured.update(params)

    _patch_run_db(monkeypatch, fake_sync_put)

    long_hint = "x" * 1000
    await put_cached(_minimal_result(), filename_hint=long_hint)
    assert captured["filename_hint"] is not None
    assert len(captured["filename_hint"]) == 255


@pytest.mark.asyncio
async def test_put_cached_blank_filename_hint_becomes_none(monkeypatch):
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_put(pool, params):
        captured.update(params)

    _patch_run_db(monkeypatch, fake_sync_put)

    await put_cached(_minimal_result(), filename_hint="     ")
    assert captured["filename_hint"] is None


@pytest.mark.asyncio
async def test_put_cached_skips_oversized_blob(monkeypatch):
    """A blob >1 MB must skip the DB write entirely (best-effort cache)."""
    _patch_pool(monkeypatch, _FakePool())

    call_count = {"n": 0}

    async def fake_run_db(*a, **kw):
        call_count["n"] += 1

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    # Force the encode path to return a giant string instead of building a
    # 1 MB AnalysisResult by hand (which is brittle and slow).
    monkeypatch.setattr(
        AnalysisResult,
        "model_dump_json",
        lambda self, **kw: "x" * (2 * 1024 * 1024),
    )

    await put_cached(_minimal_result())
    assert call_count["n"] == 0, "oversize blob must not reach run_db"


@pytest.mark.asyncio
async def test_put_cached_swallows_serialise_failure(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    async def fake_run_db(*a, **kw):
        raise AssertionError("run_db must not be called when serialise fails")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    def boom(self, **kw):
        raise RuntimeError("synthetic serialise failure")

    monkeypatch.setattr(AnalysisResult, "model_dump_json", boom)

    # Must not raise.
    await put_cached(_minimal_result())


@pytest.mark.asyncio
async def test_put_cached_swallows_db_exception(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    async def fake_run_db(*a, **kw):
        raise RuntimeError("neon went away mid-INSERT")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    # Must not raise — caching is a perf optimisation, not a correctness gate.
    await put_cached(_minimal_result())


# --------------------------------------------------------------------------- #
# bump_hit                                                                    #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_bump_hit_invokes_worker_with_sha(monkeypatch):
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_bump(pool, sha256):
        captured["sha"] = sha256

    _patch_run_db(monkeypatch, fake_sync_bump)

    await bump_hit(_FAKE_SHA)
    assert captured["sha"] == _FAKE_SHA


@pytest.mark.asyncio
async def test_bump_hit_swallows_db_exception(monkeypatch):
    _patch_pool(monkeypatch, _FakePool())

    async def fake_run_db(*a, **kw):
        raise RuntimeError("connection dropped")

    monkeypatch.setattr(cache_module, "run_db", fake_run_db)

    # Must not raise.
    await bump_hit(_FAKE_SHA)


# --------------------------------------------------------------------------- #
# Sync workers — retry path                                                   #
# --------------------------------------------------------------------------- #


def test_sync_get_retries_once_then_raises():
    """_sync_get must retry exactly twice before propagating."""
    from verdict_api.db.cache import _sync_get

    class FlakeyPool:
        def __init__(self):
            self.calls = 0

        def connection(self):
            self.calls += 1
            raise RuntimeError("stale conn")

    p = FlakeyPool()
    with pytest.raises(RuntimeError):
        _sync_get(p, _FAKE_SHA, datetime.now().astimezone())
    assert p.calls == 2


def test_sync_put_retries_once_then_raises():
    from verdict_api.db.cache import _sync_put

    class FlakeyPool:
        def __init__(self):
            self.calls = 0

        def connection(self):
            self.calls += 1
            raise RuntimeError("stale conn")

    p = FlakeyPool()
    with pytest.raises(RuntimeError):
        _sync_put(p, {"sha256": _FAKE_SHA})
    assert p.calls == 2


def test_sync_bump_retries_once_then_raises():
    from verdict_api.db.cache import _sync_bump

    class FlakeyPool:
        def __init__(self):
            self.calls = 0

        def connection(self):
            self.calls += 1
            raise RuntimeError("stale conn")

    p = FlakeyPool()
    with pytest.raises(RuntimeError):
        _sync_bump(p, _FAKE_SHA)
    assert p.calls == 2


# --------------------------------------------------------------------------- #
# Multi-tenant split — analyses (content) vs user_analyses (membership)        #
# (migration 008). These are the regression tests for the bug where two       #
# tenants analysing the same file collided on a single owner column.          #
# --------------------------------------------------------------------------- #


from verdict_api.auth import Principal  # noqa: E402
from verdict_api.db.cache import (  # noqa: E402
    _BUMP_SQL_SERVICE,
    _BUMP_USER_SQL,
    _GET_SQL_SERVICE,
    _GET_SQL_USER,
    _PUT_SQL,
    _PUT_USER_SQL,
    _sync_bump,
    _sync_get,
    _sync_put,
)

_ALICE = Principal(kind="user", user_id="user_alice", email=None)
_BOB = Principal(kind="user", user_id="user_bob", email="bob@example.com")
_SERVICE = Principal(kind="service", user_id=None, email=None)


class _RecCursor:
    """Records every (sql, params) and serves a scripted fetchone row."""

    def __init__(self, fetch_row):
        self.executed: list[tuple[str, Any]] = []
        self._fetch_row = fetch_row
        self._last = None

    def execute(self, sql, params=None):
        self.executed.append((sql, params))
        self._last = self._fetch_row(sql, params) if self._fetch_row else None

    def fetchone(self):
        return self._last

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _RecConn:
    def __init__(self, cursor):
        self._cursor = cursor

    def cursor(self):
        return self._cursor

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _RecPool:
    def __init__(self, fetch_row=None):
        self.cursor = _RecCursor(fetch_row)

    def connection(self):
        return _RecConn(self.cursor)


@pytest.mark.asyncio
async def test_get_cached_user_overrides_filename_from_membership(monkeypatch):
    """A user-view hit replaces the shared blob's filename with the user's own
    user_analyses.filename_hint — tenant A never sees tenant B's filename."""
    # Shared content blob carries Bob's filename (he analysed it last).
    shared = _minimal_result(filename="bob-named-it.exe")
    blob = json.loads(shared.model_dump_json())

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff, uid):
        # User path forwards uid as a 4th positional arg.
        assert uid == "user_alice"
        return {
            "result": blob,
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 3,
            "user_filename": "alice-named-it.exe",
        }

    _patch_run_db(monkeypatch, fake_sync_get)

    out = await get_cached(_FAKE_SHA, principal=_ALICE)
    assert out is not None
    # Alice sees HER filename, not Bob's, even though the blob holds Bob's.
    assert out.filename == "alice-named-it.exe"


@pytest.mark.asyncio
async def test_get_cached_user_membership_miss_returns_none(monkeypatch):
    """A user with no user_analyses membership for the sha gets a MISS even if
    the content is cached for another tenant — we never serve a foreign blob."""
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff, uid):
        return None  # JOIN finds no membership row

    _patch_run_db(monkeypatch, fake_sync_get)
    assert await get_cached(_FAKE_SHA, principal=_BOB) is None


@pytest.mark.asyncio
async def test_get_cached_user_no_override_when_membership_filename_blank(monkeypatch):
    """If the user's membership filename is NULL/empty the shared blob's
    filename stands — we don't blank it out."""
    shared = _minimal_result(filename="keep-this.bin")
    blob = json.loads(shared.model_dump_json())
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_get(pool, sha256, ttl_cutoff, uid):
        return {
            "result": blob,
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 1,
            "user_filename": None,
        }

    _patch_run_db(monkeypatch, fake_sync_get)
    out = await get_cached(_FAKE_SHA, principal=_ALICE)
    assert out is not None
    assert out.filename == "keep-this.bin"


@pytest.mark.asyncio
async def test_put_cached_user_carries_clerk_user_id(monkeypatch):
    """A user write puts the user's id into the params so _sync_put upserts
    the membership row too."""
    captured: dict[str, Any] = {}

    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_put(pool, params):
        captured.update(params)

    _patch_run_db(monkeypatch, fake_sync_put)

    await put_cached(_minimal_result(), filename_hint="alice.exe", principal=_ALICE)
    assert captured["clerk_user_id"] == "user_alice"
    assert captured["filename_hint"] == "alice.exe"


@pytest.mark.asyncio
async def test_put_cached_service_has_null_owner(monkeypatch):
    captured: dict[str, Any] = {}
    _patch_pool(monkeypatch, _FakePool())

    def fake_sync_put(pool, params):
        captured.update(params)

    _patch_run_db(monkeypatch, fake_sync_put)
    await put_cached(_minimal_result(), principal=_SERVICE)
    assert captured["clerk_user_id"] is None


# --- worker-level SQL routing: the actual two-table regression -------------- #


def test_sync_put_user_writes_both_content_and_membership():
    """A user put must execute BOTH the content UPSERT and the membership
    UPSERT in one transaction — this is what attributes the analysis."""
    pool = _RecPool()
    _sync_put(
        pool,
        {
            "sha256": _FAKE_SHA,
            "size_bytes": 1,
            "filename_hint": "alice.exe",
            "result": "{}",
            "schema_version": CURRENT_SCHEMA_VERSION,
            "clerk_user_id": "user_alice",
        },
    )
    sqls = [s for s, _ in pool.cursor.executed]
    assert _PUT_SQL in sqls
    assert _PUT_USER_SQL in sqls
    assert len(sqls) == 2


def test_sync_put_service_writes_only_content():
    """A service put (clerk_user_id None) must NOT touch user_analyses."""
    pool = _RecPool()
    _sync_put(
        pool,
        {
            "sha256": _FAKE_SHA,
            "size_bytes": 1,
            "filename_hint": None,
            "result": "{}",
            "schema_version": CURRENT_SCHEMA_VERSION,
            "clerk_user_id": None,
        },
    )
    sqls = [s for s, _ in pool.cursor.executed]
    assert sqls == [_PUT_SQL]


def test_sync_get_user_uses_join_and_returns_filename():
    """User get hits the membership JOIN SQL and surfaces the 5th column."""
    def fetch_row(sql, params):
        assert sql is _GET_SQL_USER
        assert params["uid"] == "user_alice"
        return ("{}", datetime.now(UTC), datetime.now(UTC), 2, "alice.exe")

    pool = _RecPool(fetch_row)
    out = _sync_get(pool, _FAKE_SHA, datetime.now().astimezone(), "user_alice")
    assert out is not None
    assert out["user_filename"] == "alice.exe"


def test_sync_get_service_uses_unfiltered_sql():
    def fetch_row(sql, params):
        assert sql is _GET_SQL_SERVICE
        assert "uid" not in params
        return ("{}", datetime.now(UTC), datetime.now(UTC), 1)

    pool = _RecPool(fetch_row)
    out = _sync_get(pool, _FAKE_SHA, datetime.now().astimezone())
    assert out is not None
    assert "user_filename" not in out


def test_sync_bump_user_bumps_both_tables():
    pool = _RecPool()
    _sync_bump(pool, _FAKE_SHA, "user_alice")
    sqls = [s for s, _ in pool.cursor.executed]
    assert _BUMP_SQL_SERVICE in sqls  # content TTL freshness
    assert _BUMP_USER_SQL in sqls     # user's own history ordering
    assert len(sqls) == 2


def test_sync_bump_service_bumps_only_content():
    pool = _RecPool()
    _sync_bump(pool, _FAKE_SHA)
    sqls = [s for s, _ in pool.cursor.executed]
    assert sqls == [_BUMP_SQL_SERVICE]


@pytest.mark.asyncio
async def test_two_tenants_same_file_are_isolated(monkeypatch):
    """End-to-end seam regression: Alice and Bob analyse the same bytes; each
    reads back their own filename and neither read leaks the other's. Models a
    tiny in-memory user_analyses keyed by (uid, sha)."""
    membership: dict[tuple[str, str], str] = {}
    content: dict[str, str] = {}

    def fake_sync_put(pool, params):
        content[params["sha256"]] = params["filename_hint"] or ""
        if params.get("clerk_user_id"):
            membership[(params["clerk_user_id"], params["sha256"])] = (
                params["filename_hint"] or ""
            )

    def fake_sync_get(pool, sha256, ttl_cutoff, uid=None):
        base = _minimal_result(filename=content.get(sha256, "shared"))
        blob = json.loads(base.model_dump_json())
        if uid is None:
            return {
                "result": blob,
                "first_seen": datetime.now(UTC),
                "last_seen": datetime.now(UTC),
                "hit_count": 1,
            }
        key = (uid, sha256)
        if key not in membership:
            return None  # no membership → miss
        return {
            "result": blob,
            "first_seen": datetime.now(UTC),
            "last_seen": datetime.now(UTC),
            "hit_count": 1,
            "user_filename": membership[key],
        }

    _patch_pool(monkeypatch, _FakePool())

    # Alice analyses first (fresh) → membership + content written.
    _patch_run_db(monkeypatch, fake_sync_put)
    await put_cached(_minimal_result(), filename_hint="alice.exe", principal=_ALICE)
    # Bob analyses the SAME bytes → his own membership, content blob refreshed.
    await put_cached(_minimal_result(), filename_hint="bob.exe", principal=_BOB)

    # Now both read back. Each sees THEIR filename.
    _patch_run_db(monkeypatch, fake_sync_get)
    alice_out = await get_cached(_FAKE_SHA, principal=_ALICE)
    bob_out = await get_cached(_FAKE_SHA, principal=_BOB)
    assert alice_out is not None and alice_out.filename == "alice.exe"
    assert bob_out is not None and bob_out.filename == "bob.exe"

    # A third tenant who never analysed it gets a clean miss (no foreign blob).
    carol = Principal(kind="user", user_id="user_carol", email=None)
    assert await get_cached(_FAKE_SHA, principal=carol) is None


# --------------------------------------------------------------------------- #
# Helpers + constants                                                         #
# --------------------------------------------------------------------------- #


def test_encode_for_cache_produces_valid_json():
    blob = _encode_for_cache(_minimal_result())
    parsed = json.loads(blob)
    assert parsed["sha256"] == _FAKE_SHA
    # Round-trips back into the Pydantic model cleanly.
    AnalysisResult.model_validate(parsed)


def test_summary_for_logging_is_small_and_safe():
    s = _summary_for_logging(_minimal_result())
    assert s["sha256"].endswith("…")
    assert len(s["sha256"]) <= 16  # 12 hex + ellipsis
    # No giant fields leaked into the log dict.
    for _k, v in s.items():
        assert isinstance(v, int | str)


def test_summary_for_logging_swallows_attribute_error():
    """If we ever pass something AnalysisResult-shaped-but-not, must not raise."""

    class Stub:
        sha256 = _FAKE_SHA
        # Intentionally missing size_bytes etc — accessing them on the stub
        # raises AttributeError, which the helper must absorb.

    out = _summary_for_logging(Stub())  # type: ignore[arg-type]
    assert "sha256" in out


def test_constants_are_sane():
    assert CURRENT_SCHEMA_VERSION >= 1
    assert DEFAULT_TTL_SECONDS == 14 * 24 * 3600
