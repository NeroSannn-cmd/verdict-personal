"""The SQLite report store: one row per analysis, bounded, safe under load."""

from __future__ import annotations

import asyncio
import re
import sqlite3
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime

import httpx
import pytest
from fastapi.testclient import TestClient

from verdict_api import store
from verdict_api.config import Settings, settings
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, FileType, LlmVerdict

LOCAL = "http://127.0.0.1:8080"
TEXT = b"plain harmless text, nothing to see"
UNKNOWN_ID = "00000000-0000-4000-8000-000000000000"


@pytest.fixture(autouse=True)
def _no_model(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)


def _client() -> TestClient:
    return TestClient(app, base_url=LOCAL)


def _upload(client: TestClient, data: bytes = TEXT, name: str = "a.txt"):
    return client.post("/v1/analyze", files={"file": (name, data)})


def _result(name: str = "a.txt") -> AnalysisResult:
    return AnalysisResult(
        sha256="a" * 64,
        size_bytes=1,
        filename=name,
        received_at=datetime(2026, 1, 1, tzinfo=UTC),
        file_type=FileType(detected="text", magic_hex="61", confidence="certain"),
        latency_ms=1,
    )


def _blob_size() -> int:
    """Stored size of one ``_result()``; every id has the same length."""
    stamped = _result().model_copy(update={"analysis_id": UNKNOWN_ID})
    return len(stamped.model_dump_json().encode())


# -- one row per upload ------------------------------------------------------ #


def test_upload_returns_a_uuid4_and_the_report_can_be_read_back():
    client = _client()
    body = _upload(client).json()
    parsed = uuid.UUID(body["analysis_id"])
    assert parsed.version == 4
    assert str(parsed) == body["analysis_id"]
    r = client.get(f"/v1/reports/{body['analysis_id']}")
    assert r.status_code == 200
    assert r.json() == body


def test_identical_bytes_get_two_independent_rows():
    client = _client()
    first = _upload(client, name="first-private-name.txt").json()
    second = _upload(client, name="second.txt").json()
    assert first["sha256"] == second["sha256"]
    assert first["analysis_id"] != second["analysis_id"]
    assert len(store.reports) == 2
    a = client.get(f"/v1/reports/{first['analysis_id']}").json()
    b = client.get(f"/v1/reports/{second['analysis_id']}").json()
    assert (a["filename"], b["filename"]) == ("first-private-name.txt", "second.txt")


def test_there_is_no_lookup_by_file_hash():
    """A hash lookup would hand one upload's filename to anyone with the file."""
    client = _client()
    sha = _upload(client).json()["sha256"]
    assert client.get(f"/v1/analyze/{sha}").status_code == 404
    assert client.get(f"/v1/reports/{sha}").status_code == 422
    assert client.get(f"/v1/detections/{sha}").status_code == 422


def test_hostile_filename_is_stored_as_data_not_sql():
    client = _client()
    name = "x'); DROP TABLE reports;--.txt"
    body = _upload(client, name=name).json()
    assert client.get(f"/v1/reports/{body['analysis_id']}").json()["filename"] == name
    assert len(store.reports) == 1


# -- id validation ------------------------------------------------------------ #


def test_unknown_id_is_404():
    assert _client().get(f"/v1/reports/{UNKNOWN_ID}").status_code == 404
    assert _client().get(f"/v1/detections/{UNKNOWN_ID}").status_code == 404


@pytest.mark.parametrize("bad", [
    "nope",
    "0" * 32,
    "00000000-0000-1000-8000-000000000000",  # not version 4
    "00000000-0000-4000-c000-000000000000",  # wrong variant
    "ABCDEF00-0000-4000-8000-000000000000",  # not canonical lower case
    "00000000-0000-4000-8000-00000000000",   # one short
    "00000000-0000-4000-8000-0000000000000",  # one long
    UNKNOWN_ID + "%0A",
    "%7B" + UNKNOWN_ID + "%7D",
    "1'%20OR%20'1'='1",
])
@pytest.mark.parametrize("route", ["reports", "detections"])
def test_malformed_id_is_422(route, bad):
    assert _client().get(f"/v1/{route}/{bad}").status_code == 422


# -- retention ---------------------------------------------------------------- #


def test_documented_limits():
    assert (store.MAX_ENTRIES, store.MAX_BYTES) == (200, 64 * 1024 * 1024)


def test_default_keeps_200_reports_and_drops_the_201st_oldest():
    ids = [store.reports.add(_result()).analysis_id for _ in range(store.MAX_ENTRIES)]
    assert len(store.reports) == 200
    assert store.reports.get(ids[0]) is not None  # exactly at the cap
    newest = store.reports.add(_result()).analysis_id
    assert len(store.reports) == 200
    assert store.reports.get(ids[0]) is None
    assert store.reports.get(ids[1]) is not None
    assert store.reports.get(newest) is not None


@pytest.mark.parametrize("spare, kept", [(0, 2), (-1, 1)])
def test_byte_cap_boundary(tmp_path, spare, kept):
    s = store.ReportStore(tmp_path / "r.db", max_bytes=2 * _blob_size() + spare)
    s.add(_result())
    newest = s.add(_result()).analysis_id
    assert len(s) == kept
    assert s.get(newest) is not None


def test_one_report_bigger_than_the_cap_is_not_stored(tmp_path):
    path = tmp_path / "r.db"
    kept = store.ReportStore(path).add(_result()).analysis_id
    small = store.ReportStore(path, max_bytes=_blob_size())
    assert small.add(_result("much-longer-name.txt")).analysis_id is None
    assert small.get(kept) is not None


def test_evicted_report_is_overwritten_on_disk(tmp_path):
    path = tmp_path / "r.db"
    s = store.ReportStore(path, max_entries=1)
    s.add(_result("EVICTED-MARKER-7f3a.txt"))
    assert b"EVICTED-MARKER-7f3a" in path.read_bytes()
    s.add(_result("next.txt"))
    assert b"EVICTED-MARKER-7f3a" not in path.read_bytes()


# -- concurrency -------------------------------------------------------------- #


def test_concurrent_writes_keep_every_report_separate():
    names = [f"file-{i}.txt" for i in range(160)]
    with ThreadPoolExecutor(max_workers=16) as pool:
        stored = list(pool.map(lambda n: store.reports.add(_result(n)), names))
    assert len({s.analysis_id for s in stored}) == 160
    assert len(store.reports) == 160
    assert [store.reports.get(s.analysis_id).filename for s in stored] == names


def test_concurrent_writes_never_exceed_the_cap(tmp_path):
    s = store.ReportStore(tmp_path / "r.db", max_entries=5)
    with ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(lambda _: s.add(_result()), range(60)))
    assert len(s) == 5


@pytest.mark.parametrize("operation", ["write", "read", "list", "detections"])
async def test_a_locked_database_does_not_stall_the_event_loop(operation):
    """While another process holds the database, other requests still run."""
    existing = store.reports.add(_result()).analysis_id
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=LOCAL) as client:
        with closing(sqlite3.connect(settings.report_db_path, isolation_level=None)) as other:
            other.execute("BEGIN EXCLUSIVE")
            if operation == "write":
                request = client.post("/v1/analyze", files={"file": ("a.txt", TEXT)})
            elif operation == "read":
                request = client.get(f"/v1/reports/{existing}")
            elif operation == "list":
                request = client.get("/v1/reports")
            else:
                request = client.get(f"/v1/detections/{existing}")
            task = asyncio.create_task(request)
            for _ in range(5):
                await asyncio.sleep(0.1)
                assert (await client.get("/health")).status_code == 200
            assert not task.done()
            other.execute("COMMIT")
        response = await task
    assert response.status_code == 200
    if operation == "write":
        assert response.json()["analysis_id"]


# -- restart, configuration and failure --------------------------------------- #


def test_reports_survive_a_restart():
    body = _upload(_client()).json()
    restarted = store.ReportStore()  # a fresh object, as after a new process
    assert restarted.get(body["analysis_id"]).filename == "a.txt"


def test_path_is_configurable_and_parent_folders_are_created(tmp_path, monkeypatch):
    path = tmp_path / "nested" / "deeper" / "mine.db"
    monkeypatch.setenv("REPORT_DB_PATH", str(path))
    assert Settings(_env_file=None).report_db_path == str(path)
    monkeypatch.setattr(settings, "report_db_path", str(path))
    assert not path.exists()
    _upload(_client())
    assert path.is_file()


@pytest.mark.parametrize("blank", ["", "   "])
def test_blank_path_means_the_default(monkeypatch, blank):
    monkeypatch.setenv("REPORT_DB_PATH", blank)
    default = Settings(_env_file=None).report_db_path
    assert re.search(r"[\\/]data[\\/]reports\.sqlite3$", default)


def test_in_memory_path_is_refused(monkeypatch):
    """Each operation opens its own connection, so ':memory:' would lose all."""
    monkeypatch.setenv("REPORT_DB_PATH", ":memory:")
    with pytest.raises(ValueError):
        Settings(_env_file=None)


def test_upload_still_answers_when_the_database_cannot_be_written(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "report_db_path", str(tmp_path))  # a folder
    r = _upload(_client())
    assert r.status_code == 200
    assert r.json()["analysis_id"] is None
    assert "store: OperationalError" in r.json()["errors"]


@pytest.mark.parametrize("damaged", [b"not json", b'{"sha256": "short"}'])
def test_a_row_that_no_longer_parses_is_404(damaged):
    analysis_id = store.reports.add(_result()).analysis_id
    with closing(sqlite3.connect(settings.report_db_path)) as conn, conn:
        conn.execute("UPDATE reports SET report = ?", (damaged,))
    assert _client().get(f"/v1/reports/{analysis_id}").status_code == 404


# -- the list ----------------------------------------------------------------- #


def test_the_list_is_empty_then_newest_first_and_short():
    client = _client()
    assert client.get("/v1/reports").json() == []
    first = _upload(client, name="first.txt").json()
    second = _upload(client, name="second.txt").json()
    listed = client.get("/v1/reports").json()
    assert [r["analysis_id"] for r in listed] == [second["analysis_id"], first["analysis_id"]]
    keys = ("analysis_id", "filename", "sha256", "size_bytes", "received_at")
    assert listed[0] == {
        **{k: second[k] for k in keys}, "file_type": second["file_type"]["detected"], "label": None,
    }


def test_the_list_shows_the_verdict_and_an_odd_name_as_data():
    name = "x'); DROP TABLE reports;-- \u202egnp.exe"
    verdict = LlmVerdict(label="suspicious", confidence=0.5, summary="s")
    store.reports.add(_result(name).model_copy(update={"verdict": verdict}))
    (row,) = store.reports.recent()
    assert (row.filename, row.label) == (name, "suspicious")


@pytest.mark.parametrize("damaged", [b"not json", b"", b"\xff\xfe", b"[1]", b'{"sha256": "short"}'])
def test_a_damaged_row_does_not_hide_the_others(damaged):
    bad = store.reports.add(_result("bad.txt")).analysis_id
    store.reports.add(_result("good.txt"))
    with closing(sqlite3.connect(settings.report_db_path)) as conn, conn:
        conn.execute("UPDATE reports SET report = ? WHERE analysis_id = ?", (damaged, bad))
    listed = _client().get("/v1/reports")
    assert [r["filename"] for r in listed.json()] == ["good.txt"]


def test_the_list_is_never_longer_than_the_store_keeps(tmp_path):
    s = store.ReportStore(tmp_path / "r.db", max_entries=3)
    for i in range(5):
        s.add(_result(f"{i}.txt"))
    assert [r.filename for r in s.recent()] == ["4.txt", "3.txt", "2.txt"]


def test_a_foreign_page_cannot_read_the_list():
    r = _client().get("/v1/reports", headers={"origin": "https://a.example.com"})
    assert r.status_code == 403
