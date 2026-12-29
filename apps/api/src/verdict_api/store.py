"""Finished reports in a local SQLite file, one row per analysis.

Each upload gets its own random ``analysis_id``, so two uploads of the same
bytes never share a filename or a summary. The report page and the detection
pack read a row back by that id.

Retention is bounded: the newest ``MAX_ENTRIES`` reports and at most
``MAX_BYTES`` of report JSON, because report content comes from uploaded files.
``secure_delete`` overwrites evicted rows and ``auto_vacuum`` returns their
space, so dropped reports do not linger in the file.

Every operation opens its own connection, so the methods are safe to call from
several threads or processes. They block: async routes must run them in a
thread.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from pydantic import ValidationError

from verdict_api.config import settings
from verdict_api.schemas.analysis import AnalysisResult, ReportSummary

logger = logging.getLogger("verdict.store")

MAX_ENTRIES = 200
MAX_BYTES = 64 * 1024 * 1024

# How long a writer waits for another writer before giving up.
_BUSY_TIMEOUT_SECONDS = 10.0

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id TEXT NOT NULL UNIQUE,
    size        INTEGER NOT NULL,
    report      BLOB NOT NULL
)
"""

# Keep the newest rows that fit both limits; delete the rest.
_EVICT = """
DELETE FROM reports WHERE seq IN (
    SELECT seq FROM (
        SELECT seq,
               ROW_NUMBER() OVER (ORDER BY seq DESC) AS position,
               SUM(size) OVER (ORDER BY seq DESC) AS running
        FROM reports
    ) WHERE position > ? OR running > ?
)
"""

# The few fields the list shows, read by SQLite so that a full store is not
# parsed into 200 complete reports. A row that is not JSON gives NULL.
_LIST = """
SELECT analysis_id, CASE WHEN json_valid(CAST(report AS TEXT)) THEN json_extract(
    CAST(report AS TEXT), '$.filename', '$.sha256', '$.size_bytes', '$.received_at',
    '$.file_type.detected', '$.verdict.label') END
FROM reports ORDER BY seq DESC LIMIT ?
"""


class ReportStore:
    """``path=None`` means the configured ``report_db_path``, read on each use."""

    def __init__(
        self,
        path: str | Path | None = None,
        max_entries: int = MAX_ENTRIES,
        max_bytes: int = MAX_BYTES,
    ) -> None:
        self._path = path
        self.max_entries = max_entries
        self.max_bytes = max_bytes

    @property
    def path(self) -> Path:
        return Path(self._path or settings.report_db_path)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        path = self.path
        path.parent.mkdir(parents=True, exist_ok=True)
        # Autocommit: transactions are opened explicitly where needed.
        conn = sqlite3.connect(path, timeout=_BUSY_TIMEOUT_SECONDS, isolation_level=None)
        with closing(conn):
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("PRAGMA auto_vacuum = FULL")  # only applies to a new file
            conn.execute(_SCHEMA)
            yield conn

    def add(self, result: AnalysisResult) -> AnalysisResult:
        """Store ``result`` under a new id and return the copy that carries it.

        A report larger than the byte cap is not stored; it comes back with
        ``analysis_id`` None.
        """
        stamped = result.model_copy(update={"analysis_id": str(uuid.uuid4())})
        blob = stamped.model_dump_json().encode()
        if len(blob) > self.max_bytes:
            logger.warning("store: report of %d bytes exceeds the cap", len(blob))
            return result.model_copy(update={"analysis_id": None})
        with self._connect() as conn, conn:  # ``conn`` commits or rolls back
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT INTO reports (analysis_id, size, report) VALUES (?, ?, ?)",
                (stamped.analysis_id, len(blob), blob),
            )
            conn.execute(_EVICT, (self.max_entries, self.max_bytes))
        return stamped

    def get(self, analysis_id: str) -> AnalysisResult | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report FROM reports WHERE analysis_id = ?", (analysis_id,)
            ).fetchone()
        if row is None:
            return None
        try:
            return AnalysisResult.model_validate_json(row[0])
        except ValidationError:
            # Written by an older schema, or damaged. The error text would
            # quote report content, so it is not logged.
            logger.warning("store: a stored report no longer parses")
            return None

    def recent(self) -> list[ReportSummary]:
        """One line per stored report, newest first. Unreadable rows are left out."""
        with self._connect() as conn:
            rows = conn.execute(_LIST, (self.max_entries,)).fetchall()
        out: list[ReportSummary] = []
        for analysis_id, fields in rows:
            if fields is None:
                continue
            name, sha256, size, received, kind, label = json.loads(fields)
            try:
                out.append(ReportSummary(
                    analysis_id=analysis_id, filename=name, sha256=sha256, size_bytes=size,
                    received_at=received, file_type=kind, label=label,
                ))
            except ValidationError:
                logger.warning("store: a stored report no longer parses")
        return out

    def __len__(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]


reports = ReportStore()
