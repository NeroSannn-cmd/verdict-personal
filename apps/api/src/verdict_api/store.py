"""Finished reports, held in memory for this run of the API only.

Lets the report page and the detection pack fetch an analysis by sha256.
Nothing is written to disk and a restart empties it. Bounded by entry count and
by serialised size, because report content comes from uploaded files.
"""

from __future__ import annotations

from collections import OrderedDict

from verdict_api.schemas.analysis import AnalysisResult

MAX_ENTRIES = 50
MAX_BYTES = 64 * 1024 * 1024


class ReportStore:
    """Least-recently-written eviction over serialised reports."""

    def __init__(self, max_entries: int = MAX_ENTRIES, max_bytes: int = MAX_BYTES) -> None:
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.total_bytes = 0
        self._items: OrderedDict[str, bytes] = OrderedDict()

    def __len__(self) -> int:
        return len(self._items)

    def clear(self) -> None:
        self._items.clear()
        self.total_bytes = 0

    def put_raw(self, key: str, blob: bytes) -> None:
        self.total_bytes -= len(self._items.pop(key, b""))
        if len(blob) > self.max_bytes:
            return
        self._items[key] = blob
        self.total_bytes += len(blob)
        while len(self._items) > self.max_entries or self.total_bytes > self.max_bytes:
            _, old = self._items.popitem(last=False)
            self.total_bytes -= len(old)

    def get_raw(self, key: str) -> bytes | None:
        return self._items.get(key)

    def put(self, result: AnalysisResult) -> None:
        self.put_raw(result.sha256, result.model_dump_json().encode())

    def get(self, sha256: str) -> AnalysisResult | None:
        blob = self.get_raw(sha256)
        return None if blob is None else AnalysisResult.model_validate_json(blob)


reports = ReportStore()
