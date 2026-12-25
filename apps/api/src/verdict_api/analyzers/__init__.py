"""File-type-aware static analysers for ``POST /v1/analyze``.

Module layout (per M2 locked plan):

- ``detect``      — magic-byte file-type sniffer (this commit)
- ``pe``          — pefile wrapper for Windows PE32/PE32+ binaries
- ``office``      — oletools wrapper for legacy OLE + OOXML documents
- ``pdf``         — pypdf wrapper for PDF analysis
- ``strings``     — printable-ASCII/UTF-16 extractor; always runs as fallback
- ``yara_scan``   — YARA-Forge starter ruleset

Each extractor is async-friendly via ``asyncio.to_thread`` from the route
handler — none of them are async-native because the underlying libs are
synchronous (and we don't want to take a dep on async wrappers we don't
control).

Convention: extractors return Pydantic sub-models from
``verdict_api.schemas.analysis`` and ABSORB their own exceptions, returning
``(result, error_string)`` so the route can log to ``AnalysisResult.errors``
without blowing the whole request.
"""
