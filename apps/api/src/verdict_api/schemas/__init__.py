"""Pydantic models shared across routes.

Kept separate from ``routes/*`` so the same model can be returned by multiple
endpoints (e.g. ``AnalysisResult`` is returned by ``POST /v1/analyze`` and
``GET /v1/reports/{analysis_id}``).
"""
