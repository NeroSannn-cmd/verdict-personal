"""Validation gate for generated detection artifacts.

We refuse to hand a security analyst a rule we haven't checked. Two real
checks live here:

* :func:`validate_yara`  — compile the rule with the live ``yara-python``
  engine. ``None`` is returned when the engine isn't importable at all
  (Alpine builds can omit ``libyara``); the builder treats that as "can't
  validate ⇒ don't offer YARA", never as "ship it unchecked".
* :func:`validate_sigma` — round-trip the YAML through PyYAML and assert
  the structural shape Sigma requires (title + logsource + detection with
  a condition + ≥1 selection). A doc that doesn't parse or is missing a
  required key is rejected.

The SPL / KQL / Sentinel query formats have no local compiler, so they are
validated by *construction* (fixed template + per-language value escaping)
in :mod:`verdict_api.detections.build`, not here.
"""

from __future__ import annotations

import logging

logger = logging.getLogger("verdict.detections.validate")


def validate_yara(source: str) -> bool | None:
    """Compile ``source`` with yara-python.

    Returns:
        True  — compiled cleanly.
        False — engine present but compilation failed.
        None  — yara-python not importable (can't validate at all).
    """
    try:
        import yara  # type: ignore[import-not-found]  # optional extra, no stubs
    except Exception:  # noqa: BLE001 — ImportError or libyara load failure
        return None
    try:
        yara.compile(source=source)
        return True
    except Exception as e:  # noqa: BLE001 — yara.SyntaxError / yara.Error
        # Don't log the rule text (could be large); the class name is enough.
        logger.warning("detections: YARA validation failed (%s)", e.__class__.__name__)
        return False


def validate_sigma(text: str) -> bool:
    """Round-trip + structurally validate a Sigma YAML document (or collection).

    Returns True only if every document parses to a mapping carrying the
    Sigma essentials: ``title``, ``logsource``, and a ``detection`` block
    with a ``condition`` and at least one selection key.
    """
    try:
        import yaml  # type: ignore[import-untyped]  # PyYAML — runtime dep, no stubs
    except Exception:  # noqa: BLE001
        logger.warning("detections: PyYAML not importable; cannot validate Sigma")
        return False

    try:
        docs = list(yaml.safe_load_all(text))
    except Exception as e:  # noqa: BLE001 — yaml.YAMLError
        logger.warning("detections: Sigma YAML parse failed (%s)", e.__class__.__name__)
        return False

    if not docs:
        return False

    for doc in docs:
        if not isinstance(doc, dict):
            return False
        if "title" not in doc or "logsource" not in doc or "detection" not in doc:
            return False
        detection = doc["detection"]
        if not isinstance(detection, dict) or "condition" not in detection:
            return False
        selections = [k for k in detection if k != "condition"]
        if not selections:
            return False

    return True
