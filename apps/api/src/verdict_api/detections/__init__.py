"""IOC-pinned detection-pack generation.

Public surface:

* :func:`build_detection_pack` — turn an ``AnalysisResult`` into a
  :class:`verdict_api.schemas.detections.DetectionPack`.

See :mod:`verdict_api.detections.build` for the generators and
:mod:`verdict_api.detections.validate` for the YARA-compile / Sigma-parse
validation gate.
"""

from __future__ import annotations

from verdict_api.detections.build import build_detection_pack

__all__ = ["build_detection_pack"]
