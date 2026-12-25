"""Prometheus metrics endpoint.

Surfaces every counter that `verdict_api.telemetry` records:

- LLM call / token / cost / latency counters (per model + purpose).
- Alerts ingested by severity.
- Correlation dedup suppressions.

Auth posture
------------
Gated by the same shared-secret `X-Verdict-Token` header used by
`POST /v1/alerts/ingest` and `GET /v1/reports`. One token covers all three
surfaces — fewer secrets to rotate, simpler Fly.io / 1Password story.

Why a single token rather than a separate port: Prometheus natively supports
header-injected auth in its scrape config (`authorization` and `bearer_token`
fields), and binding a second listener would force extra Fly.io plumbing for
no security gain. Same trade-off applied to `GET /v1/reports` in TODO #45.

Graceful default applies (no token configured ⇒ accept all requests + log a
one-time WARN), so the localhost testbed and `curl /metrics | grep ...`
debugging stay frictionless. Strict auth kicks in the moment
`ALERTS_INGEST_TOKEN` is set — same defaults / behaviour as the other two.

Configuring a Prometheus scrape against this endpoint:

    scrape_configs:
      - job_name: verdict-api
        metrics_path: /metrics
        authorization:
          credentials_file: /etc/prometheus/verdict-token  # contains the token
          # …or use a header-injection alternative:
        # headers:
        #   X-Verdict-Token: <token>
        static_configs:
          - targets: [api.example.com]

(Prometheus 2.x supports a `headers:` map under each scrape_config; older
versions need an external relay or the `authorization:` field with a custom
`type:`.)

Content-Type per the Prometheus exposition format spec:
https://github.com/prometheus/docs/blob/main/content/docs/instrumenting/exposition_formats.md
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse

from verdict_api import telemetry
from verdict_api.auth import verify_alerts_token

router = APIRouter(tags=["metrics"])

_PROM_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


@router.get(
    "/metrics",
    response_class=PlainTextResponse,
    dependencies=[Depends(verify_alerts_token)],
)
def metrics() -> PlainTextResponse:
    return PlainTextResponse(
        content=telemetry.render_metrics(),
        media_type=_PROM_CONTENT_TYPE,
    )
