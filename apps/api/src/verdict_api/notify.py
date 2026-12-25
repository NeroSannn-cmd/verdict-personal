"""Async notifiers for Wazuh alert triage summaries.

Two independent channels, each opt-in via env:
- Email (aiosmtplib, SMTP over STARTTLS) — gated on SMTP_USER/PASSWORD/EMAIL_TO.
- Discord (HTTPS webhook) — gated on DISCORD_WEBHOOK_URL.

Both skip silently when unconfigured. Both run fire-and-forget so the ingest
endpoint returns without waiting on network I/O. Failures are logged at
WARNING, never raised.
"""

from __future__ import annotations

import logging
from email.message import EmailMessage

import aiosmtplib
import httpx

from verdict_api.config import settings
from verdict_api.correlation.pipeline import CorrelationReport

logger = logging.getLogger("verdict.notify")

_SEND_TIMEOUT_SECS = 15

# Discord embed colours (decimal RGB)
_SEVERITY_COLOURS = {
    "critical": 0xC81E1E,
    "high": 0xE67E22,
    "medium": 0xF1C40F,
    "low": 0x3498DB,
    "informational": 0x95A5A6,
}

# Discord hard caps
_EMBED_DESC_CAP = 4000
_FIELD_VALUE_CAP = 1020
_MAX_FIELDS_PER_EMBED = 25


def _email_configured() -> bool:
    return bool(
        settings.smtp_host
        and settings.smtp_user
        and settings.smtp_password
        and settings.email_to
    )


def _discord_configured() -> bool:
    return bool(settings.discord_webhook_url)


def _shuffle_configured() -> bool:
    return bool(settings.shuffle_webhook_url)


def _build_shuffle_payload(
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    iocs: dict[str, list[str]],
    ai_summary: str | None,
    correlation: CorrelationReport | None,
) -> dict:
    """Flat JSON Shuffle workflows can branch on with simple field lookups."""
    return {
        "source": "verdict",
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": rule_description,
        "agent_name": agent_name,
        "severity": severity,
        "iocs": iocs,
        "ai_summary": ai_summary,
        "correlation": {
            "ran_llm": bool(correlation and correlation.ran_llm),
            "related_count": correlation.related_count if correlation else 0,
            "cti_match_count": correlation.cti_match_count if correlation else 0,
            "historical_iocs_checked": (
                correlation.historical_iocs_checked if correlation else 0
            ),
            "novel_iocs_count": correlation.novel_iocs_count if correlation else 0,
            "model": correlation.model if correlation else None,
            "sections": correlation.sections if correlation else {},
            "raw_markdown": correlation.raw_markdown if correlation else None,
        },
    }


async def _send_shuffle(payload: dict) -> None:
    async with httpx.AsyncClient(timeout=_SEND_TIMEOUT_SECS) as client:
        resp = await client.post(settings.shuffle_webhook_url or "", json=payload)
        resp.raise_for_status()


# --------------------------------------------------------------------------- #
# Payload builders
# --------------------------------------------------------------------------- #

def _truncate(s: str, cap: int) -> str:
    if len(s) <= cap:
        return s
    return s[: cap - 3] + "..."


def _format_email_body(
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    iocs: dict[str, list[str]],
    ai_summary: str | None,
    ai_status: str,
    correlation: CorrelationReport | None,
) -> str:
    ioc_lines = []
    for k in ("ipv4", "hashes", "urls", "domains"):
        items = iocs.get(k) or []
        if items:
            ioc_lines.append(f"  {k}: {', '.join(items[:10])}")
    ioc_block = "\n".join(ioc_lines) if ioc_lines else "  (none extracted)"

    corr_block = "(no correlation report)"
    if correlation and correlation.raw_markdown:
        corr_block = correlation.raw_markdown

    return (
        f"Wazuh alert received by Verdict\n"
        f"================================\n\n"
        f"Rule:        {rule_id or '?'} (level {rule_level}) — {rule_description or ''}\n"
        f"Severity:    {severity.upper()}\n"
        f"Agent:       {agent_name or '?'}\n"
        f"Quick triage: {ai_summary or f'(ai_status={ai_status})'}\n\n"
        f"IOCs extracted:\n{ioc_block}\n\n"
        f"-- Correlated report --\n{corr_block}\n\n"
        f"-- \nVerdict local testbed\n"
    )


def _build_discord_payload(
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    iocs: dict[str, list[str]],
    ai_summary: str | None,
    ai_status: str,
    correlation: CorrelationReport | None,
) -> dict:
    fields: list[dict] = []

    def _add(name: str, value: str, inline: bool = True) -> None:
        fields.append({"name": name, "value": _truncate(value, _FIELD_VALUE_CAP), "inline": inline})

    # Header fields (compact row)
    _add("Rule", f"`{rule_id or '?'}` (L{rule_level})")
    _add("Agent", agent_name or "?")
    _add("Severity", severity.upper())

    # IOCs — one field per non-empty type, full width
    for k in ("ipv4", "hashes", "urls", "domains"):
        items = iocs.get(k) or []
        if items:
            rendered = ", ".join(f"`{i}`" for i in items[:8])
            _add(k.upper(), rendered, inline=False)

    # Correlation metadata (one compact line)
    if correlation and correlation.ran_llm:
        hunt_suffix = (
            f" · hunt: **{correlation.novel_iocs_count}**/"
            f"{correlation.historical_iocs_checked} novel"
            if correlation.historical_iocs_checked
            else ""
        )
        _add(
            "Correlation",
            f"related events: **{correlation.related_count}** · "
            f"CTI hits: **{correlation.cti_match_count}**"
            f"{hunt_suffix} · "
            f"model: `{correlation.model}` · "
            f"latency: {correlation.latency_ms}ms",
            inline=False,
        )

    # Report sections — each becomes its own field
    if correlation and correlation.sections:
        for heading, body in correlation.sections.items():
            if body and body.strip().lower() != "no data.":
                _add(heading, body, inline=False)
                if len(fields) >= _MAX_FIELDS_PER_EMBED:
                    break

    # Description — use the short summary for the top of the embed
    if correlation and correlation.summary:
        description = _truncate(correlation.summary, _EMBED_DESC_CAP)
    elif ai_summary:
        description = _truncate(ai_summary, _EMBED_DESC_CAP)
    else:
        description = f"_No AI summary (ai_status={ai_status})._"

    # Footer reflects suppression/dedup status for visibility
    footer_bits = ["Verdict local testbed"]
    if correlation:
        if correlation.ran_llm:
            cti_suffix = (
                f" · {correlation.cti_match_count} CTI hits"
                if correlation.cti_match_count
                else ""
            )
            novel_suffix = (
                f" · {correlation.novel_iocs_count} novel IOC"
                + ("s" if correlation.novel_iocs_count != 1 else "")
                if correlation.novel_iocs_count
                else ""
            )
            footer_bits.append(
                f"correlated {correlation.related_count} events"
                f"{cti_suffix}{novel_suffix}"
            )
        elif correlation.error:
            footer_bits.append(correlation.error)

    title = rule_description or f"Wazuh rule {rule_id}"
    embed = {
        "title": _truncate(f"[{severity.upper()}] {title}", 240),
        "description": description,
        "color": _SEVERITY_COLOURS.get(severity, _SEVERITY_COLOURS["informational"]),
        "fields": fields[:_MAX_FIELDS_PER_EMBED],
        "footer": {"text": " · ".join(footer_bits)},
    }
    return {"username": "Verdict", "embeds": [embed]}


# --------------------------------------------------------------------------- #
# Senders
# --------------------------------------------------------------------------- #

async def _send_email(message: EmailMessage) -> None:
    await aiosmtplib.send(
        message,
        hostname=settings.smtp_host,
        port=settings.smtp_port,
        username=settings.smtp_user,
        password=settings.smtp_password,
        start_tls=True,
        timeout=_SEND_TIMEOUT_SECS,
    )


async def _send_discord(payload: dict) -> None:
    async with httpx.AsyncClient(timeout=_SEND_TIMEOUT_SECS) as client:
        url = (settings.discord_webhook_url or "") + "?wait=true"
        resp = await client.post(url, json=payload)
        resp.raise_for_status()


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #

async def dispatch(
    *,
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    iocs: dict[str, list[str]],
    ai_summary: str | None,
    ai_status: str,
    correlation: CorrelationReport | None,
) -> None:
    """Async dispatch to all configured channels. Must be awaited."""

    # ---- Email ----
    if (
        _email_configured()
        and rule_level is not None
        and rule_level >= settings.email_min_level
    ):
        msg = EmailMessage()
        sender = settings.smtp_from or settings.smtp_user or ""
        msg["From"] = sender
        msg["To"] = settings.email_to or ""
        subject_rule = rule_description or f"Rule {rule_id}"
        msg["Subject"] = f"[Verdict] {severity.upper()} L{rule_level}: {subject_rule[:80]}"
        msg.set_content(
            _format_email_body(
                rule_id=rule_id,
                rule_level=rule_level,
                rule_description=rule_description,
                agent_name=agent_name,
                severity=severity,
                iocs=iocs,
                ai_summary=ai_summary,
                ai_status=ai_status,
                correlation=correlation,
            )
        )
        try:
            await _send_email(msg)
            logger.info(
                "email sent to=%s rule=%s level=%s",
                settings.email_to,
                rule_id,
                rule_level,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(
                "email send failed to=%s rule=%s err=%s",
                settings.email_to,
                rule_id,
                e,
            )

    # ---- Discord ----
    if (
        _discord_configured()
        and rule_level is not None
        and rule_level >= settings.discord_min_level
    ):
        payload = _build_discord_payload(
            rule_id=rule_id,
            rule_level=rule_level,
            rule_description=rule_description,
            agent_name=agent_name,
            severity=severity,
            iocs=iocs,
            ai_summary=ai_summary,
            ai_status=ai_status,
            correlation=correlation,
        )
        try:
            await _send_discord(payload)
            logger.info(
                "discord sent rule=%s level=%s severity=%s sections=%d",
                rule_id,
                rule_level,
                severity,
                len(correlation.sections) if correlation else 0,
            )
        except httpx.HTTPStatusError as e:
            logger.warning(
                "discord send failed status=%s rule=%s",
                e.response.status_code,
                rule_id,
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("discord send error rule=%s err=%s", rule_id, e)

    # ---- Shuffle SOAR webhook ----
    if (
        _shuffle_configured()
        and rule_level is not None
        and rule_level >= settings.shuffle_min_level
    ):
        payload = _build_shuffle_payload(
            rule_id=rule_id,
            rule_level=rule_level,
            rule_description=rule_description,
            agent_name=agent_name,
            severity=severity,
            iocs=iocs,
            ai_summary=ai_summary,
            correlation=correlation,
        )
        try:
            await _send_shuffle(payload)
            logger.info(
                "shuffle sent rule=%s level=%s severity=%s", rule_id, rule_level, severity
            )
        except httpx.HTTPStatusError as e:
            logger.warning(
                "shuffle send failed status=%s rule=%s", e.response.status_code, rule_id
            )
        except Exception as e:  # noqa: BLE001
            logger.warning("shuffle send error rule=%s err=%s", rule_id, e)
