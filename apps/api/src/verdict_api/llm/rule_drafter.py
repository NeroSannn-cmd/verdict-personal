"""
LLM-drafted Wazuh detection rules — Component 5a of the realtime SOC plan.

STATUS: STUB. The Sonnet call + XML parsing + dry-run validation are
all unwritten. The contract + invariants are spec'd.

See docs/plans/2026-05-06-realtime-soc-stack.md §6.6.1 for the full
spec.

Hard guardrails (NON-NEGOTIABLE — do not relax these without an
explicit security review):

  1. **No auto-deploy.** Drafts land in proposed_rules with
     status='pending'. Only a human Approve transitions to 'deployed'.
  2. **Drafts only land in local_rules.xml.** Never edit shipped rule
     files (0095-sshd_rules.xml, etc.) — modifying core rules can
     silently invalidate the entire detection posture.
  3. **Dry-run validation.** Before showing a draft to the analyst,
     run wazuh-logtest against a sample of historical events to
     estimate match volume. Drafts that would have matched > 1000
     events in 24h get a HIGH VOLUME warning in the UI.
  4. **Diff display.** Analyst sees XML + rationale + parent rule +
     historical match count side-by-side. Approve is one-button only
     after that diff has rendered.
  5. **Rollback.** Every deployed proposal has a one-click Revert that
     removes the rule block from local_rules.xml + restarts the
     manager. The proposed_rules row stays in the DB with
     status='reverted' for audit.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger("verdict.llm.rule_drafter")


# TODO(component-5a): Sonnet system prompt.
# Lives at llm/prompts/rule_draft.md (NOT inlined here — keep prompts
# version-controlled separately so changes have clear blast radius).
# Should:
#   - Specify the Wazuh rule XML schema (id, level, parent rule_id,
#     match, regex, decoded_as, group, description, mitre)
#   - Constrain new rule IDs to the local range (100000-119999) per
#     Wazuh's documented convention
#   - Demand a rationale field justifying the rule
#   - Demand an estimated match volume
#   - Forbid editing shipped rules (instruct the model to derive a
#     child rule rather than modify the parent)


@dataclass
class RuleDraft:
    """Output schema for one proposed rule.

    Persisted to the proposed_rules table (migration 004 — see TODO
    below). The dashboard's review queue reads these.
    """

    parent_rule_id: str
    new_rule_id: str  # in 100000-119999
    new_rule_level: int  # 0-15, Wazuh standard
    new_rule_xml: str  # the actual <rule>...</rule> block
    rationale: str  # why this rule, why this level
    estimated_match_volume_24h: int | None  # filled by dry-run
    source_alert_ids: list[int]  # correlation_reports.id values that motivated the draft


# TODO(component-5a): migration 004_proposed_rules.sql
#
# CREATE TABLE IF NOT EXISTS proposed_rules (
#   id              BIGSERIAL PRIMARY KEY,
#   created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
#   created_by      TEXT,                  -- session id of analyst who triggered drafting
#   parent_rule_id  TEXT NOT NULL,
#   new_rule_id     TEXT NOT NULL,
#   new_rule_xml    TEXT NOT NULL,
#   rationale       TEXT NOT NULL,
#   estimated_match_volume_24h INT,
#   source_alert_ids BIGINT[],
#   status          TEXT NOT NULL DEFAULT 'pending'
#                     CHECK (status IN (
#                       'pending', 'deployed', 'rejected', 'reverted'
#                     )),
#   approved_at     TIMESTAMPTZ,
#   approved_by     TEXT,
#   deployed_at     TIMESTAMPTZ,
#   reverted_at     TIMESTAMPTZ,
#   reject_reason   TEXT
# );
# CREATE INDEX proposed_rules_status_idx ON proposed_rules(status, created_at DESC);


async def draft_rule(
    *,
    source_alert_id: int,
    analyst_session_id: str | None = None,
) -> RuleDraft:
    """Generate a Wazuh detection rule draft for the given alert.

    TODO(component-5a):
      1. Fetch the alert + correlation report via db/reports.py
      2. Fetch the parent rule definition via routes/wazuh_proxy.py
         (Component 4 — needs that landed first)
      3. Build the prompt context: alert + correlation summary +
         parent rule + 5 most-similar past correlation reports
         (Component 6.7.1 §E — pgvector similarity search; can
         degrade to "skip similar-incidents context" if pgvector
         not enabled yet)
      4. Call Sonnet via telemetry.track(model=_SONNET, purpose="rule_draft")
         with max_tokens=1500
      5. Parse XML output. Validate it parses + the new_rule_id is in
         the local range + the level is 0-15 + the parent_rule_id
         exists.
      6. Run dry-run (wazuh-logtest) against last-24h historical alerts
         to estimate match volume. Cap at first 1000 events for
         performance.
      7. INSERT INTO proposed_rules ... RETURNING id.
      8. Return the RuleDraft.

    Daily cost ceiling: $1/day. Enforced inside telemetry.track via
    the same mechanism Component 3 will use for the chatbot.
    """
    raise NotImplementedError("component-5a stub")


async def deploy_proposal(proposal_id: int, analyst_session_id: str) -> None:
    """Promote a pending proposal to deployed.

    TODO(component-5a):
      1. SELECT FROM proposed_rules WHERE id = ? AND status = 'pending'
         — if not found or wrong status, raise.
      2. Append the new_rule_xml to local_rules.xml (NOT to any other
         rules file — see guardrail #2).
      3. POST /v1/wazuh/manager/restart via the proxy (Component 4
         dependency).
      4. UPDATE proposed_rules SET status='deployed', deployed_at=now(),
         approved_by=session_id WHERE id=?.

    No auto-execution: this function is only called from the
    dashboard's Approve button, which is a click event.
    """
    raise NotImplementedError("component-5a stub")


async def revert_proposal(proposal_id: int, analyst_session_id: str) -> None:
    """Remove a deployed rule and restart the manager.

    TODO(component-5a):
      1. SELECT FROM proposed_rules WHERE id = ? AND status = 'deployed'
      2. Read local_rules.xml, remove the rule block matching new_rule_id
         (use a tolerant XML parser — don't break sibling rules).
      3. Write local_rules.xml back.
      4. POST /v1/wazuh/manager/restart.
      5. UPDATE proposed_rules SET status='reverted', reverted_at=now().

    Audit trail kept indefinitely — the proposed_rules row is never
    DELETEd, only status-transitioned.
    """
    raise NotImplementedError("component-5a stub")
