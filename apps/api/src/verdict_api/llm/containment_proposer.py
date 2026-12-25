"""
LLM-proposed containment — Component 5b of the realtime SOC plan.

STATUS: STUB. The Sonnet call + action whitelist + execution wiring are
all unwritten. The contract + invariants are spec'd.

See docs/plans/2026-05-06-realtime-soc-stack.md §6.6.2 for the full
spec.

Architecture: LLM proposes, human approves, existing SOAR (#34) executes.
**Auto-execute is explicitly out of scope.** No conditional bypass, no
"trusted analyst can opt-in to auto-execute." This is the line that
distinguishes Verdict from XDR products that pager-storm their customers
because of a confident-but-wrong containment decision.

Hard guardrails (NON-NEGOTIABLE):

  1. **Per-action approval.** Each proposed action has its own checkbox.
     Analyst can approve "block IP" but reject "disable user."
  2. **Action whitelist.** Initial set:
       - firewall_block (CIDR allowed; routes through Wazuh active-response)
       - user_disable (specific Wazuh agent only)
       - host_isolate (specific Wazuh agent only)
       - process_kill (process ID + agent ID required)
     NO "run arbitrary command." Ever.
  3. **Confidence threshold.** Actions tagged confidence='low' cannot be
     auto-checked-by-default in the UI — analyst must explicitly tick.
  4. **Reversibility.** Every action has an LLM-judged reversibility tag.
     Hard-to-reverse actions (database wipe, account deletion) are
     forbidden by the action whitelist itself.
  5. **Approval expiry.** 5 minutes. Stale proposals require regeneration.
  6. **Single-execution guarantee.** proposed_containments.executed_at
     is set atomically; second click on Approve is a no-op.
  7. **Audit log.** proposed → approved → executed transitions are
     logged with the analyst session id. Rows kept indefinitely.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Literal

logger = logging.getLogger("verdict.llm.containment_proposer")


# TODO(component-5b): Sonnet prompt at llm/prompts/containment.md.
# Demands strict JSON output matching the ContainmentProposal schema.
# Forbids any action type not in the whitelist. Reuses the
# <untrusted>...</untrusted> delimiter contract for the alert content
# that's fed in (per #53 — see correlation/pipeline.py for the existing
# pattern).


ActionType = Literal[
    "firewall_block",
    "user_disable",
    "host_isolate",
    "process_kill",
]
"""The whitelist. Adding a new action type is a deliberate decision —
extend this Literal AND the executor below AND the UI checkbox set AND
the tests in one PR."""


Confidence = Literal["high", "medium", "low"]
Reversibility = Literal["easy", "moderate", "hard"]


@dataclass
class ProposedAction:
    """One containment action within a proposal.

    Persisted as a JSONB element of proposed_containments.actions.
    Each row in the dashboard's containment panel renders one of these
    with its own checkbox.
    """

    type: ActionType
    target: str  # IP / user / agent_id / process_id, depending on type
    scope: str  # "perimeter" | "victim_host" | etc.; describes blast radius
    confidence: Confidence
    reversibility: Reversibility
    rationale: str


@dataclass
class ContainmentProposal:
    correlation_report_id: int
    actions: list[ProposedAction]
    overall_rationale: str
    expires_at_unix: float  # _now + 5min; UI greys out the Approve button after this


# TODO(component-5b): migration 005_proposed_containments.sql
#
# CREATE TABLE IF NOT EXISTS proposed_containments (
#   id                       BIGSERIAL PRIMARY KEY,
#   created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
#   correlation_report_id    BIGINT REFERENCES correlation_reports(id),
#   actions                  JSONB NOT NULL,            -- list of ProposedAction
#   overall_rationale        TEXT NOT NULL,
#   expires_at               TIMESTAMPTZ NOT NULL,
#   status                   TEXT NOT NULL DEFAULT 'pending'
#                             CHECK (status IN (
#                               'pending', 'approved_partial', 'executed',
#                               'rejected', 'expired'
#                             )),
#   approved_action_ids      JSONB,                     -- which actions the analyst ticked
#   approved_at              TIMESTAMPTZ,
#   approved_by              TEXT,                       -- session id
#   executed_at              TIMESTAMPTZ,                -- single-execution guard
#   reject_reason            TEXT
# );


async def propose(
    *,
    correlation_report_id: int,
    severity_floor: str = "high",
) -> ContainmentProposal | None:
    """Generate a containment proposal for a high-severity correlation.

    Triggered after a correlation_reports row is INSERTed with
    severity >= severity_floor. The dashboard polls /v1/containment/
    pending and renders incoming proposals as banners on the relevant
    alert detail.

    TODO(component-5b):
      1. Fetch the correlation_reports row + its IOC matches +
         retroactive hunt sightings.
      2. Build the prompt with the <untrusted> delimiter contract
         around alert content.
      3. Call Sonnet via telemetry.track(model=_SONNET, purpose="containment", max_tokens=800).
      4. Parse JSON output strictly against the schema. If any action
         type is not in ActionType, reject the entire proposal — do
         NOT silently drop unknown actions.
      5. Cap actions at 5. (Sonnet has been observed to suggest 8-10
         actions on big incidents — most are noise. The cap forces
         it to prioritise.)
      6. INSERT INTO proposed_containments ... RETURNING id.
      7. Return the proposal.

    Cost: ~$0.03/proposal. Triggered only on severity >= high so the
    daily ceiling at testbed load (~10 high-sev incidents/day) is ~$1.
    """
    raise NotImplementedError("component-5b stub")


async def execute_approved_actions(
    proposal_id: int,
    approved_action_indices: list[int],
    analyst_session_id: str,
) -> None:
    """Execute the analyst-approved subset of a proposal.

    TODO(component-5b):
      1. Atomic SELECT-and-UPDATE: lock the row, check status='pending'
         AND expires_at > now() AND executed_at IS NULL. If any
         predicate fails, raise — the click was stale.
      2. UPDATE proposed_containments SET executed_at=now(),
         approved_at=now(), approved_by=session_id,
         approved_action_ids=:indices, status='executed'.
      3. For each approved action, dispatch via the action-type
         executor. Each executor is a thin wrapper:
           - firewall_block → POST /v1/wazuh/active-response (Component 4)
           - user_disable   → POST /v1/wazuh/active-response with
                              the disable-account script
           - host_isolate   → POST /v1/wazuh/active-response with the
                              firewall-isolate script
           - process_kill   → POST /v1/wazuh/active-response with the
                              kill-process script
         All actions execute through Wazuh's active-response framework
         — we don't introduce a new SOAR pathway, we just propose what
         goes through the existing one.
      4. For each action, log an entry to wazuh_proxy_audit (see
         routes/wazuh_proxy.py).
      5. If any action fails, mark the proposal as 'partial' rather
         than 'executed' and surface the failure to the analyst — do
         NOT roll back the successful ones (containment is generally
         additive; rolling back creates worse outcomes than partial
         containment).

    Single-execution guarantee: the atomic UPDATE in step 2 means a
    second click is a no-op. The dashboard's UI also greys the Approve
    button on first click.
    """
    raise NotImplementedError("component-5b stub")
