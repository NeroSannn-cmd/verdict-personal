# Decisions

| Date | Choice | Alternative | Why |
|---|---|---|---|
| 2026-12-25 | Fresh git history and an allowlist copy | Fork the old repo and delete things | A denylist misses things, and old history can hold secrets and private names |
| 2026-12-25 | Stay on Node 24 | Downgrade to Node 22 | Already installed. Risk: the web app may only have been tested on 22 |
| 2026-12-25 | Leave `infra/testbed` until Phase 6 | Copy it now | It has default lab passwords and Phase 6 may be cut |
| 2026-12-25 | Carry over the old security rules, but never push automatically | Adopt the old CLAUDE.md as is | Its deploy and collaboration routines describe a hosted product that no longer exists |

## Open (decide in Phase 1)
- Report storage without Postgres. Proposed: a small SQLite store.

## Dependencies (2026-12-25)
Upgraded vulnerable packages before the first commit, to the lowest versions that fix every
advisory `pip-audit` listed (for `urllib3` and `pypdf`, the ones approved), not the newest.
Why: a smaller change to verify, and very new releases carry more supply-chain risk.
