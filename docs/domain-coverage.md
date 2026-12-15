# Domain-Level Coverage Planning

ARTIFEX supports a per-task `(asset × domain)` coverage model alongside its existing asset-level coverage, enabled by default for new tasks and opt-out per task.

## Feature Flag

- Effective gate: `effective = tasks.coverage_enabled && tasks.domain_coverage_enabled`.
- New tasks default to `domain_coverage_enabled = true`; an explicit `domain_coverage_enabled = false` disables domain-level tools/UI and coverage writes. Existing tasks keep their stored flags: no backfill runs, so tasks previously stored as `false` remain disabled.
- `coverage_enabled = false` always disables domain coverage (the stored domain flag resolves to `false` when omitted), and does not require an explicit `domain_coverage_enabled = false`.
- Contradictory configuration (explicit `coverage_enabled = false` with explicit `domain_coverage_enabled = true`) is rejected at creation and runtime update.
- Disabling domain coverage preserves existing claims for potential re-enable.

## Schema & Tables

- `coverage_domains`: static seed catalog of 9 canonical snake_case domains (`authentication`, `access_control`, `injection`, `xss`, `ssrf`, `file_deserialization`, `business_logic`, `exposure`, `service_surface`).
- `coverage_claims`: keyed by `UNIQUE (task_id, asset_id, domain)` with `status IN ('covered','partial','not_applicable','blocked')`, `outcome IN ('finding','no_issue')`, `evidence_node_id REFERENCES exploration_nodes(id) ON DELETE CASCADE`, `intent_id REFERENCES exploration_nodes(id) ON DELETE SET NULL`, `method`, `reason`, `approved_by`/`approved_at`, `attempt_count`, `last_attempt_at`, `blocked_until`, `source`, and `evidence_history`.
- `coverage_reservations`: keyed by `UNIQUE (task_id, asset_id, domain)` with `intent_id REFERENCES exploration_nodes(id) ON DELETE CASCADE`, `reserved_at`, and `expires_at`.

## Capability Matrix & Target Set

- One canonical declared-scope CTE (`domainCoverageTargetCTE`) governs aggregates, gap queries, claim authorization, and evidence checks across the task and its direct read-only source tasks (with IP/CIDR containment matching both `assets.ip` and IP-literal `assets.domain`).
- Applicable domains follow the versioned capability matrix (`coverage_asset_bucket` / `coverage_applicable_domains` in SQL and `AssetCoverageBucket` / `ApplicableDomainsForAsset` in Go):
  - HTTP `service`: all 9 domains.
  - `endpoint`: 8 domains (all except `service_surface`).
  - `app`: `exposure`, `service_surface` by default; web/auth domains only when asset metadata proves a web or auth-capable surface.
  - Non-HTTP `service`: `exposure`, `service_surface`; `authentication`/`access_control` only when metadata, port, service name, or technologies prove an auth-capable surface.
  - `root_domain`, `subdomain`, `ip`: `exposure`, `service_surface`.

## Claim & Reservation Semantics

- Aggregation folds by `(asset_id, domain)`: any valid `covered` claim (local or direct source) wins; `partial`, `blocked`, and `not_applicable` are task-local only; worker-authored `not_applicable` remains pending until explicitly approved by a planner/main-agent (`approve_coverage_claim`) or authenticated operator (`POST /api/tasks/{id}/coverage/claims/{claimId}/approve`). Approval validates pending state, declared scope/interception, domain applicability, and non-dismissed anchored evidence, preserves proposal provenance/evidence in `evidence_history`, and only then reduces the denominator.
- Invariant: `applicable = covered + partial + blocked + not_applicable + untested` and `0 <= pct <= 1` (`pct = covered / (applicable - not_applicable)`).
- Confirmed `covered` claims cannot be downgraded; upgrades/supplements require newer evidence and append prior snapshots to `evidence_history`.
- Worker claims via `record_fact` execute in one task-locked transaction, require `intent_id == ownerNode`, bind to the intent's `coverage_targets` (or authorized asset set for untagged intents), and require non-empty evidence, concrete method, same-asset anchoring, and `confidence = observed` for `covered`/`no_issue`. Model-authored evidence is self-reported unless linked to immutable traffic/execution evidence.
- Automatic finding mapping in `RecordFindingTx` and finding status transitions applies only to confirmed/reproduced findings with valid evidence, recognized normalized `vulnclass`, and a single validated affected asset (no multi-asset fan-out). Marking a finding `false_positive`, `ignored`, `duplicate`, or `dismissed` revokes its automatic claim.
- Durable reservations are created atomically with tagged intents (`add_intent.coverage`, up to 3 pairs per intent), sized from effective timeout (`EffectiveCoverageReservationTTL`, default 2h, capped at 6h), renewed automatically on intent claim, non-terminal state transitions, periodic worker lease heartbeats, tool/activity heartbeats, and active planner rounds (for queued open intents), released automatically on terminal intent transitions (`done`, `blocked`, `exhausted`, `stopped`, `deleted`), and expire only when stale/dead. Untagged legacy intents are not duplicate-proof against tagged reservations.
- Reservations are reacquired on claim and active-state transitions: `ClaimIntent`, `SetIntentState`, `CompareAndSetIntentState`, and `SetNodeState` renew live reservations, and when `renewed == 0` they reacquire free pairs from `coverage_targets` with `strict=false` without stealing another active intent's reservation. Reopening terminal intents (`rerun`, `rerun-blocked`, resume) does the same, and the active task loop keeps live queued open-intent leases renewed even between planner rounds.
- Approval audit state (`approved_by`, `approved_at`, derived `approval_state`) is preserved across worker N/A re-proposals: a worker re-proposing `not_applicable` after approval keeps the live approved claim untouched and appends a `reproposal_while_approved` entry to `evidence_history`.
- Superseding an approved `not_applicable` claim (via `covered`, `partial`, `blocked`, or a newer planner/human `not_applicable` approval) appends an `approval_revoked` or `approval_superseded` history entry carrying `approval_state`, `approved_by`, `approved_at`, `revoked_by`, `revoked_at`, and `revoke_reason` so the full approval audit trail is retained.

## Archive & Restore (Format v4)

- Archive format version is bumped to `4`.
- Snapshots include `coverage_claims` and `coverage_reservations`, and collect claim/reservation-referenced assets.
- Restore remaps `coverage_claims.asset_id`, `coverage_reservations.asset_id`, and nested `exploration_nodes.payload.coverage_targets[].asset_id` against existing assets, preserves `domain_coverage_enabled`, and restores tables in FK-safe order.
- Older v1–v3 archives restore cleanly with empty claims/reservations and `domain_coverage_enabled = false` (legacy payloads have no stored flag, so they are not treated as new tasks); older binaries reject v4 packages rather than silently dropping coverage data.

## REST APIs & UI

- `GET /api/tasks/{id}/coverage`: preserves asset coverage fields; attaches `domain_coverage` only when effective domain coverage is enabled.
- `GET /api/tasks/{id}/coverage/gaps`: paginated/keyset gap query (`domain`, `type`, `status`, `unreserved_only`, `page`, `page_size` capped at 100, `cursor`) exposing `in_flight`, `retry_blocked`, and `reason` (`no_unreserved_gaps` when open pairs are reserved/blocked).
- `GET /api/tasks/{id}/coverage/claims`: claims view exposing pair, status, outcome, method, reason, source task provenance, intent, evidence node/text, approval state, and history (`action`, `approval_state`, `approved_by`/`approved_at`, `revoked_by`/`revoked_at`/`revoke_reason`).
- `POST /api/tasks/{id}/coverage/claims/{claimId}/approve`: authenticated operator approval (admin JWT or `mcp:write` API key) for a local pending `not_applicable` claim; requires a `{"reason": "..."}` body with a concrete rationale (at least 5 trimmed characters, not a placeholder such as `n/a`, `ok`, or `tested`), rejects disabled domain coverage, preserves proposal evidence/history, and reduces the denominator. The UI disables approval and the API client refuses to send a request until the rationale passes the same rule.
