# Development task prompts

These files are executable work instructions for a contributor or coding agent,
not evidence that the Go implementation exists. Use the
[template](_template.md) for new tasks.

## Queue

| ID | Task | Status | Depends on |
| --- | --- | --- | --- |
| [001](001-confirm-behavior.md) | Confirm behavior and migration decisions | Done | None |
| [002](002-go-foundation.md) | Establish the Go extension foundation | Done | 001 |
| [003](003-inspection-and-status.md) | Implement repository inspection and status | Done | 002 |
| [004](004-feature-enablement.md) | Implement typed feature mutations | Done | 003 |
| [005](005-interaction-and-orchestration.md) | Wire confirmation, planning, and summaries | Done | 004 |
| [006](006-release-and-cutover.md) | Validate and ship the compiled extension | In progress | 005 |
| [007](007-ci-hardening.md) | Harden and extend Go CI | Done | 005 |
| [008](008-artifact-provenance.md) | Enable workflow artifact attestations | Done | 005 |
| [009](009-visibility-aware-ux.md) | Make status and enablement visibility-aware | Done | 005 |

Statuses: Ready, In progress, Blocked, Done. A dependency is satisfied only when
its acceptance criteria and completion record are reviewed. Update this table
and the task together. Do not start downstream work with unresolved behavior
decisions merely because the files are numbered.

Task 008 meets its offline acceptance criteria. Its workflow check detects
attestation adoption and stops early; optional local assistance suggests
enablement patches. Copilot CLI startup and wrapped-output defects are fixed;
a synthetic live suggestion passed validation, but broader model quality
remains unverified. Runtime
artifact/attestation resolution and verification are out of scope. The Bash
extension remains shipping, and task 006's release/cutover gates remain open.

## Prompt usage

Each task contains context, scope, non-goals, a prompt, and measurable acceptance
criteria. Read its linked specification and architecture first. Ask for unresolved
product decisions instead of inventing them. Keep a task bounded; record newly
discovered work as a separate numbered task when it is outside scope.

A completion record must identify changes, actual checks/results, any approved
deviations, and remaining blockers. Do not store credentials or sensitive live
API responses in prompts, fixtures, or completion records.

## Behavior-to-test checklist and ownership

These are the [specification](../spec.md#port-acceptance-gates) gates mapped to
planned tests, not passing test claims. Primary owners must record
actual evidence in their task completion records; later tasks retain earlier
coverage.

| Gate / behavior | Downstream owner | Planned verification |
| --- | --- | --- |
| Flags, all names/aliases, interspersed flags, default selection, deduplication and canonical order | 002; 005 integration | Table-driven command tests assert exact normalized selection/count/order and invalid-input exit 2 before client/discovery calls |
| Help/version, strict status combinations, malformed/missing repo values | 002 | Offline command tests for root/status shared flags and enablement flags/selectors on either side of status; no auth/network for valid help/version |
| Six checks and five groups: enabled, disabled, unknown/error, unsupported | 003 inspection; 004 operations; 005 summaries | Endpoint fixtures and fake feature results assert distinct states, six-check totals, no writes for unknown/unsupported, and exit 1 for both |
| Repository selection, host routing, metadata, visibility and permissions | 003; 005 preflight | Explicit, GH_REPO, remote and prompted fakes; auth/host failures; no invented branch; status without admin/maintain; enablement warning and permission-denial cases |
| Visibility, policy, entitlement and not-applicable handling | 009 | Offline fixtures assert default omission vs explicit not-applicable selection; no endpoint request or mutation for not-applicable checks; enforced per-feature policy evidence; ambiguous 403/404 and unknown entitlement remain unknown; dry-run sends no mutations |
| Exact REST contract and rulesets | 003 reads; 004 writes | HTTP fixtures assert methods, escaped slash-containing branch paths, typed bodies, headers, pagination (active ruleset on a later page), malformed/absent fields, rate limits, permission/availability errors |
| No unnecessary/duplicate writes or retries | 004; 005 integration | Assert zero writes for enabled settings, one write per missing setting, no retry after failure, existing protection preserved, and no ruleset mutation |
| Dependabot aggregation | 004; 005 integration | Each one-setting-missing case, both partial-failure orders, both failures, already-enabled and declined settings; exact sub-operation summaries and exit codes; dry-run plans only missing settings |
| Interactive all/subset modes, --yes, EOF, non-TTY, ruleset safeguard | 005; 003 target input | Injected prompt/stream tests cover yes/no/empty/invalid input, invalid mode re-prompt, unique subset count, initial decline, ordinary EOF abort, ruleset EOF/non-TTY feature-local failure, and no writes before all approvals |
| Dry-run and status cannot mutate | 003 status; 005 all groups/modes | Transport rejects PUT/PATCH/POST/DELETE; assert zero writes, safeguards still enforced in dry-run, planned rather than newly-enabled results, and correct failure exits |
| Continuation, cancellation and exact exit mapping | 003 reads; 005 orchestration | Assert independent work continues after feature-local failure; fatal prerequisites/cancellation stop further requests; Ctrl-C maps to 1; summaries retain accepted writes without rollback/retry |
| Truthful outcomes and follow-up information | 005 | Assert applied/already/planned/declined/partial/failed remain distinct, host-aware links, CodeQL run URL without analysis-completion claim, and advisory lookup failure warns without false missing-policy advice or changing the primary exit |
| Offline builds/tests/vet and supported versions | 002 baseline; 005 regression; 006 release | Credential-free tests using local HTTP fixtures/fakes; minimum/current toolchain CI, build/test/vet results; no live API requirement in normal tests |
| Platform artifacts, install/upgrade, versioning and cutover | 006 | Six platform builds and recorded runtime/install/upgrade evidence using isolated gh config and approved candidate; confirm executable/version, document differences and rollback, and obtain explicit publication/shell-retirement approvals |
