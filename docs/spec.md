# Go port specification

Status: approved target contract (maintainer decisions, 2026-10-23), with observed
behavior distinguished from intentional corrections. Baseline:
[`gh-secure`](../gh-secure) and [user documentation](../README.md)
at commit `a04d1c144f5d1b63a8aa5cd7946e8ceafa709a2a` (script version `1.0.0`).
No Go functionality is implemented by this document.

## Scope

Port the existing single-repository security enablement and status workflows to
Go. Public repositories remain the primary audience. Preserve `gh secure` as the
entry point and the existing feature names and flags.

Not included: bulk/org-wide changes, ruleset creation or editing, custom security
policies, Dependabot version-update configuration, advanced CodeQL workflow
generation, creating a security policy file, a TUI, or new JSON/config-file APIs.

### Task 008: workflow attestation enablement

On 2026-10-30 the maintainer revised the initial separate-command choice:
normal `gh secure` (without feature selectors), `gh secure --dry-run`, and
`gh secure status` include a read-only workflow-source configuration check.
The settings handler and the workflow check share one repository metadata
lookup. If that lookup fails, only its error is reported and the workflow check
is skipped; later settings failures do not skip the workflow check.
Resolve the default branch to one commit and read at most 100 workflows at that
SHA, without enumerating runs, releases, or registry contents. Other branches
and historical releases are explicitly outside this static check's coverage.
A repository whose default branch has no commits (GitHub's documented 409
"Git Repository is empty") reports no workflows. A 404 for
`.github/workflows` reports no workflows only when the pinned commit tree
confirms the directory is absent; otherwise it remains an error. Listed workflow
entries that cannot be inspected (non-file entries, invalid paths, unsupported or
oversized content, or entries beyond the 100-workflow limit) are listed with
their reason, and the check exits nonzero for incomplete coverage unless
adoption is found. Files that GitHub would not run as workflows are ignored.
Stop early when recognizable provenance configuration exists in any inspected
workflow: official build-provenance actions,
literal npm provenance publishing, explicit Docker provenance, or explicit PyPI
attestations. Report "adopted", not "verified"; intentionally do not audit its
correctness, permissions or coverage of every publisher. This
maintainer-approved adoption heuristic accepts best-practice misses.
SBOM-only configuration does not establish provenance adoption and must not
stop source retrieval or suppress publisher findings. This includes both
`actions/attest-sbom` and unified `actions/attest` with `sbom-path`.
The unified action's default provenance mode counts; a custom-predicate mode
does not. Conditions are not evaluated: jobs and steps whose `if:` is literally
false (`false` or `${{ false }}`) are ignored, and provenance configuration
behind any other job or step condition is a review finding, not adoption.
Without adoption evidence, report missing identifiable attestation paths for
recognized publishers separately from unresolved scripts/actions/reusable workflows.
Publisher-native provenance may exist and is not ruled out. Unknown scripts
must not be treated as evidence that no publishing occurs. No recognized
publishers is a scoped observation, not an artifact-free assurance. Missing
findings, unavailable source, and parse failures cause exit 1 without changing
the existing settings outcomes; review findings are informational and do not
change the exit status. Enablement guidance is printed only for missing
findings. Ordinary execution never invokes AI.

The maintainer clarified that task 008 is exclusively about enabling
attestations, not verifying them. This supersedes the earlier deeper-inspection
design. No code may resolve published artifacts, query registries or Actions
run history, retrieve existing attestation bundles, or verify signatures.
The `--deep-provenance` and `--run-limit` flags are removed.
Artifact verification belongs to `gh attestation verify`.

The explicit `gh secure provenance` command performs the same source-only
adoption check. Publisher recognition covers Docker build/push, npm, PyPI,
crates.io, RubyGems and Maven configuration, plus shell `gh release create`
and `gh release upload`. Release Actions remain generic review findings
pending evidence-driven adapter selection. Actions uploads and caches alone
are not distribution publishers. No package manifests, published versions,
release assets or runtime producer associations are resolved.
Repository-controlled workflow paths, job IDs, action references and suggested
patch lines are printed with terminal control characters (C0, DEL, C1, ESC
sequences), bidirectional formatting characters and invalid UTF-8 shown as
visible escapes (patch CRLF line endings are kept); an escaped patch is flagged
as not applicable verbatim.
`docker/build-push-action` builds locally by default, so it is a publisher only
when `push` is literally true or an `outputs` entry exports to a registry
(`type=registry`, or `type=image` with `push=true`); expression-controlled
`push` or `outputs` is a review finding.

The separate configuration report does not change the six settings-check
totals, five enablement groups, explicit feature-selector behavior or Bash
shipping. Exit 0 means adoption was recognized, no publishers were recognized,
or only review findings remain in the inspected source; none of these is proof
of no publishing. Missing findings, operational errors and cancellation exit 1.
Invalid invocations exit 2.

`gh secure provenance assist --workflow PATH --job ID --consent` explicitly
consents to sending the full selected workflow file to GitHub Copilot via the
Copilot CLI, using the user's Copilot allowance. Existing adoption anywhere skips assistance entirely.
Otherwise it requires a clean matching checkout at the inspected default-branch
revision; it may run from the checkout root or any subdirectory, and locates the
workflow from the Git worktree root. Copilot runs with no tools outside the checkout and proposes text;
its isolated `COPILOT_HOME` disables all hooks and IDE auto-connect, and excludes
user MCP/plugin configuration. Stored login state is not copied; explicit
`COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, or `GITHUB_TOKEN` may be required.
The prompt, including workflow content, is piped to the Copilot CLI on standard
input rather than passed in process arguments.
The application validates an additive, pinned-action suggestion and prints an
unapplied patch. The suggestion must be a single YAML document; the added step
may only be named `Attest build provenance` or be unnamed; and `contents`
permission must be read-only unless an existing effective `contents` value is
kept unchanged. Publishers or jobs with an `if:` condition are declined with
manual guidance. Initial automatic suggestions cover explicit OCI publishers;
the new step references the build step's future digest output, not a resolved
digest of an existing artifact. Unsupported or ambiguous publishers receive
manual guidance. It never commits,
pushes, opens a PR, runs a workflow, or attests historical artifacts. The
`--dry-run` flag performs inspection only and never invokes a model. Missing
CLI/authentication/quota and invalid suggestions fail explicitly without
preventing independent inspection.

## Observed command contract

```text
gh secure [flags] [feature ...]
gh secure status [--repo <owner/repo>]
```

| Flag | Behavior |
| --- | --- |
| `-r`, `--repo owner/repo` | Explicit target; otherwise discover the current repository, then prompt if discovery fails |
| `-y`, `--yes` | Bypass ordinary enablement confirmations, but NOT the active-ruleset safeguard |
| `-n`, `--dry-run` | Inspect and preview; perform no mutations |
| `-v`, `--version` | Print `gh-secure <version>` and exit |
| `-h`, `--help` | Print help and exit |

Unknown arguments and malformed explicit repositories fail. Help and version
need no authentication or repository. Feature flags may be interspersed with
feature arguments. With no selection all five groups run; otherwise the selected
groups run in the canonical order below, not argument order. The shell effectively
executes duplicate selections once, though its confirmation count includes them.

The shell parser accepts enablement flags and feature arguments alongside
`status`, but status still checks everything and does not mutate. The approved Go
contract rejects these combinations; see the decisions below.

## Repository, permissions, and interaction

- Explicit input must identify exactly `owner/repo`, with nonempty components.
- The shell uses `gh repo view` for discovery. Go should reuse CLI discovery,
  respecting `GH_REPO`, authenticated host selection, and git remotes.
- After resolving the target, enablement, status, and `provenance` confirm that
  GitHub CLI has credentials for the target host before any API request. Without
  them, report one error naming the host and how to authenticate
  (`gh auth login --hostname HOST` or a token environment variable).
- Enablement fetches repository metadata, reports repository visibility, and
  proceeds only when admin or maintain permission is reported. This preflight is
  not a guarantee: each endpoint may require additional permission or entitlement.
  Internal repositories follow private-repository behavior. The preflight does
  not infer or admit organization security-manager roles.
- Status does not run the enablement permission preflight.
- A selected subset gets one confirmation; choosing all features interactively
  offers either one all-features confirmation or step-by-step confirmations.
  Declining the initial confirmation aborts without mutations.
- Already-enabled features do not need normal per-feature confirmation.
- When legacy branch protection is absent and active rulesets are found, the shell
  requires a separate explicit confirmation even with `--yes`. Preserve that
  safeguard. Do not infer that a ruleset actually covers the default branch.
- Dry-run still reads current state and follows confirmation safeguards. It must
  never send PUT, PATCH, POST, or DELETE requests.
- Terminal output has feature explanations, enabled/disabled indications,
  summaries, and follow-up security links. Preserve information and meaning, not
  exact banners, colors, Unicode glyphs, or line wrapping.
  The Go implementation renders status checks and enablement plans as
  plain-text tables. Color is presentation-only: use it only for terminal output
  when `NO_COLOR` is unset, and keep piped output readable without ANSI escapes.

## Feature and API inventory

All paths below are relative to `repos/{owner}/{repo}` on the resolved API host.
Repository metadata includes `default_branch`, `private`, `visibility`, permission
fields, and `security_and_analysis`. Use the actual default branch, with safe path
encoding. Missing, unrecognized, or contradictory visibility remains unknown;
never infer public visibility from missing metadata.

| Order / group / alias | Inspection | Missing-state mutation |
| --- | --- | --- |
| 1. `branch-protection` / `bp` | GET `/branches/{default_branch}/protection`; GET `/rulesets` for active enforcement names/count | PUT `/branches/{default_branch}/protection` with the baseline below |
| 2. `vulnerability-reporting` / `vr` | GET `/private-vulnerability-reporting`, `enabled` | PUT `/private-vulnerability-reporting` |
| 3. `secret-scanning` / `ss` | GET repository, `security_and_analysis.secret_scanning_push_protection.status`; also inspect `secret_scanning.status` for private/internal repositories | PATCH repository with `security_and_analysis.secret_scanning_push_protection.status = "enabled"`; never change base secret scanning |
| 4. `dependabot` / `dep` | GET `/vulnerability-alerts` (enabled success response); GET `/automated-security-fixes`, `enabled` | Independently PUT `/vulnerability-alerts` and `/automated-security-fixes` when missing |
| 5. `code-scanning` / `cs` | GET `/code-scanning/default-setup`, `state == "configured"` | PATCH `/code-scanning/default-setup` with `{"state":"configured","query_suite":"default"}` |

Branch protection's intended JSON baseline:

```json
{
  "required_status_checks": null,
  "enforce_admins": false,
  "required_pull_request_reviews": {
    "required_approving_review_count": 1,
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": false
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false,
  "required_conversation_resolution": true
}
```

Existing legacy branch protection is treated as already enabled, not reconciled
to this baseline. Existing active rulesets are not edited. Secret scanning
enablement means enabling push protection, not independently enabling base
secret scanning, for every visibility. On private/internal or unknown-visibility
repositories, a disabled push-protection setting is actionable only when
repository metadata reports base secret scanning enabled. Do not infer
entitlement from an absent field, a disabled status, or an ambiguous API
response. Never write when entitlement is unknown. An explicitly disabled
setting is still displayed as disabled, with a separate explanation that
enablement is blocked until Secret Protection entitlement is established.
Dependabot means alerts and **security** updates, not version updates.
CodeQL default setup success means configuration was accepted, not that analysis
completed; display `run_url` if returned.

Validate endpoint-specific success/disabled/unavailable responses against current
GitHub API documentation in the relevant implementation task. A blanket 404 or
403 interpretation is not safe: lack of access and feature availability can
overlap. Paginate rulesets before calculating active names/counts.

## Status and summaries

Status reports six checks: legacy branch protection, private vulnerability
reporting, secret scanning push protection, Dependabot alerts, Dependabot security
updates, and CodeQL default setup. Report active rulesets alongside protection,
but do not count rulesets as an enabled seventh check or as legacy protection.
Private vulnerability reporting is public-only. For private/internal repositories
it is not applicable; unknown visibility leaves it unknown. Not-applicable checks
are displayed but excluded from applicable-check totals and do not fail status.
Summarize enabled, disabled, unknown, and unsupported states separately so an
unknown check is not mistaken for a disabled setting. The not-applicable state
appears on its check and is excluded from summary counts and the applicable-check
denominator.
Label interrupted reports as partial; uninspected checks are not counted as
unknown. Incomplete-inspection diagnostics identify unresolved check names or
ruleset lookups without changing the approved states or exit codes.

On non-public repositories, status may additionally report a positively
retrieved, enforced attached security configuration. This is policy evidence,
not licensing evidence or proof of the current setting state. Inspect each
setting independently and report discrepancies with the enforced configuration.
An inaccessible or ambiguous configuration lookup is shown as an
unknown-control diagnostic and blocks writes, but it does not erase setting
states established independently. A known enabled setting remains enabled in
status even when policy control cannot be determined.

Enablement summarizes the selected five feature groups, preserving independent
Dependabot operation results. Distinguish applied, already enabled, planned,
declined, partial, and failed outcomes; dry-run must not claim "newly enabled."
Provide security settings/overview links for the resolved web host, the private
reporting link when appropriate, and the CodeQL run link if supplied.

The shell checks GET `/community/profile` at the end to suggest adding a security
policy when `.files.security.url` is absent. Keep that advisory read distinct from
feature enablement. Task 003 verified that the public community-profile schema
does not document a `files.security` field. Omission or null therefore means
**not assessed**, not a missing policy. Retain an explicit valid policy URL if
one is supplied, but do not infer absence from this endpoint or add extra APIs
implicitly. A failed advisory lookup must not assert that the policy is missing
or obscure the primary result. Status does not request this enablement advisory.

### Verified read semantics (task 003, 2026-10-26)

The adapter follows the public REST contract conservatively:

| Read | State evidence and limitations |
| --- | --- |
| Repository metadata | Require a nonempty `default_branch`; retain optional permissions without gating status. Resolve `visibility` from its documented value, checking consistency with `private` when disclosed; missing, unrecognized, or contradictory visibility is unknown. Missing `security_and_analysis` does not mean disabled. |
| Legacy protection | A valid 200 protection object establishes enabled. The endpoint documents 404 only as resource not found. A 404 with the observed exact message `Branch not protected` establishes disabled; generic 404s, missing/unrecognized messages, and other errors remain unknown. The message is observed behavior, not a documented response contract. |
| Private reporting | Public repositories use the 200 `enabled` boolean. Private/internal repositories are not applicable based on documented public-only availability. Unknown visibility remains unknown; do not infer not-applicable from an HTTP error. |
| Push protection | Only explicit metadata status `enabled` or `disabled` establishes state. Missing or unrecognized values remain unknown. On non-public or unknown-visibility repositories without established Secret Protection entitlement, an explicit `disabled` is displayed as disabled with an entitlement explanation and is never written. |
| Dependabot alerts | 204 establishes enabled. The endpoint documents 404 as not enabled; recognize disabled only when the 404 includes the explicit observed message `Vulnerability alerts are disabled.`. Generic `Not Found`, missing/unrecognized messages, and other errors remain unknown because endpoint-level access failures can also return 404. Repository metadata access alone is not sufficient proof. |
| Dependabot security updates | Require 200 booleans `enabled` and `paused`. Preserve paused information in the diagnostic; enabled-but-paused still counts as a configured enabled setting, not proof updates are running. A 404 remains unknown. |
| CodeQL default setup | A 200 state of `configured` or `not-configured` establishes enabled or disabled default setup, not the state of advanced setup or completed analysis. Missing/unrecognized values and arbitrary 403/404 responses remain unknown. |
| Attached security configuration | On non-public/unknown repositories, inspect the repository code-security-configuration endpoint. An enforced attachment with an explicit `enabled`/`disabled` value identifies policy control, not the observed setting state. Explicit `not_set` in an enforced configuration is not enforced; an attached/unenforced or explicitly detached configuration is not enforced. A documented 204 (no content) means no configuration is associated with the repository, as on user-owned repositories; like `detached`, it is not enforced and each setting's own inspection applies. Other unexpected statuses remain unknown. Missing, duplicate, inconsistent, transitional, inaccessible, or unrecognized control data is unknown and blocks affected writes. A 403/404 does not establish that no configuration exists. None of these results establishes product entitlement. |
| Rulesets | Inspect every page with `includes_parents=true` and `per_page=100`; only `active` counts, not `disabled` or `evaluate`. Failed/malformed pagination invalidates the aggregate. |

Unknown required checks or incomplete ruleset inspection return status exit 1;
rulesets still do not count as a seventh check. Known disabled checks alone
return 0, and a known unsupported check returns 1. HTTP diagnostics retain the
endpoint, status, and actionable permission/availability/rate-limit context
without echoing arbitrary response bodies or tokens.

These are intentional limitations of the verified API evidence, not permission
to guess disabled states. Tasks 004-005 must not plan writes from ambiguous
404s. Any additional read proposed to establish missing-state evidence needs
its own documented validation before it can affect enablement.

Public sources:

- [Repository metadata, private reporting, and Dependabot settings](https://docs.github.com/en/rest/repos/repos)
- [Dependabot alerts status: 204 enabled, 404 disabled](https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository)
- [Legacy branch protection](https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection)
- [Repository rulesets](https://docs.github.com/en/rest/repos/rules#get-all-repository-rulesets)
- [CodeQL default setup](https://docs.github.com/en/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration)
- [Community-profile metrics](https://docs.github.com/en/rest/metrics/community#get-community-profile-metrics)
- [Public REST schemas](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.yaml)
- [Public-only private vulnerability reporting availability](https://github.com/github/docs/blob/main/data/reusables/gated-features/private-vulnerability-reporting.md)
- [Repository code security configuration](https://docs.github.com/en/rest/code-security/configurations#get-the-code-security-configuration-associated-with-a-repository)
- [Security configuration statuses](https://docs.github.com/en/code-security/reference/security-at-scale/configuration-statuses)
- [Configuration enforcement and unset features](https://docs.github.com/en/code-security/how-tos/secure-at-scale/configure-organization-security/manage-your-coverage/edit-custom-configuration)
- [Secret scanning prerequisites and availability](https://docs.github.com/en/code-security/secret-scanning/introduction-to-secret-scanning/about-secret-scanning)
- [Authentication-related 404s and rate-limit failures](https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api)

### Verified mutation semantics (task 004, 2026-10-28)

The internal mutation adapter follows these endpoint-specific contracts. Task
005 wires them into CLI enablement behind permission preflight, confirmations,
dry-run, and reporting.

| Mutation | Request and accepted response |
| --- | --- |
| Legacy protection | One PUT with the exact typed baseline above, using the escaped actual default branch. Require 200 and a protection object with its URL. Never retry with fallback fields or reconcile existing protection. |
| Private reporting | One PUT with an empty body; require 204. Private repositories are rejected before the request. |
| Push protection | One repository PATCH containing only `security_and_analysis.secret_scanning_push_protection.status = "enabled"`; require 200 and a repository object. Security metadata is optional in the documented response, so omission does not invalidate acceptance; an explicitly contradictory status does. |
| Dependabot alerts | One PUT with an empty body; require 204. |
| Dependabot security updates | One PUT with an empty body; require 204. Already-enabled but paused updates are not implicitly unpaused. |
| CodeQL default setup | One PATCH with `{"state":"configured","query_suite":"default"}`; accept 200 or 202 with a JSON object. `run_id` and `run_url` are optional, including on 202. Preserve a supplied HTTPS run URL without assuming it is an Actions workflow URL or claiming analysis completed. |

Planning snapshots selected inspections without I/O. Only explicit `disabled`
states can produce writes; `enabled` is a no-op, while `unknown` and `unsupported`
retain diagnostic failures. Ambiguous legacy-protection and Dependabot-alert
404s cannot establish a disabled state and therefore cannot produce writes.
Their explicit observed disabled messages described above can produce a
confirmed enablement operation. Adapter payload tests exercise explicit disabled
fixtures; they are not evidence that an ambiguous live response means disabled.

Known-disabled legacy protection also requires complete ruleset inspection;
active rulesets require separate explicit overlap approval. No operation edits
rulesets. Each Dependabot setting retains its own outcome, and a failure or
unknown state does not prevent applying the other known-disabled setting.
Cancellation stops further writes and preserves accepted sub-operation outcomes.
Cancellation during the final write keeps an accepted write applied and still
reports the run as interrupted.

Applied means the request was accepted, not that downstream work completed.
Unexpected success statuses, malformed required responses, HTTP failures, and
transport failures never produce an all-success result. A failed or interrupted
write may already have reached GitHub: no rollback or automatic write retry is
performed. Mutation redirects are refused, including same-origin redirects that
could replay a request or change its method. Diagnostics retain method, endpoint,
status, and safe permission/availability/validation/rate-limit context without
echoing arbitrary response content or credentials.

Public sources verified for this task:

- [Update branch protection](https://docs.github.com/en/rest/branches/branch-protection#update-branch-protection)
- [Enable private vulnerability reporting](https://docs.github.com/en/rest/repos/repos#enable-private-vulnerability-reporting-for-a-repository)
- [Update a repository](https://docs.github.com/en/rest/repos/repos#update-a-repository)
- [Enable vulnerability alerts](https://docs.github.com/en/rest/repos/repos#enable-vulnerability-alerts)
- [Enable Dependabot security updates](https://docs.github.com/en/rest/repos/repos#enable-dependabot-security-updates)
- [Update CodeQL default setup](https://docs.github.com/en/rest/code-scanning/code-scanning#update-a-code-scanning-default-setup-configuration)
- [Public REST schemas](https://github.com/github/rest-api-description/blob/main/descriptions/api.github.com/api.github.com.json)

## Approved intentional corrections

These are not compatibility requirements to reproduce shell accidents:

| Observed shell behavior | Proposed Go behavior |
| --- | --- |
| Most check failures become "not enabled"; metadata failure can default to `main` | Preserve unknown/unsupported/error states; never invent a default branch |
| Private reporting issues two PUT requests for one enablement | One typed mutation, no automatic duplicate write |
| Branch protection retries a failed form-field PUT with raw JSON | One correctly typed JSON PUT, no automatic write retry |
| Dependabot can warn on failed writes yet return success | Track partial/failure results and reflect them in summary and exit status |
| Dependabot dry-run previews both operations even when one is enabled | Plan only missing settings; retain already-enabled sub-operation results |
| Declines and failures share a summary bucket; final exit can be zero after failures | Separate user choices from operational failures |
| Dry-run outcomes are grouped as newly enabled | Explicit planned outcomes with zero mutations |
| Ruleset listing considers only the default response page | Inspect every page before warning or counting |
| Missing values and repeated selections have shell parser quirks | Validate missing values and normalize/deduplicate before confirmation |
| Prompt EOF/non-TTY and status argument combinations are not a clear contract | Use the explicit approved input and argument rules below |

## Decisions required before implementation

All five gates were resolved with explicit maintainer approval in
[task 001](tasks/001-confirm-behavior.md) on 2026-10-23. These decisions govern the
Go port, not the still-shipping shell implementation.

### 1. Exit codes

| Code | Contract |
| --- | --- |
| 0 | Successful inspection/enablement, successful dry-run, or voluntary decline/initial abort; known disabled checks alone do not fail status |
| 1 | Operational or partial failure, unknown required check, unsupported requested check, unavailable required input/EOF, or cancellation (including Ctrl-C) |
| 2 | Invalid invocation, including malformed explicit repository, missing flag value, unknown argument, and rejected status combinations |

An unsupported check returns 1 in both status and enablement, even when its
unavailability is known rather than an API failure. A voluntary decline does not
erase independent failures. A dry-run still returns 1 for failed inspection or
safeguards. Status counts only known enabled checks out of six and returns 1 if
any required check is unknown or unsupported.

Cancellation stops further requests and summarizes operations already accepted;
do not roll back or retry writes. Cancellation before apply performs no writes.
The community-policy lookup remains advisory: report lookup failure as a warning,
do not claim a policy is missing, and do not replace the primary exit result.

### 2. Prompts, EOF, and active rulesets

- Prompt only with terminal input capability. Output styling or forced terminal
  rendering does not establish input capability. Do not consume piped answers
  as an implicit approval mechanism.
- Without prompt capability, ordinary enablement needing confirmation requires
  `--yes`; missing repository input requires an explicit/discoverable target.
  Fail clearly with exit 1 instead of waiting for input. `--yes` does not supply
  a repository or approve the ruleset safeguard.
- Accept `y`/`yes` and `n`/`no` case-insensitively; an empty confirmation means no.
  Re-prompt on other input and on invalid enablement-mode choices. EOF at any
  required prompt is an operational failure, not a voluntary decline.
- Collect all required mode/feature/safeguard confirmations before applying any
  writes. EOF during confirmation therefore cannot leave a partly applied run.
- When missing legacy protection overlaps active rulesets, require separate
  explicit approval even with `--yes`. If that safeguard cannot be answered,
  skip branch protection with an explicit diagnostic and exit 1; other approved,
  independently eligible features may proceed. Do not add a force flag.
  An explicit no is instead a voluntary decline, not a failure.
- EOF at an ordinary confirmation aborts before apply with exit 1. EOF at the
  ruleset safeguard follows the feature-local skip rule above; still collect any
  remaining required confirmations before applying independent operations.
- Dry-run follows the same safeguards. Already-enabled settings need no ordinary
  per-feature approval, and no prompt is needed when there is nothing to approve.

### 3. Status arguments

Status accepts `--repo`/`-r`, `--help`/`-h`, and `--version`/`-v`.
Reject feature selectors and `--yes`/`-y` or `--dry-run`/`-n` with exit 2 before
network access, whether they appear before or after `status`. Do not inherit
enablement-only flags merely because Cobra supports persistent flags.

### 4. Inspection taxonomy and corrections

All corrections in the table above are approved. Render enabled, disabled,
unknown, unsupported, and the approved `not applicable` state distinctly with
actionable diagnostics. Disabled means an endpoint-specific response
establishes that the setting is off; unsupported and not-applicable require
positive availability evidence. Ambiguous 403/404 responses, absent fields,
malformed responses, and transport/auth/rate-limit errors must not become
disabled, unsupported, or not applicable by default. Validate endpoint-specific
mappings against API documentation; that work cannot relax this contract.

Do not construct writes for an unknown or unsupported setting. Failure to inspect
rulesets blocks the branch-protection write, not just its warning. Continue
independent eligible features after feature-local failures, preserving failed
Dependabot sub-operations; stop on cancellation or fatal prerequisites such as
unresolved repository, failed metadata, or failed enablement permission preflight.
Deduplicate normalized feature selections before confirmation and use canonical
order for planning, execution, and reporting.

### 5. Visibility-aware status and enablement (task 009, 2026-11-02)

The maintainer approved these decisions for the Go port:

- Public-only checks use a distinct `not applicable` state on private/internal
  repositories. That state is shown, excluded from status totals, and does not
  fail status. Unknown visibility remains unknown.
- Default enablement omits inapplicable features from private/internal plans.
  An explicit selector reports not applicable without requesting the
  feature-specific endpoint or attempting a write.
- Internal repositories follow private-repository behavior.
- Enablement preflight remains limited to reported admin/maintain permission;
  security-manager role discovery or bypass is out of scope.
- Licensing/unavailable API results remain unknown. An attached security
  configuration controls a feature only when the endpoint response positively
  establishes enforcement and the configuration explicitly sets that feature
  to enabled or disabled. Explicit `not_set` is not enforced. Neither an
  unenforced configuration nor `not_set` establishes license availability.
- On non-public or unknown-visibility repositories, a failed or ambiguous
  configuration lookup blocks all writes, including branch protection.
  Missing or unrecognized settings in an otherwise known enforced
  configuration block the affected feature's write. An explicit detached
  status or attached/unenforced configuration permits otherwise eligible
  writes. Already-enabled settings remain reported as such.
- Secret-scanning enablement changes push protection only, matching the Bash
  extension; it never changes base secret scanning. For a private/internal or
  unknown-visibility repository, a disabled push-protection setting is
  writable only when base secret scanning is already enabled. A disabled or
  absent setting alone is not entitlement evidence.
- Policy-managed settings are reported as managed and direct users to the
  appropriate organization/enterprise administrator. They are never changed
  through repository-level mutations. Public-repository behavior and totals
  remain unchanged.

These are maintainer-approved product decisions, not claims that a license can
be determined from repository metadata. The REST configuration schema documents
attachment status, enforcement, and individual settings; it does not make
ambiguous API errors authoritative. Existing API limitations therefore remain
visible as unknown rather than being presented as unavailable.

### 6. Support baseline and cutover

| Concern | Approved initial policy |
| --- | --- |
| Source-build minimum | Go 1.26.7; task 002 validates the minimum and current Go 1.27.1 in CI |
| Dependency candidates | `cli/go-gh/v2` v2.17.0 and Cobra v1.10.2; task 002 verifies compilation and pins exact dependencies |
| GitHub CLI | `gh` 2.101.0 minimum supported/tested baseline; older versions are not asserted broken but need install/auth/upgrade evidence before lowering the floor |
| Host | github.com supported initially; retain host-aware routing and offline GHES fixtures, without promising GHES feature support |
| OS/CPU | Linux, macOS, Windows, each on amd64 and arm64 |
| Development version | A non-release value such as `dev`, never the shell's hard-coded `1.0.0` |
| Migration release | Target v2.0.0, preceded by a separately approved v2.0.0-rc.N candidate |

The version floor is based on the verified dependency requirements below, not
an assumption that the locally installed Go is the minimum. Users installing
precompiled binaries do not need Go. Exact pins, toolchain setup, and action
revisions belong to implementation tasks, not task 001.

Keep the Bash entry point and current installation path unchanged through tasks
002-005. Task 006 must compile all six targets and record launch, isolated fresh
installation, and shell-to-binary upgrade evidence before claiming support.
Unavailable runtime coverage blocks release unless the maintainer explicitly
approves reducing the matrix. Require all acceptance gates and usable rollback
instructions before cutover. Publishing any candidate/stable tag or release and
retiring Bash each require separate explicit maintainer approval; this policy is
not authorization to perform them. Live mutation tests still require a separately
approved disposable repository.

### Verification evidence

Checked on 2026-10-23 using read-only public upstream GitHub API requests and local
version commands:

- [`go-gh` v2.17.0 go.mod](https://github.com/cli/go-gh/blob/v2.17.0/go.mod)
  declares Go 1.26.7.
- [Cobra v1.10.2 go.mod](https://github.com/spf13/cobra/blob/v1.10.2/go.mod)
  declares Go 1.15; it does not raise the selected floor.
- [`repository.Current` and `Parse`](https://github.com/cli/go-gh/blob/v2.17.0/pkg/repository/repository.go)
  support `GH_REPO`, configured hosts, and git remotes. The library parser accepts
  more forms than this CLI contract: validate explicit/prompted `owner/repo`
  before calling it; preserve host-aware library discovery for `GH_REPO`/remotes.
- [`api.NewRESTClient`, `RequestWithContext`, and `DoWithContext`](https://github.com/cli/go-gh/blob/v2.17.0/pkg/api/rest_client.go)
  provide host-aware authenticated requests and cancellation. The preferred
  `prompter`, `term`, and `tableprinter` packages exist; their concrete integration
  and input-capability behavior still require implementation validation.
- [`gh-extension-precompile` v2.2.0](https://github.com/cli/gh-extension-precompile/tree/v2.2.0)
  documents `go_version_file`, `go_build_options` for a nested command, prerelease
  tags, and platform asset naming. Task 006 still must verify exact artifacts
  and installation/upgrade behavior.
- Local `go version`: `go1.27.1 darwin/arm64`; local `gh --version`: `2.101.0`.
  These checks are not compilation, cross-platform, or minimum-version test
  evidence. No dependencies were installed and no live security settings changed.

## Port acceptance gates

- Every alias, flag, mode, selection order, and accepted/rejected combination has
  a command test tied to this specification.
- All six checks and five feature groups have enabled, disabled, error, and
  availability coverage, including Dependabot partial failure and active rulesets.
- HTTP tests assert exact request paths, methods, typed JSON, and pagination.
  Already-enabled settings receive no unnecessary writes.
- Dry-run and status pass tests whose transport rejects all mutating requests.
- Tests cover explicit/discovered/prompted targets, public/private/internal and
  unknown visibility,
  permissions, non-default branch names containing `/`, auth/host errors,
  EOF/non-TTY, cancellation, and approved exit-code mapping.
- Ordinary tests are offline and credential-free. Live repository mutations
  require explicit approval and cannot be the sole evidence of correctness.
- Build, tests, vet, platform artifacts, and install/upgrade smoke checks pass
  before the shell is retired. Document intentional behavior changes for users.

### Behavior-to-test checklist and ownership

These are planned tests, not passing test claims. Primary owners must record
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
