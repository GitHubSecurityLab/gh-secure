# Go extension architecture

Behavior is governed by the [specification](../spec.md).

## Goals and constraints

- Ship a compiled `gh-secure` extension invoked as `gh secure`.
- Use small, testable Go packages rather than translating shell globals into Go.
- Share GitHub CLI authentication, repository selection, API, and terminal
  conventions without importing its command application wholesale.
- Make inspection, confirmation, mutation, and reporting separate operations.
- Preserve explicit safety checks and report failures without false success.

## Layout

```text
cmd/gh-secure/main.go       process entry point, signal handling and exit code
internal/cmd/               Cobra commands and wiring: root.go (root/enable and status
                            commands, shared target), enable.go, status.go,
                            provenance.go, metadata.go, auth.go
internal/repository/        explicit/current/prompted target resolution and metadata
internal/github/            authenticated REST adapter, DTOs, endpoint error mapping,
                            default-branch workflow retrieval
internal/security/          feature registry, inspection, feature planning/apply/results
internal/ui/                terminal streams, confirmations, human-readable rendering
internal/provenance/        workflow publisher/attestation detection, fix guidance,
                            consented Copilot patch suggestions (testdata/ holds
                            workflow fixtures)
docs/                       specification, architecture decisions, task records, release guide
```

Keep tests beside the packages they exercise, with package-local `testdata` for
fixtures. There is no shared top-level `testdata/` directory. Do not introduce a public `pkg/` API, plugin
framework, generic dependency container, or one package per trivial type.

## Dependency policy

| Concern | Preferred building block |
| --- | --- |
| Commands and flags | `github.com/spf13/cobra`, also used by `cli/cli` |
| Repository and host selection | `github.com/cli/go-gh/v2/pkg/repository` |
| Authenticated REST and host routing | `github.com/cli/go-gh/v2/pkg/api`, with `pkg/auth` only where needed |
| Terminal and table conventions | `github.com/cli/go-gh/v2/pkg/term` and `pkg/tableprinter` where appropriate |
| Confirmation prompts | Evaluate `github.com/cli/go-gh/v2/pkg/prompter` behind the UI boundary |
| HTTP fixtures | `net/http/httptest`; evaluate `github.com/cli/go-gh/v2/pkg/api` test facilities before adding another library |
| Release binaries | `cli/gh-extension-precompile`, configured for `./cmd/gh-secure` |

Use the standard library for contexts, JSON, errors, HTTP test servers, and simple
formatting. Check actual exported APIs and compatible versions during
implementation. Shared origin alone is not justification for a new dependency.
Avoid `github.com/cli/cli/v2/internal/...` (not importable here), and require a
documented design decision before importing other `cli/cli/v2` application packages. Do not implement a
separate token store or login flow. Direct REST calls are preferred over
subprocesses running `gh api` and parsing its output.

## Responsibilities and dependency direction

`main -> cmd -> security -> feature implementations -> GitHub adapter`

The command layer also wires repository resolution and UI implementations.
Define small interfaces at their consumers, extracting them when real tests or
implementations need them. Core feature logic must not depend on Cobra, terminal
globals, or process exit calls.

- **Repository:** carries host, owner, name, default branch, visibility, and known
  permission information. Resolve once per command; do not default a failed
  metadata lookup to branch `main`. Missing or unrecognized visibility remains
  unknown rather than defaulting to public. On non-public or unknown-visibility
  repositories, uncertain security-configuration control blocks writes without
  obscuring independently observed setting states.
- **GitHub adapter:** owns request paths, typed payloads, pagination, host-specific
  URLs, and response/error decoding. Encode branch names correctly as path
  parameters. Never treat every HTTP error as "disabled."
- **Feature implementations:** inspect current state and describe/apply missing
  operations. Keep the five canonical names and aliases in one ordered registry.
  Feature plans live in `internal/security`, depend on a narrow `Writer`
  interface, and snapshot inspections without I/O. Only known-disabled settings
  may invoke the writer; unknown/unsupported states remain failures. Keep simple
  feature mappings together instead of creating trivial per-feature packages.
- **Orchestrator:** selects and deduplicates features, obtains confirmations,
  prevents writes in dry-run, applies operations sequentially, and aggregates
  results. It preserves sub-operation results for Dependabot.
- **UI:** owns explanatory text, prompts, status output, summaries, and next-step
  links. Inject input/output/error streams and prompt capability.

## State and execution model

Use typed states, not shell return codes or booleans alone:

- Inspection: enabled, disabled, unknown, unsupported, or not applicable, with
  diagnostic context. Not-applicable checks are excluded from totals and do not
  fail status. Enforced configuration control is an annotation on the observed
  state, not evidence inferred from an HTTP error.
- Execution: already enabled, planned (dry-run), enabled, declined/skipped,
  failed, or partially enabled.

Carry individual check/operation results so that a feature group cannot hide a
failed sub-operation. An active ruleset is advisory metadata, not proof that the
default branch satisfies the legacy protection baseline.

Enablement flow:

1. Parse and validate input without network calls.
2. Resolve target and authenticated client; inspect repository metadata and
   permission eligibility.
3. Inspect selected features and construct operations for missing settings.
4. Collect mode/feature confirmations, including the explicit ruleset safeguard.
5. For dry-run, render planned operations without executing any mutations.
6. Otherwise apply approved operations in canonical order; preserve independent
   failures for the summary. Stop on cancellation or a fatal prerequisite failure.
7. Render actual outcomes and map them to the approved exit-code contract.

`status` performs inspection only and does not require the enablement permission
preflight. Thread `context.Context` through network operations; connect interrupt
handling at the entry point. Do not automatically retry writes, roll back settings,
or report asynchronous CodeQL configuration as a completed successful analysis.
Avoid persistent response caching of security settings.

A workflow-first configuration check is added to normal unselected
enablement, dry-run, and status, reported separately from the settings registry.
`internal/github/workflows.go` resolves default-branch source to an immutable
commit and `internal/provenance/configuration.go` discovers publication and
attestation configuration without run or registry requests. Source retrieval stops
at the first recognized provenance configuration; this intentionally does not establish
complete publisher coverage or validate best practices. Without configuration
the verdict is "not set up"; actions and reusable workflows from other
repositories are listed as steps that might also publish. Configuration never
establishes actual artifact provenance. Explicit feature selectors remain settings-only.
SBOM-specific actions are not publishers and do not establish provenance
configuration. The unified attestation action is recognized only in its default
provenance mode, not SBOM or custom-predicate mode. Discovery continues past
SBOM-only workflow files.
The explicit `provenance` command performs the same configuration check.
There is no deeper artifact-inspection path: run enumeration, registry
resolution, attestation retrieval and cryptographic verification are outside
the product's enablement scope. Verification belongs to `gh attestation verify`.
Publisher recognition is the ordered `detectors` registry in `detectors.go`:
each artifact kind lists the actions and run-step commands that publish it,
and run scripts are split into simple commands and unwrapped (`sudo`, `npx`,
`bundle exec`, `python -m`, ...) before matching.

Repository visibility is explicit. Private/internal repositories
do not request public-only private vulnerability reporting; default enablement
omits it, while an explicit selector yields not applicable. Secret-scanning
enablement changes push protection only, as in the Bash extension; it never
enables base secret scanning. Private/internal push-protection writes fail
closed unless existing metadata shows base scanning is enabled. The repository
code-security-configuration endpoint may identify an enforced feature setting.
An inaccessible or ambiguous configuration relationship blocks every write;
an unknown setting in an otherwise known enforced configuration blocks the
affected write. Known enabled settings remain visible. Repository-level
enablement still admits only reported admin/maintain
permissions; security-manager role discovery is deferred.

Keep extension points concrete rather than introducing an ecosystem plugin
framework. To add an ecosystem, add a detector to `detectors.go`, with its
conventional build-output subject, and its remedy in `guidance.go`. Add configuration recognition in
`configuration.go` only when there is a known explicit attestation setting.
Each addition needs fixtures for publishing configuration, explicit attestation
and dynamic/unsupported inputs, without executing build scripts or resolving
existing artifacts. Dependabot's
ecosystems with registries of record are a coverage roadmap, not a claim that
dependency-update support implies provenance support.

`CheckWorkflowSources` owns repository-wide configuration precedence and deterministic
finding order. Findings carry the step name, line and publishing command so
readers can locate them; `RemedyFor` in `guidance.go` turns a missing finding
into a job-scoped fix snippet. `internal/ui/provenance.go` renders the
set-up or not-set-up report, collapsing unrecognized run steps unless
`--details` is set, and offering `provenance assist` only in github.com jobs
whose source `AssistableJobs` says assist would accept.
Workflows decode once through `decodeWorkflow` so YAML alias limits apply to the
whole document. Command handlers retrieve sources, render results and dispatch
explicitly consented enablement assistance only when no configuration exists.
Failures already explained in the report are wrapped so `Execute` exits 1
without repeating them as an error diagnostic.
`AssistanceTarget` selects one static OCI publisher or one file-publishing run
step whose kind is in `assistFileKinds`. For OCI, `publisherSubject` extracts the image
name; it does not resolve a tag or fetch a digest: the proposed step uses the
publishing step's future `outputs.digest` expression. For files, the step
attests the literal files the command uploads, or the detector's conventional
subject marked as guessed.
`DraftAttestations` in `draft.go` runs the same `suggest` core over every
assistable job of the scanned sources, chaining edits within a file and
collecting failures. When the user accepts the command's offer,
`github.Client.ProposeWorkflowChange` (`internal/github/pulls.go`) commits the
drafts through the Git data API as one commit on a new branch and opens a
pull request; it sends each request once and never retries.
Copilot is optional and receives text with no tools in an empty scratch
directory with isolated Copilot state. Explicit settings disable hooks and IDE
auto-connect; ambient executable configuration is not inherited. Authentication
may require an explicit token because saved login state is not copied.
A constrained validator permits only an additive pinned attestation step
directly after the publisher, carrying the publisher's `if:` condition, and
scoped permissions. `patch.go` prints the result as a minimal unified diff; it
is not applied. User checkout, remote, source SHA and concurrent changes are checked
outside the model boundary.

## Test and release strategy

- Table-driven unit tests: aliases, validation, ordering, states, result aggregation.
- HTTP adapter tests: methods, paths, typed bodies, headers, pagination, malformed
  responses, permissions, rate limits, and unavailable settings.
- Command tests: injected streams, fake repository/client/prompter, both prompt
  modes, EOF, non-TTY behavior, `--yes`, help/version, and status.
- Dry-run tests: a transport that rejects every mutating request, not merely
  assertions that output contains "dry run."
- No normal test may require a token, a real repository, or GitHub connectivity.
  Remote-discovery tests may construct an isolated temporary git repository.
  Any live mutation smoke test requires a separately approved disposable target.
- CI runs the Makefile targets: build, offline tests, and vet on Linux, macOS,
  and Windows; the race detector on Linux; lint (including actionlint) and
  govulncheck on the current Go release. Validate release asset names and a
  `gh extension install`/upgrade path before retiring the shell entry point.

Pin dependencies and release actions at implementation time. Do not create a
release, tag, or change the default installation path as part of scaffolding.
