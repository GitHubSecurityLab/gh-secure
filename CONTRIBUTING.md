# Contributing to gh-secure

Thank you for your interest in contributing to this project! We welcome contributions of all kinds: bug reports, feature requests, documentation improvements, and code changes.

## Getting Started

1. Fork the repository and clone your fork locally.
2. Ensure you have the [GitHub CLI](https://cli.github.com) (`gh`) installed and authenticated.
3. The shipping extension is the root Bash script (`gh-secure`), which requires
   no build step. The Go port has a separate development build described below.

### Go port

Before working on the Go port, read the [development guide](./docs/README.md),
[specification](./docs/spec.md), and [architecture](./docs/architecture/README.md).
Implementation prompts and their dependencies are tracked in
[docs/tasks](./docs/tasks/README.md). Start with a ready task, resolve its decision
gates, and record validation evidence before marking it complete. The Bash script
remains the shipping extension until the port's acceptance and cutover gates pass.

#### Toolchain and dependencies

- Go 1.26.7 minimum; CI tests Go 1.26.7 and 1.27.4, and runs vulnerability
  scanning and release builds with Go 1.27.4.
- `github.com/cli/go-gh/v2` v2.17.0 for shared GitHub CLI conventions.
- `github.com/spf13/cobra` v1.10.2 for command parsing.
- `gh` 2.101.0 is the initial supported/tested runtime baseline. Go unit tests and
  help/version do not require `gh`, authentication, a git remote, or a real repo.

The module path is `github.com/GitHubSecurityLab/gh-secure`, matching the intended
extension distribution repository, even when developing in a fork.

#### Build and validate

Run from the repository root:

```bash
make           # Show all available targets
make deps      # Download application dependencies
make hooks     # Install the tracked pre-push gate in this clone
make check     # Module consistency, Go/workflow/Bash/hook lint, build, offline tests
```

`make build` always specifies `-o bin/gh-secure`: bare `go build ./cmd/gh-secure` would overwrite
the still-shipping root Bash script. Build output is ignored by git. Do not
install the development binary over the shipping extension.

`make lint` automatically installs golangci-lint v2.14.0 and actionlint v1.7.12
into `bin/tools` on first use (`make tools` installs every pinned tool, including
govulncheck v1.9.0); no global installation or application dependency change is
needed. The first installation needs network access and a Go toolchain new
enough to build the tools (CI uses Go 1.27.4). Subsequent runs reuse
the pinned binaries. Versions are defined in the Makefile and shared by local
development and CI; Dependabot does not update them.
Override `GO` if needed, for example `make test GO=/path/to/go`.

The explicit linter set in [.golangci.yml](./.golangci.yml) checks errors,
HTTP response cleanup, context usage, suspicious constructs, redundant
conversions, spelling, unused code, and Go vet/staticcheck diagnostics, including
tests. Standard exclusions cover errors documented as safe to ignore
(such as writes to in-memory buffers). One narrowly scoped errorlint exception
preserves discovery failures as diagnostic context while wrapping the prompt
failure; optional staticcheck quick-fix suggestions are disabled. Do not add
blanket package or test exclusions to silence findings. Go formatting and import organization are
checked too. `make fmt` applies those formatting changes; `make fmt-check`
checks them without editing. `make lint` also checks the shipping script with
`bash -n`; this is syntax validation, not ShellCheck or a live execution.
`make lint-workflows` (part of `make lint`) checks `.github/workflows` with
actionlint. Its optional ShellCheck integration is disabled so local and CI
results do not depend on what is installed on `PATH`.

Use `make test`, `make test-race` (requires CGO), and `make vet` for focused
validation. `make vulncheck` runs govulncheck against reachable code; it needs
network access for the vulnerability database, so it is not part of
`make check`. Standard-library findings depend on the Go toolchain running the
scan, so run it with the current Go release. `make clean` removes only the
development binary, retaining cached tools and leaving the shipping script
untouched.

CI ([.github/workflows/go-test.yml](./.github/workflows/go-test.yml), "Go Tests") runs its checks
through Makefile targets, so `make check` plus `make test-race`, `make vet`, and `make vulncheck`
reproduce it locally:

- `test`: `make deps`, `mod-check`, `build`, `test-offline`, `test-hooks`, and `vet` on Linux,
  macOS, and Windows with Go 1.27.4, and on Linux with Go 1.26.7. Linux jobs
  also run `make test-race`. Windows installs GNU Make 4.4.1 with Chocolatey
  and runs recipes in Git Bash. [.gitattributes](./.gitattributes) keeps LF
  line endings on every platform; CRLF checkouts break `make mod-check`.
- `lint`: `make lint` on Go 1.27.4.
- `vulncheck`: `make vulncheck` on Go 1.27.4.

Workflows run on pull requests (any base branch, so stacked pull requests are
checked), on pushes to `main`, and on manual dispatch. A newer
push cancels an in-progress pull-request run. Actions are pinned to full
commit SHAs and the workflow token is read-only. Dependabot
([.github/dependabot.yml](./.github/dependabot.yml)) proposes weekly action and
Go module updates after a seven-day cooldown.

#### Pre-push gate and pre-PR review

The tracked hooks are a contributor-only local convenience; end users do not
need them, and they are excluded from release archives. Run `make hooks`
once per contributor clone. It sets repository-local `core.hooksPath` to
`.githooks` (shared by linked worktrees) and refuses to replace a different
configured hooks directory (including an explicitly empty value) or hide any
existing executable default hook. Sample hooks are ignored. Integrate
`.githooks/pre-push` into an existing hook manager manually in that case.
Git does not activate tracked hooks automatically when cloning.

Every code push runs `make check`, including the pinned Go and workflow linters,
Bash/hook syntax checks, module consistency, build, offline Go tests, and hook
regression tests. Git's repository-local environment is cleared before running
checks so temporary test repositories stay isolated. A failed check blocks the
push; the hook never formats, stages, or commits files.
The checkout must be clean, including untracked files, and each
pushed non-deletion ref must resolve to checked-out HEAD so the checked source
matches the pushed code. Annotated tags pointing to HEAD are supported. Push
other commits separately after checking them out. Deletion-only pushes skip
checks. Ignored build output is allowed.
Use `make test-hooks` to exercise installation, clean/dirty checkouts, failed
checks, deletion-only pushes, and multi-ref pushes using only a temporary local
remote, without network access.

Before opening a PR, review the full diff using the checklist in
[Copilot instructions](./.github/copilot-instructions.md). Run `make test-race`
as well for changes involving concurrency, cancellation, shared state, or HTTP
lifecycle. Do not bypass the hook to hide a failure.

Local hooks are a convenience, not a security boundary: they can be bypassed
or absent in another clone. CI repeats validation; maintainers should require
the Go Tests workflow's checks in branch protection/rulesets for `main`.
Dependency vulnerability scanning is provided separately by `make vulncheck`
and CI, not this hook. Secret push protection is a recommended additional layer.
The first tool installation and uncached dependencies still need network access.

After downloading dependencies, tests can also run with module-network access
disabled:

```bash
make test-offline
```

Use an already installed compatible toolchain for this offline command; Go's
automatic toolchain download/verification itself needs network/checksum access.
CI installs the toolchain first and sets `GOTOOLCHAIN=local` to prevent a silent
upgrade from masking minimum-version incompatibility.

#### Development executable

```bash
./bin/gh-secure --help
./bin/gh-secure --version
./bin/gh-secure status --help
./bin/gh-secure status --repo owner/repo
go build -mod=readonly -ldflags "-X main.version=dev-local" -o bin/gh-secure ./cmd/gh-secure
```

An ordinary build prints `gh-secure dev`; linker injection supplies the version
for candidate/release builds. A version string is not authorization to publish.
Read-only status is implemented. It resolves explicit, `GH_REPO`/remote, or
interactively prompted targets and inspects six checks using GitHub CLI
authentication. It reports `public`, `private`, or `internal`; private
vulnerability reporting is not applicable on private/internal repositories and
is excluded from totals. Unknown visibility is never assumed public. Status
does not require the enablement admin/maintain preflight and never sends write
requests. Help/version still need no credentials or discovery.

Status returns 0 for known enabled/disabled and not-applicable checks, 1 for
unknown/unsupported checks or incomplete inspection, and 2 for invalid
invocations. The observed explicit 404 messages `Branch not protected` and
`Vulnerability alerts are disabled.` establish disabled legacy protection and
Dependabot alerts respectively. Ambiguous 403/404s remain unknown rather than
being presented as disabled; see the
[verified read semantics](./docs/spec.md#verified-read-semantics-task-003-2026-10-26).
Not-applicable checks appear individually but are excluded from totals. Public
summary example: `Summary (6 checks): 1 enabled, 4 disabled, 1 unknown, 0 unsupported`.
The final incomplete-inspection diagnostic names unresolved checks or rulesets;
interrupted runs show a partial summary rather than counting uninspected checks
as unknown.
Active rulesets are annotations, not proof of legacy protection or a seventh
enabled check. Paused Dependabot updates are called out explicitly.

Enablement inspects, plans, confirms, and applies selected changes. `--dry-run`
performs inspection/planning without writes; `--yes` skips ordinary confirmation
but never the active-ruleset safeguard. Plans only apply known-disabled
settings, preserve independent Dependabot outcomes, and retain optional CodeQL
run links without claiming analysis has completed. Unknown/unsupported
inspections cannot become writes, and mutation redirects and automatic retries
are not allowed. See the
[verified mutation semantics](./docs/spec.md#verified-mutation-semantics-task-004-2026-10-28).
Private/internal defaults omit public-only vulnerability reporting; explicit
selection reports not applicable. Secret Protection entitlement is not inferred
from disabled metadata or ambiguous API errors. Secret scanning enablement
changes push protection only, never base secret scanning. Positively retrieved
enforced security configurations are reported as policy-managed; they are not
changed through repository-level mutations. On non-public or unknown-visibility
repositories, an ambiguous security-configuration lookup blocks writes; an
unknown per-feature policy blocks that feature's write. See
[task 009](./docs/tasks/009-visibility-aware-ux.md).
Status rejects feature selectors and enablement-only flags on either side of
`status`.

The command package accepts injected streams and execution handlers; normal
tests use fake credentials, local HTTP fixtures, and an isolated local git
fixture for remote discovery. They require no real repository or GitHub
connectivity. Add tests beside the affected package; never use a live mutation
as an ordinary test.

#### Release preparation

The root Bash script remains the shipping extension. Task 006's release workflow
builds draft releases only when a `v*` tag is pushed; creating a tag or publishing
a candidate/stable release still requires explicit maintainer approval. Do not
retire the Bash script or run live mutation smoke tests without their separate
approvals. See the [release and rollback guide](./docs/release.md) for the
supported runtime baseline, build matrix, migration behavior, and recovery
commands.

#### Provenance development

The workflow-source check and opt-in local enablement assistance are documented in
[task 008](./docs/tasks/008-artifact-provenance.md) and the
[specification](./docs/spec.md#task-008-workflow-attestation-enablement).
Static default-branch configuration analysis lives in
`internal/provenance/configuration.go` and `internal/github/workflows.go`.
It must not query run history or report artifact-level verification.
Publisher recognition lives in `internal/provenance/workflow.go`; optional
source-only OCI patch assistance lives in `assist.go` and `subject.go`.
Do not add artifact/registry resolution, run-history inspection, attestation
retrieval or cryptographic verification. Verification belongs to
`gh attestation verify`, not this enablement plugin.

Normal tests use local GitHub transports and fake Copilot responses. Do not use
your Copilot allowance, query a real target repository, or trigger publishing
as an ordinary test. Generated assistance must remain a reviewed, unapplied
suggestion and cannot claim to repair historical artifacts. No existing
artifact or published digest is required to suggest attestation enablement.

## Making Changes

1. Create a new branch for your changes from up-to-date `main`.
2. Make your changes and run the relevant offline tests. Use the Go validation
   commands above for Go changes.
3. For shipping Bash changes, preserve both `--yes` and interactive
   (step-by-step) modes; prefer offline fixtures or dry-run checks.
4. Live mutation smoke tests require separate explicit approval of a disposable
   target. Never run enablement against a real repository merely to test a change.
5. Commit your changes with clear, descriptive commit messages.
6. Push to your fork and open a Pull Request against `main`.

## Coding Conventions

- Follow [Google Shell Style Guide](https://google.github.io/styleguide/shellguide.html) conventions.
- Format Go with `gofmt`; keep core logic independent of Cobra and process exits.
- Use meaningful variable names and add comments for non-obvious logic.
- Keep functions focused and well-named.
- Test edge cases (missing permissions, private repos, already-enabled features).

## Reporting Bugs

**Please do NOT open a public GitHub issue for security vulnerabilities.** Instead, please follow the instructions in [SECURITY.md](./SECURITY.md).

For all other bugs, please open an issue on GitHub with:
- A clear description of the problem.
- Steps to reproduce the issue.
- Expected vs. actual behavior.
- Environment details (OS, `gh` version, shell).

## Suggesting Features

Open an issue describing:
- The use case or problem you'd like to solve.
- Your proposed approach (if you have one).
- Any alternatives you've considered.

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](./CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.
