# Release and rollback

## Current status

The root `gh-secure` Bash script and the existing installation path remain the
shipping extension. The precompile workflow is configured to create a **draft**
release after a `v*` tag is pushed. No candidate or stable tag/release has been
created by this task. A maintainer must separately approve creating a candidate
tag/release, publishing a release, and retiring the Bash entry point. Live
mutation smoke tests also require separate approval and an approved disposable
repository.

Release safeguards:

- A repository ruleset restricts who can create `v*` tags.
- The workflow job runs in the `release` deployment environment, so a run
  starts only after a GitHub Security Lab organization member approves it.
- The workflow token has no default permissions. The release job alone receives
  `contents: write` (draft release), `id-token: write`, and
  `attestations: write` (build provenance attestations); checkout does not
  persist credentials.
- Releases for the same tag are serialized and not canceled mid-run.

The workflow pins `actions/checkout` v7.0.1 to commit
`3d3c42e5aac5ba805825da76410c181273ba90b1` and `cli/gh-extension-precompile`
v2.2.0 to commit `76961aa3bd1123d0a6fd42d0a41aca0696937c39`, uses Go 1.27.4,
generates artifact attestations, and builds only these six precompiled
targets:

| OS | CPU |
| --- | --- |
| Linux | amd64, arm64 |
| macOS | amd64, arm64 |
| Windows | amd64, arm64 |

Users installing precompiled releases do not need Go. The source-build minimum
is Go 1.26.7. The supported GitHub CLI baseline is `gh` 2.101.0; initial host
support is github.com. GHES routing is retained, but GHES feature support is not
promised.

## Release runbook

The release workflow is a build-and-stage step, not authorization to publish or
cut over. Follow this sequence for each release:

1. **Pass the gates.** Start from an up-to-date `main` commit with a clean
   checkout. Run `make check`, `make test-race`, `make vet`, and `make vulncheck`;
   confirm the approved OS/CPU matrix and the task 006 install, upgrade, and
   rollback evidence. Confirm the release workflow's pinned Go toolchain
   (currently 1.27.4) has a clean `make vulncheck` result before tagging.
2. **Choose and record the version.** Candidate tags use
   `v2.0.0-rc.N` (increment `N` for each candidate); the planned first stable Go
   release is `v2.0.0`, as recorded in the specification. The tag is injected
   into each executable's `--version` output. Do not reuse or move a tag.
3. **Build and verify.** The tag workflow runs the pinned
   `cli/gh-extension-precompile` action and `scripts/build-release.sh`; the
   latter produces six CGO-disabled binaries under `dist/` named
   `gh-secure_{tag}_{os}-{arch}` (Windows adds `.exe`). Before publishing,
   confirm that the draft contains all six expected binary assets (separate
   from GitHub-generated source archives) and launch each target binary to
   confirm its version. A local build can check
   naming and the native executable without creating a tag or release; it does
   not replace cross-platform runtime or uploaded-asset verification.
4. **Approve the run, then publish only with approval.** Pushing a `v*` tag
   (permitted by the tag ruleset) queues the release workflow, which waits for a
   Security Lab organization member to approve the `release` environment. The
   approved run creates a draft release with attestations for each binary.
   Verify the attestations (below), then a maintainer must review the draft
   assets and explicitly approve publishing that release. Re-running a tag workflow can replace existing assets, so do
   not rerun it against an existing release without explicit approval.
5. **Cut over separately.** Publishing the approved stable `v2.0.0` release
   makes the compiled extension available to `gh extension install` and
   `upgrade`, changing the installed implementation from Bash to Go. Do this
   only after all release and isolated migration/rollback checks pass. Keep the
   root Bash script and its rollback commit available; retiring the script is a
   separate maintainer decision and approval, not an automatic consequence of
   publishing a release.

The tracked `.githooks` scripts and `make hooks` target are contributor-only
local development checks. They are not required by users and are not included
in release archives or the six binary release assets; `.githooks/**` is marked
`export-ignore` in `.gitattributes`, and the release build script emits only
the Go executables. CI may still test the contributor hook behavior.

## Build and verification

From the repository root:

```bash
make deps
make check
make test-race
make vet
make vulncheck
```

`make vulncheck` needs access to the vulnerability database and scans using the
selected Go toolchain, so run it with the release toolchain:
`GOTOOLCHAIN=go1.27.4 make vulncheck`.

The release workflow builds tag-versioned binaries into `dist/` with CGO
disabled. To reproduce the artifact build locally without creating a release:

```bash
GOTOOLCHAIN=go1.27.4 ./scripts/build-release.sh v2.0.0-rc.1
./dist/gh-secure_v2.0.0-rc.1_darwin-arm64 --version
```

Task 006 built the six named artifacts with Go 1.27.3 on macOS arm64; the native
Darwin arm64 executable reports `gh-secure v2.0.0-rc.1`. This is not
cross-platform runtime, release-upload, or install/upgrade evidence. Release
acceptance still requires launch verification on the remaining five target
OS/CPU combinations and fresh-install and shell-to-binary upgrade checks using
an isolated `gh` configuration and an approved candidate release. Do not use a
maintainer's normal extension installation for these checks.

Release binaries carry build provenance attestations. After downloading an
asset from the draft or published release, verify it was built by this
repository's release workflow:

```bash
gh release download v2.0.0-rc.1 -R GitHubSecurityLab/gh-secure \
  -p 'gh-secure_v2.0.0-rc.1_linux-amd64'
gh attestation verify gh-secure_v2.0.0-rc.1_linux-amd64 \
  -R GitHubSecurityLab/gh-secure \
  --signer-workflow GitHubSecurityLab/gh-secure/.github/workflows/release.yml
```

The precompile action uploads with `--clobber` when a release for the tag
already exists. Re-running the workflow against an existing release can replace
its assets; do so only with explicit maintainer approval.

## Cutover milestones

The Go port replaces the Bash extension only after these milestones, in order.
Each later step needs its own explicit maintainer approval:

1. **Port acceptance.** Every gate in the
   [specification's port acceptance gates](./spec.md#port-acceptance-gates) has
   recorded offline evidence, CI ("Go Tests") is green on `main`, and the review
   of the Go port pull request is complete.
2. **Release pipeline.** This runbook, the `release` environment, the `v*` tag
   ruleset, and attestation verification are agreed and documented.
3. **Candidate release.** Tag `v2.0.0-rc.N`, approve the release run, verify the
   six binaries and their attestations, and publish the candidate as a
   pre-release.
4. **Candidate verification.** Launch every target binary, then test fresh
   install, shell-to-binary upgrade, and rollback with an isolated `gh`
   configuration. Run any live smoke test only against an approved disposable
   repository.
5. **Stable release and cutover.** Publish `v2.0.0`, which switches
   `gh extension install`/`upgrade` to the Go binary, with the rollback steps
   below ready.
6. **Bash retirement.** Remove the root Bash script in a later, separately
   approved change once the Go release has proven stable.

## Migration and behavior

When a candidate or stable binary release has been approved and published, a
fresh installation uses the standard command:

```bash
gh extension install GitHubSecurityLab/gh-secure --pin v2.0.0-rc.1
```

For an existing shell installation, the intended upgrade command is:

```bash
gh extension upgrade gh-secure
```

The shell-to-binary upgrade path is not yet verified; do not treat these
commands as tested until the approved isolated candidate smoke check has passed.

The Go implementation intentionally differs from shell behavior in several
safety-critical cases:

- Ambiguous API failures remain unknown/errors instead of being reported as
  disabled, and a failed metadata lookup never invents a default branch.
- Enablement requires the repository permission preflight. `--yes` does not
  bypass the active-ruleset safeguard.
- Dry-run does not send writes; failed writes are not retried, and existing
  rulesets are not changed.
- Dependabot sub-operation failures remain visible rather than being hidden by
  a successful sibling operation.

## Rollback

The original shell implementation is preserved at commit
`a04d1c144f5d1b63a8aa5cd7946e8ceafa709a2a`. To replace a Go binary installation
with that script version:

```bash
gh extension install GitHubSecurityLab/gh-secure \
  --force \
  --pin a04d1c144f5d1b63a8aa5cd7946e8ceafa709a2a
```

This rollback command has not yet been exercised against a candidate
installation. If the CLI refuses to replace the installed binary, remove only
the `gh-secure` extension and reinstall the pinned shell commit:

```bash
gh extension remove gh-secure
gh extension install GitHubSecurityLab/gh-secure \
  --pin a04d1c144f5d1b63a8aa5cd7946e8ceafa709a2a
```

Do not delete the user's configuration or other extensions. Keep the shell
entry point and its source commit available until the upgrade and rollback paths
have been verified and cutover is explicitly approved.
