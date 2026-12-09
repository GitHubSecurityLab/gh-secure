# Release and rollback

## Current status

The root `gh-secure` Bash script and the existing installation path remain the
shipping extension. The precompile workflow is configured to create a **draft**
release after a `v*` tag is pushed. No candidate or stable tag/release has been
created by this task. A maintainer must separately approve creating a candidate
tag/release, publishing a release, and retiring the Bash entry point. Live
mutation smoke tests also require separate approval and an approved disposable
repository.

The workflow pins `cli/gh-extension-precompile` v2.2.0 to commit
`76961aa3bd1123d0a6fd42d0a41aca0696937c39`, uses Go 1.27.3, and builds only
these six precompiled targets:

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
   rollback evidence. Resolve the release workflow's pinned Go toolchain against
   the current security scan before tagging; the currently configured Go
   1.27.3 has a known standard-library finding noted below.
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
4. **Publish only with approval.** Pushing a `v*` tag creates a draft release.
   A maintainer must review the draft assets and explicitly approve publishing
   that release. Re-running a tag workflow can replace existing assets, so do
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
selected Go toolchain. The release workflow still uses Go 1.27.3, whose
standard library is affected by GO-2026-6859. A clean scan with Go 1.27.4 does
not establish that binaries built with 1.27.3 are unaffected; review the release
toolchain separately before releasing.

The release workflow builds tag-versioned binaries into `dist/` with CGO
disabled. To reproduce the artifact build locally without creating a release:

```bash
GOTOOLCHAIN=go1.27.3 ./scripts/build-release.sh v2.0.0-rc.1
./dist/gh-secure_v2.0.0-rc.1_darwin-arm64 --version
```

The six named artifacts were built with Go 1.27.3 on macOS arm64; the native
Darwin arm64 executable reports `gh-secure v2.0.0-rc.1`. This is not
cross-platform runtime, release-upload, or install/upgrade evidence. Release
acceptance still requires launch verification on the remaining five target
OS/CPU combinations and fresh-install and shell-to-binary upgrade checks using
an isolated `gh` configuration and an approved candidate release. Do not use a
maintainer's normal extension installation for these checks.

The precompile action uploads with `--clobber` when a release for the tag
already exists. Re-running the workflow against an existing release can replace
its assets; do so only with explicit maintainer approval.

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
