# gh-secure

## Protect your project in 2 minutes

A [GitHub CLI](https://cli.github.com) extension to enable security features on public repositories, following best practices from the [GitHub Security Lab](https://securitylab.github.com/).

### Everything we'll cover is free for open source

- Prevent malicious actors from exploiting vulnerabilities in your project
- Protect your private assets by preventing secrets from leaking to the internet
- Prevent malicious actors from exploiting publicly known vulnerabilities in your dependencies
- Prevent unwanted access and modifications to your project
- Prevent 0-days and exploits by keeping your security vulnerabilities private until they're fixed

Private and internal repositories can have different product requirements: GitHub Secret Protection is required for secret scanning and push protection, and GitHub Code Security may be required for CodeQL default setup. Private vulnerability reporting is available only for public repositories.

### No security or coding skills needed

Only an open source project on GitHub where you have admin access.

For private/internal organization repositories, check the product prerequisites below and ask an organization or enterprise administrator about licenses or enforced security configurations.

## How do I use it? 

Running the tool will enable security features for your repository in 2 minutes or less.

You can use it from your terminal, with an interactive mode or a "just do it" mode. 

![gh-secure CLI demo](./assets/cli-demo.gif)

You can also use it from the GitHub Copilot CLI or the GitHub Copilot App, or any other AI assistant who has access to the tool. Ask for an overview of your repository's security, ask for details on specific features, and ask the tool to enable the missing features for you.

![gh-secure Copilot App demo](./assets/app-demo.gif)

## Installation

```bash
gh extension install GitHubSecurityLab/gh-secure
```

### Prerequisites

- [GitHub CLI](https://cli.github.com) (`gh`) installed and authenticated
- Admin or maintain permissions reported for the target repository

The Go development build reports `public`, `private`, or `internal` visibility. Private/internal repositories omit private vulnerability reporting from default enablement; explicitly selecting it reports **not applicable** without a request. Not-applicable checks are excluded from status totals. Like the Bash extension, the Go build enables push protection but does not enable base secret scanning; private/internal push protection writes require existing secret scanning to be enabled, and Secret Protection entitlement is never inferred from a disabled setting or an ambiguous API error. Enforced organization/enterprise security configurations are shown as policy-managed. On non-public or unknown-visibility repositories, a failed or ambiguous configuration lookup blocks writes; contact the responsible administrator to verify policy. The enablement preflight requires reported admin or maintain permission; it does not currently admit organization security managers.

## Usage

```bash
gh secure                                  # Interactive mode, all features
gh secure --yes                            # Enable all features, no prompts
gh secure branch-protection dependabot     # Enable only these two features
gh secure bp ss cs -y                      # Enable 3 features, no prompts
gh secure --repo owner/repo code-scanning  # Enable CodeQL on specific repo
gh secure --yes --dry-run                  # Preview what would be enabled
gh secure status                           # Check current feature status
gh secure status --repo owner/repo         # Check status of specific repo
```

The Go development binary uses headings and icons in terminals, and plain-text tables for redirected status and plan output. Set `NO_COLOR=1` to keep the terminal layout without color. `GH_FORCE_TTY` can select the terminal layout when piping output, but does not enable color on a pipe.

### Check workflow attestations, then optionally get help (Go development binary)

**1. Check.** `provenance` reads the workflows on the repository's default branch and looks for recognizable [build provenance attestation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations) configuration. It changes no files and does not verify published artifacts (use `gh attestation verify` for that). Run it from anywhere; `gh secure` and `gh secure status` without feature selectors run the same check.

```bash
./bin/gh-secure provenance --repo owner/repo
```

The report starts with a one-line result. If a workflow runs `actions/attest` (provenance mode) or `actions/attest-build-provenance`, or uses a publisher's own provenance switch, build provenance **is set up** and the command succeeds. Otherwise it **isn't set up** and the command fails. The report then lists where to add it: publishing steps for container images, GitHub releases, npm, PyPI, RubyGems, crates.io, Maven/Gradle and NuGet, whether or not a release is involved, each with its file and line, job and step, a link, and a snippet to add with the permissions it needs. Actions and reusable workflows from other repositories are listed as steps that might also publish. If no publishing step is recognized, it shows a generic attestation step to adapt. Add `--details` to also list ordinary run steps. SBOM attestations do not count as provenance.

**2. Optionally open a pull request.** When it isn't set up and Copilot can draft the fix, `provenance` then asks whether to draft attestation steps with GitHub Copilot and open a pull request. *It sends the publishing workflow files to GitHub Copilot via the Copilot CLI and uses your Copilot allowance.* Each job's step is validated before anything is written; the pull request goes to a new branch and lists what each job attests, so you review and merge it yourself. `--yes` accepts without asking, and `--dry-run` never asks. Writing workflow files needs a token with the `workflow` scope (`gh auth refresh -s workflow`).

**3. Or get a patch.** For a Docker publishing job, or a job that publishes files to a GitHub release, PyPI, RubyGems, crates.io, Maven/Gradle or NuGet, `provenance assist` asks GitHub Copilot to suggest an attestation step and prints a patch you can save and `git apply`. *It will use your Copilot AI credits allowance for this task.* It never edits files: you review and apply the patch, then commit and push yourself. npm and other publishers get manual guidance.

```bash
./bin/gh-secure provenance assist --workflow .github/workflows/release.yml --job publish --consent
```

- Run it inside a clean checkout of the repository (its root or any subdirectory) whose `HEAD` matches the inspected default-branch commit.
- `--workflow` is the workflow file path from the repository root, and `--job` is the job's key under `jobs:` in that file. Both appear in the check's findings.
- `--consent` is required because the full selected workflow file is sent to GitHub Copilot via the Copilot CLI, which uses your Copilot allowance. The Copilot CLI must be installed and authenticated; it runs with tools disabled and an isolated configuration, so authentication may need an exported `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, or `GITHUB_TOKEN`. `--dry-run` inspects only and never contacts Copilot.

### Flags

| Flag | Description |
|------|-------------|
| `-r`, `--repo <owner/repo>` | Target repository (default: current repo) |
| `-y`, `--yes` | Enable selected features without prompting for confirmation |
| `-n`, `--dry-run` | Simulate changes without applying them |
| `-v`, `--version` | Print version |
| `-h`, `--help` | Show help message |

### Feature Names

Pass one or more feature names to enable only specific features. If none are specified, all features are included.

| Feature | Shorthand |
|---------|-----------|
| `branch-protection` | `bp` |
| `vulnerability-reporting` | `vr` |
| `secret-scanning` | `ss` |
| `dependabot` | `dep` |
| `code-scanning` | `cs` |

## Security Features

This tool enables five security features based on [GitHub Security Lab recommendations](https://securitylab.github.com/protect-your-project.html):

### 1. Branch Protection
Branch protection blocks unwanted changes to your project. Prevent accidental or malicious commits that may introduce vulnerabilities or disrupt the stability of your project. Branch rules give you flexible control over who can force push, delete, etc. If your repository already has active [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets), `gh secure` will warn you before enabling legacy branch protection to avoid overlapping or conflicting rules. [Documentation](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches)

### 2. Private Vulnerability Reporting
Security Policy and Private Vulnerability Reporting (PVR) create a safe path for reporting vulnerabilities before they go public. Make it easy for people external to the project, such as users and security researchers, to report security bugs privately. [Documentation](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
PVR applies only to public repositories; private/internal repositories do not include it in default Go enablement.

### 3. Secret Scanning
Sensitive data like API keys, tokens, and passwords can accidentally be committed to your repository. Secret scanning with push protection guards over 300 token types and patterns from more than 180 service providers. [Documentation](https://docs.github.com/code-security/secret-scanning/about-secret-scanning)
Organization-owned private/internal repositories require GitHub Secret Protection for secret scanning and push protection. Both implementations enable push protection only; neither enables base secret scanning. The Go development build will not infer entitlement from a disabled status or an ambiguous response.

### 4. Dependabot
Dependabot keeps your dependencies safe effortlessly. Automatically checks your dependencies for known vulnerabilities and create pull requests to update them to safe versions. This saves you the hassle of manual checks and blocks threats. [Documentation](https://docs.github.com/en/code-security/getting-started/dependabot-quickstart-guide)

### 5. Code Scanning (CodeQL)
GitHub code scanning automatically detects common security vulnerabilities in your project and in your pull requests. Resolve them manually or with the help of Copilot Autofix AI-powered suggestions, before they are exploited against you and your users. [Documentation](https://docs.github.com/en/code-security/code-scanning/introduction-to-code-scanning/about-code-scanning)
Private/internal repositories may require GitHub Code Security; confirm plan availability and organization policy before enabling CodeQL default setup.

## Troubleshooting

### "403 Forbidden" Errors
Ensure you have admin or maintain permissions on the repository. For org repos, you may need `admin:org` scope — run `gh auth refresh -s admin:org`.
An enforced organization/enterprise security configuration, an unverified configuration lookup, or a missing product entitlement can also block changes; ask the appropriate administrator rather than retrying the mutation.

### Code Scanning Fails
Ensure the repository contains [supported languages](https://codeql.github.com/docs/codeql-overview/supported-languages-and-frameworks/) and that code scanning is available for your plan.

### Branch Protection Fails
Some organizations have policies that restrict branch protection. Contact your org admin. If your repository uses [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets), you may not need legacy branch protection at all — `gh secure` will detect active rulesets and prompt you before enabling it.

## Resources

- [6 security settings every GitHub maintainer should enable this week](https://github.blog/security/6-security-settings-every-github-maintainer-should-enable-this-week/)
- [GitHub Security Lab](https://securitylab.github.com/)
- [GitHub Security Documentation](https://docs.github.com/en/code-security)
- [CodeQL Documentation](https://codeql.github.com/docs/)

## FAQ

### What permissions do I need and why?

You need **admin** or **maintain** permissions on the target repository. This is because enabling security features (branch protection rules, code scanning, secret scanning, Dependabot, and vulnerability reporting) requires write access to repository settings. For organization repositories, you may also need the `admin:org` OAuth scope — run `gh auth refresh -s admin:org` to add it.

### How do I authenticate?

`gh-secure` uses the [GitHub CLI](https://cli.github.com) authentication. Run `gh auth status` to check your current session. If you are not authenticated, run `gh auth login` and follow the prompts. The tool inherits whatever token and scopes your `gh` session has.

### What are the implications of these changes for my project?

Enabling these features adds protective guardrails but does not change your source code:

- **Branch protection** may require contributors to open pull requests instead of pushing directly to the default branch.
- **Secret scanning** will block pushes that contain detected secrets (push protection) and alert on any secrets already present in the repository history.
- **Dependabot** will open pull requests to update vulnerable dependencies — you still decide whether to merge them.
- **Code scanning** runs on every push and pull request; findings appear as alerts but do not block merges unless you configure that separately.
- **Private vulnerability reporting** opens a channel for external reporters but does not expose any private information.

All of these settings can be reverted at any time from your repository settings, with no impact on the project.

### Will my project be secure?

These features significantly raise the security baseline of your project, but no tool can guarantee complete security. They help you detect and prevent common issues — leaked secrets, known vulnerable dependencies, code-level vulnerabilities, and unauthorized changes — but security is an ongoing process. Regularly review alerts, keep dependencies up to date, and follow the [GitHub Security Documentation](https://docs.github.com/en/code-security) for additional best practices.

## Development

For versions `1.x.x`, the shipping extension is still the root Bash script. Starting version `2.0.0` the Go implementation covers status, feature enablement, and workflow attestation checks, with offline tests and CI.

To build and run the Go binary locally (Go 1.26.7 or later and GNU Make):

```bash
git clone https://github.com/GitHubSecurityLab/gh-secure.git
cd gh-secure
make build                       # writes bin/gh-secure; never overwrites the root Bash script
./bin/gh-secure status --repo owner/repo
```

Run the binary directly as `./bin/gh-secure`. Installing the checkout with `gh extension install .` would run the root Bash script, not the Go binary. See [Contributing](./CONTRIBUTING.md#go-development) for validation commands.

Design documents: the [specification](./docs/spec.md), [architecture](./docs/architecture/README.md), and the [release guide](./docs/release.md).

## License

This project is licensed under the terms of the MIT open source license. Please refer to the [LICENSE](./LICENSE.txt) file for the full terms.

## Maintainers

See [CODEOWNERS](./CODEOWNERS) or reach out to the GitHub Security Lab team.

## Support

See [SUPPORT.md](./SUPPORT.md) for details on how to get help with this project.
