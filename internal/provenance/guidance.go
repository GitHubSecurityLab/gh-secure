package provenance

import (
	"fmt"
	"strconv"
	"strings"
)

// AttestationDocsURL explains how to configure artifact attestations.
const AttestationDocsURL = "https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations"

// Permission lines shared by snippets. A job-level permissions block replaces
// the permissions the job would otherwise inherit, so the header says to list
// any others the job uses, and lines a publisher needs are marked keep.
const (
	permissionsHeader    = "permissions:            # replaces inherited permissions; also list any others the job uses\n"
	contentsRead         = "  contents: read\n"
	contentsWriteRelease = "  contents: write       # keep: gh release needs it\n"
	contentsWriteGem     = "  contents: write       # keep: release-gem pushes the release tag\n"
	packagesWriteImage   = "  packages: write       # keep if the job pushes to ghcr.io\n"
	packagesWritePackage = "  packages: write       # keep if the job publishes to GitHub Packages\n"
	idTokenWrite         = "  id-token: write       # lets the job sign the attestation\n"
	attestationsWrite    = "  attestations: write   # lets the job store the attestation\n"
)

const (
	subjectPlaceholder = "<path or glob of the files you publish>"
	guessedSubjectNote = "   # adjust to the files you publish"
)

// Remedy is manual guidance for configuring provenance for one missing
// publisher. Repository-derived text is already escaped for display.
type Remedy struct {
	// What names what the step publishes, such as "GitHub release files".
	What string
	// Fix says what to add and where, in one sentence.
	Fix string
	// Snippet is YAML to merge into the publishing job.
	Snippet string
	// Verify is a command to check a published artifact, or empty when none applies.
	Verify string
}

// RemedyFor returns guidance for a missing finding. repo is the owner/repo
// value for --repo, and host is empty for github.com or else the hostname
// that verification commands must name.
func RemedyFor(f ConfigurationFinding, repo, host string) Remedy {
	target := stepReference(f)
	verify := func(subject string) string {
		command := "gh attestation verify " + subject + " --repo " + repo
		if host != "" {
			command += " --hostname " + host
		}
		return command
	}
	switch f.Kind {
	case KindRelease:
		return Remedy{
			What:    "GitHub release files",
			Fix:     "Attest the release files in a new step after " + target + ".",
			Snippet: attestSnippet(contentsWriteRelease, f.Subjects, false),
			Verify:  verify("<downloaded release file>"),
		}
	case KindOCI:
		return ociRemedy(f, target, verify("oci://<registry>/<image>:<tag>"))
	case KindNPM:
		return Remedy{
			What: "npm package",
			Fix: "Add --provenance to the publish command in " + target +
				" (npm 9.5 or later), and let the job request the token npm signs with.",
			Snippet: permissionsHeader + contentsRead + packagesWritePackage + idTokenWrite,
			Verify:  "npm audit signatures   # run in a project that installs the package",
		}
	case KindPyPI:
		if f.Publisher != "" {
			return Remedy{
				What: "PyPI package",
				Fix:  "Turn on attestations in " + target + "; this needs PyPI Trusted Publishing.",
				Snippet: permissionsHeader + contentsRead + idTokenWrite +
					"# in the existing pypa/gh-action-pypi-publish step:\nwith:\n  attestations: true\n",
			}
		}
		return Remedy{
			What: "PyPI package",
			Fix: "Attest the distribution files in a new step after " + target +
				", or switch to pypa/gh-action-pypi-publish with attestations: true.",
			Snippet: attestSnippet(contentsRead, []string{"dist/*"}, true),
			Verify:  verify("<file>"),
		}
	}
	what, subject := genericSubject(f.Kind)
	permissions := contentsRead
	if f.Kind == KindGem && f.Publisher != "" {
		permissions = contentsWriteGem
	}
	if f.Kind == KindGem || f.Kind == KindMaven {
		permissions += packagesWritePackage
	}
	return Remedy{
		What:    what,
		Fix:     "Attest the files you publish in a new step after " + target + ", which builds and publishes them.",
		Snippet: attestSnippet(permissions, []string{subject}, true),
		Verify:  verify("<file>"),
	}
}

func ociRemedy(f ConfigurationFinding, target, verify string) Remedy {
	remedy := Remedy{
		What:   "container image",
		Fix:    "Attest the pushed image in a new step after " + target + ".",
		Verify: verify,
	}
	digest := "<digest the step pushed, sha256:...>"
	if dockerBuildPush(step{Uses: f.Publisher}) && f.StepID != "" {
		digest = "${{ steps." + f.StepID + ".outputs.digest }}"
		if f.NewStepID {
			remedy.Fix = "Attest the pushed image in a new step after " + target +
				"; give that step id: " + f.StepID + " so the attestation can read its digest."
		}
	}
	remedy.Snippet = permissionsHeader + contentsRead + packagesWriteImage + idTokenWrite + attestationsWrite +
		"steps:\n" + attestUses() +
		"      subject-name: <registry>/<image>\n" +
		"      subject-digest: " + digest + "\n" +
		"      push-to-registry: true\n"
	return remedy
}

// GenericSnippet is an attestation step for a publisher gh secure didn't
// recognize, with a placeholder for the files it publishes.
func GenericSnippet() string {
	return attestSnippet(contentsRead, nil, false)
}

// genericSubject names a publisher kind and its conventional build output,
// which the snippet marks as a guess to adjust.
func genericSubject(kind string) (string, string) {
	switch kind {
	case KindCrate:
		return "crates.io package", "target/package/*.crate"
	case KindGem:
		return "RubyGems package", "pkg/*.gem"
	case KindMaven:
		return "Maven artifacts", "target/*.jar"
	default:
		return "published files", ""
	}
}

func stepReference(f ConfigurationFinding) string {
	if f.Step != "" {
		return "the " + QuotedName(f.Step) + " step"
	}
	return "the publishing step"
}

func attestUses() string {
	return fmt.Sprintf("  - uses: %s # %s\n    with:\n", AttestAction, AttestActionVersion)
}

// attestSnippet adds actions/attest for subjects. Without a usable subject it
// shows a placeholder; guessed subjects are conventional paths, not ones read
// from the workflow, and are marked for the reader to adjust.
func attestSnippet(permissions string, subjects []string, guessed bool) string {
	var snippet strings.Builder
	snippet.WriteString(permissionsHeader + permissions + idTokenWrite + attestationsWrite + "steps:\n" + attestUses())
	switch {
	case len(subjects) == 0 || subjects[0] == "":
		snippet.WriteString("      subject-path: " + subjectPlaceholder + "\n")
	case len(subjects) == 1 && guessed:
		snippet.WriteString("      subject-path: " + strconv.Quote(DisplayField(subjects[0])) + guessedSubjectNote + "\n")
	case len(subjects) == 1:
		snippet.WriteString("      subject-path: " + strconv.Quote(DisplayField(subjects[0])) + "\n")
	default:
		snippet.WriteString("      subject-path: |\n")
		for _, subject := range subjects {
			snippet.WriteString("        " + DisplayField(subject) + "\n")
		}
	}
	return snippet.String()
}

// ShortSHA abbreviates a commit for display.
func ShortSHA(sha string) string {
	const length = 7
	sha = DisplayField(sha)
	if len(sha) > length {
		return sha[:length]
	}
	return sha
}

// RepositoryReference is the owner/repo form that --repo accepts.
func RepositoryReference(owner, name string) string {
	return DisplayField(owner + "/" + name)
}

// EnterpriseHost returns host for display in commands, or empty for
// github.com, where commands omit the host.
func EnterpriseHost(host string) string {
	if host == "" || host == "github.com" {
		return ""
	}
	return DisplayField(host)
}

// QuotedName wraps an escaped repository-controlled name in quotes for prose.
// Unlike strconv.Quote it does not escape the backslashes DisplayField adds.
func QuotedName(name string) string {
	return `"` + DisplayField(name) + `"`
}
