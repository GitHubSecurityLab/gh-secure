package provenance

import (
	"fmt"
	"strconv"
)

// AttestationDocsURL explains how to configure artifact attestations.
const AttestationDocsURL = "https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations"

// attestActionVersion is the release tag of the commit pinned by AttestAction.
const attestActionVersion = "v4.2.2"

// Permission lines shared by snippets. Job-level permissions replace
// workflow-level ones, so snippets keep the contents access the job needs.
const (
	permissionsHeader    = "permissions:\n"
	contentsRead         = "  contents: read\n"
	contentsWriteRelease = "  contents: write       # keep: gh release needs it\n"
	packagesWrite        = "  packages: write       # keep if the job pushes to ghcr.io\n"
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
	// Assist reports whether gh secure provenance assist can draft the change.
	Assist bool
}

// RemedyFor returns guidance for a missing finding. repo is the --repo value
// to show in verification commands.
func RemedyFor(f ConfigurationFinding, repo string) Remedy {
	target := stepReference(f)
	verifyFile := "gh attestation verify <file> --repo " + repo
	switch f.Kind {
	case KindRelease:
		return Remedy{
			What:    "GitHub release files",
			Fix:     "Attest the release files in a new step before " + target + " uploads them.",
			Snippet: attestSnippet(contentsWriteRelease, f.Subjects, false),
			Verify:  "gh attestation verify <downloaded release file> --repo " + repo,
		}
	case KindOCI:
		return ociRemedy(f, target, repo)
	case KindNPM:
		return Remedy{
			What: "npm package",
			Fix:  "Publish with npm's built-in provenance (npm 9.5 or later) in " + target + ".",
			Snippet: permissionsHeader + contentsRead + idTokenWrite +
				"steps:\n  - run: npm publish --provenance\n",
			Verify: "npm audit signatures   # run in a project that installs the package",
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
			Fix: "Attest the distribution files in a new step before " + target +
				" uploads them, or switch to pypa/gh-action-pypi-publish with attestations: true.",
			Snippet: attestSnippet(contentsRead, []string{"dist/*"}, true),
			Verify:  verifyFile,
		}
	}
	what, subject := genericSubject(f.Kind)
	return Remedy{
		What:    what,
		Fix:     "Attest the files you publish in a new step after " + target + ", which builds and publishes them.",
		Snippet: attestSnippet(contentsRead, []string{subject}, true),
		Verify:  verifyFile,
	}
}

func ociRemedy(f ConfigurationFinding, target, repo string) Remedy {
	remedy := Remedy{
		What:   "container image",
		Verify: "gh attestation verify oci://<registry>/<image>:<tag> --repo " + repo,
	}
	digest := "<digest the step pushed, sha256:...>"
	remedy.Fix = "Attest the pushed image in a new step after " + target + "."
	if dockerBuildPush(step{Uses: f.Publisher}) {
		digest = "${{ steps.build.outputs.digest }}"
		remedy.Fix = "Attest the pushed image in a new step after " + target +
			"; give that step id: build so the attestation can read its digest."
		remedy.Assist = true
	}
	remedy.Snippet = permissionsHeader + contentsRead + packagesWrite + idTokenWrite + attestationsWrite +
		"steps:\n" + attestUses() +
		"      subject-name: <registry>/<image>\n" +
		"      subject-digest: " + digest + "\n" +
		"      push-to-registry: true\n"
	return remedy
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
	return fmt.Sprintf("  - uses: %s # %s\n    with:\n", AttestAction, attestActionVersion)
}

// attestSnippet adds actions/attest for subjects. Without a usable subject it
// shows a placeholder; guessed subjects are conventional paths, not ones read
// from the workflow, and are marked for the reader to adjust.
func attestSnippet(contents string, subjects []string, guessed bool) string {
	snippet := permissionsHeader + contents + idTokenWrite + attestationsWrite + "steps:\n" + attestUses()
	switch {
	case len(subjects) == 0 || subjects[0] == "":
		return snippet + "      subject-path: " + subjectPlaceholder + "\n"
	case len(subjects) == 1 && guessed:
		return snippet + "      subject-path: " + strconv.Quote(DisplayField(subjects[0])) + guessedSubjectNote + "\n"
	case len(subjects) == 1:
		return snippet + "      subject-path: " + strconv.Quote(DisplayField(subjects[0])) + "\n"
	}
	snippet += "      subject-path: |\n"
	for _, subject := range subjects {
		snippet += "        " + DisplayField(subject) + "\n"
	}
	return snippet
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

// RepositoryReference is the form of owner/repo users pass to --repo.
func RepositoryReference(host, owner, name string) string {
	reference := owner + "/" + name
	if host != "" && host != "github.com" {
		reference = host + "/" + reference
	}
	return DisplayField(reference)
}

// QuotedName wraps an escaped repository-controlled name in quotes for prose.
// Unlike strconv.Quote it does not escape the backslashes DisplayField adds.
func QuotedName(name string) string {
	return `"` + DisplayField(name) + `"`
}
