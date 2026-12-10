package ui

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/GitHubSecurityLab/gh-secure/internal/provenance"
	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
)

const (
	provenanceTitle    = "Build Provenance"
	notSetUpVerdict    = "Build provenance isn't set up"
	notSetUpReason     = "No workflow on the default branch attests build provenance with actions/attest or actions/attest-build-provenance."
	setUpVerdict       = "Build provenance is set up"
	configuredCaveat   = "This finds the attestation step; it doesn't confirm that it covers every file you publish."
	configuredVerify   = "Check a published artifact with gh attestation verify."
	whereHeading       = "Where to add it"
	alsoPublishHeading = "These steps might also publish; attest anything they release"
	mightPublishHead   = "These steps might publish; attest anything they release"
	genericGuidance    = "No publishing step was recognized. Add this to the job that publishes your releases, after the step that publishes them:"
	unrecognizedHead   = "Run steps not recognized as publishing"
	assistDisclosure   = "sends the full workflow file to GitHub Copilot via the Copilot CLI and prints a patch for you to review"
	assistCommand      = "provenance assist --repo %s --workflow %s --job %s --consent"
	shellSafe          = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"
	snippetIndent      = "      "
	findingIndent      = "    "
	unnamedRunStep     = "unnamed run step"
	locationSeparator  = "  "
)

// ProvenanceReport is the result of one workflow attestation configuration check.
type ProvenanceReport struct {
	Target   repository.Target
	Scan     provenance.WorkflowScan
	Findings []provenance.ConfigurationFinding
	// Details also lists run steps that weren't recognized as publishing.
	Details bool
}

// provenanceGroups partitions findings by what the reader should do with them.
type provenanceGroups struct {
	configured   *provenance.ConfigurationFinding
	missing      []provenance.ConfigurationFinding
	review       []provenance.ConfigurationFinding
	unrecognized []provenance.ConfigurationFinding
}

func groupFindings(findings []provenance.ConfigurationFinding) provenanceGroups {
	var groups provenanceGroups
	for i, f := range findings {
		switch {
		case f.State == provenance.StateConfigured:
			if groups.configured == nil {
				groups.configured = &findings[i]
			}
		case f.State == provenance.StateMissing:
			groups.missing = append(groups.missing, f)
		case f.Unrecognized:
			groups.unrecognized = append(groups.unrecognized, f)
		default:
			groups.review = append(groups.review, f)
		}
	}
	for _, group := range [][]provenance.ConfigurationFinding{groups.missing, groups.review, groups.unrecognized} {
		slices.SortStableFunc(group, byPosition)
	}
	return groups
}

// byPosition orders findings as a reader scans the files: by path, then line.
func byPosition(a, b provenance.ConfigurationFinding) int {
	if order := strings.Compare(a.Workflow, b.Workflow); order != 0 {
		return order
	}
	return a.Line - b.Line
}

// RenderProvenance writes a verdict first, then where to add provenance when
// it isn't set up. Repository-controlled text is escaped.
func (s Streams) RenderProvenance(report ProvenanceReport) error {
	var text strings.Builder
	s.provenanceHeader(&text, report)
	groups := groupFindings(report.Findings)
	if groups.configured != nil {
		s.renderConfigured(&text, *groups.configured)
	} else {
		s.renderNotSetUp(&text, report, groups)
	}
	s.renderSkipped(&text, report.Scan.Skipped)
	s.provenanceFooter(&text)
	return writeAll(s.Out, "provenance report", text.String())
}

func (s Streams) provenanceHeader(text *strings.Builder, report ProvenanceReport) {
	repo := repositoryReference(report.Target)
	if host := provenance.EnterpriseHost(report.Target.Host); host != "" {
		repo = host + "/" + repo
	}
	commit := provenance.ShortSHA(report.Scan.SHA)
	// Status and enablement print this report after their own.
	text.WriteString("\n")
	if !s.TerminalOutput {
		fmt.Fprintf(text, "Build provenance for %s", repo)
		if commit != "" {
			fmt.Fprintf(text, " (default branch at %s)", commit)
		}
		text.WriteString("\n\n")
		return
	}
	s.heading(text, provenanceTitle)
	fmt.Fprintf(text, "%s Repository: %s\n", s.style(blue, "ℹ"), repo)
	if commit != "" {
		fmt.Fprintf(text, "%s\n", s.style(muted, "Workflows on the default branch at "+commit))
	}
	text.WriteString("\n")
}

func absentReason(scan provenance.WorkflowScan) string {
	if scan.SHA == "" {
		return "The default branch has no commits, so there are no workflows to attest from."
	}
	return "The default branch has no .github/workflows directory, so there are no workflows to attest from."
}

func (s Streams) verdict(text *strings.Builder, icon, color, message string) {
	if !s.TerminalOutput {
		fmt.Fprintf(text, "Result: %s\n", message)
		return
	}
	fmt.Fprintf(text, "%s %s\n", s.style(color, icon), s.style(bold, message))
}

func (s Streams) renderConfigured(text *strings.Builder, f provenance.ConfigurationFinding) {
	s.verdict(text, "✓", green, setUpVerdict)
	text.WriteString("\n")
	s.findingLocation(text, f)
	fmt.Fprintf(text, "%s%s %s\n", findingIndent, configuredCaveat, configuredVerify)
}

func (s Streams) renderNotSetUp(text *strings.Builder, report ProvenanceReport, groups provenanceGroups) {
	s.verdict(text, "✗", red, notSetUpVerdict)
	if report.Scan.Absent {
		fmt.Fprintf(text, "%s\n", absentReason(report.Scan))
		return
	}
	fmt.Fprintf(text, "%s\n", notSetUpReason)
	if len(groups.missing) == 0 {
		text.WriteString("\n")
		s.note(text, genericGuidance)
		text.WriteString("\n")
		s.snippet(text, provenance.GenericSnippet())
	} else {
		s.section(text, whereHeading)
	}
	assistable := assistableJobs(report)
	for _, f := range groups.missing {
		s.renderMissing(text, report, f, assistable(f))
	}
	s.renderReview(text, report, groups)
	if report.Details {
		s.renderUnrecognized(text, groups.unrecognized)
	}
}

func (s Streams) section(text *strings.Builder, title string) {
	fmt.Fprintf(text, "\n%s\n", s.style(bold, title))
}

func (s Streams) snippet(text *strings.Builder, snippet string) {
	for _, line := range strings.Split(strings.TrimRight(snippet, "\n"), "\n") {
		fmt.Fprintf(text, "%s%s\n", snippetIndent, line)
	}
}

func (s Streams) renderMissing(text *strings.Builder, report ProvenanceReport, f provenance.ConfigurationFinding, offerAssist bool) {
	remedy := provenance.RemedyFor(f, repositoryReference(report.Target), provenance.EnterpriseHost(report.Target.Host))
	text.WriteString("\n")
	s.findingLocation(text, f)
	s.findingField(text, "Publishes", remedy.What)
	if f.Command != "" {
		s.findingField(text, "Runs", provenance.DisplayField(f.Command))
	}
	s.findingField(text, "View", blobURL(report, f))
	fmt.Fprintf(text, "\n%s%s %s Add to job %s:\n\n", findingIndent, s.style(bold, "Fix:"), remedy.Fix,
		provenance.DisplayField(f.Job))
	s.snippet(text, remedy.Snippet)
	if offerAssist {
		fmt.Fprintf(text, "\n%sOr draft it with Copilot (%s):\n%s%s\n", findingIndent, assistDisclosure, snippetIndent,
			"gh secure "+fmt.Sprintf(assistCommand, shellArgument(repositoryReference(report.Target)),
				shellArgument(f.Workflow), shellArgument(f.Job)))
	}
	if remedy.Verify != "" {
		fmt.Fprintf(text, "\n%sAfter the next release, check a published artifact:\n%s%s\n", findingIndent, snippetIndent, remedy.Verify)
	}
}

func (s Streams) renderReview(text *strings.Builder, report ProvenanceReport, groups provenanceGroups) {
	if len(groups.review) == 0 {
		return
	}
	heading := mightPublishHead
	if len(groups.missing) > 0 {
		heading = alsoPublishHeading
	}
	s.section(text, heading)
	for _, f := range groups.review {
		text.WriteString("\n")
		s.findingLocation(text, f)
		fmt.Fprintf(text, "%s%s\n", findingIndent, provenance.DisplayField(f.Detail))
		s.findingField(text, "View", blobURL(report, f))
	}
}

func (s Streams) renderUnrecognized(text *strings.Builder, steps []provenance.ConfigurationFinding) {
	if len(steps) == 0 {
		return
	}
	s.section(text, unrecognizedHead)
	for _, f := range steps {
		s.findingLocation(text, f)
		if f.Command != "" {
			fmt.Fprintf(text, "%s%s\n", findingIndent, s.style(muted, provenance.DisplayField(f.Command)))
		}
	}
}

func (s Streams) renderSkipped(text *strings.Builder, skipped []provenance.SkippedWorkflow) {
	if len(skipped) == 0 {
		return
	}
	text.WriteString("\n")
	message := plural(len(skipped), "workflow entry wasn't", "workflow entries weren't") + " inspected, so coverage is incomplete:"
	if s.TerminalOutput {
		fmt.Fprintf(text, "%s %s\n", s.style(yellow, "⚠"), message)
	} else {
		fmt.Fprintf(text, "%s\n", message)
	}
	for _, entry := range skipped {
		fmt.Fprintf(text, "%s%s: %s\n", findingIndent, provenance.DisplayField(entry.Entry), provenance.DisplayField(entry.Reason))
	}
}

func (s Streams) note(text *strings.Builder, message string) {
	if s.TerminalOutput {
		fmt.Fprintf(text, "%s %s\n", s.style(blue, "ℹ"), message)
		return
	}
	fmt.Fprintf(text, "%s\n", message)
}

func (s Streams) provenanceFooter(text *strings.Builder) {
	fmt.Fprintf(text, "\n%s\n", s.style(muted, "Learn more: "+provenance.AttestationDocsURL))
}

func (s Streams) findingLocation(text *strings.Builder, f provenance.ConfigurationFinding) {
	fmt.Fprintf(text, "  %s%s%s\n", s.style(bold, location(f)), locationSeparator, findingLabel(f))
}

func (s Streams) findingField(text *strings.Builder, label, value string) {
	fmt.Fprintf(text, "%s%s %s\n", findingIndent, s.style(muted, fmt.Sprintf("%-10s", label+":")), value)
}

func location(f provenance.ConfigurationFinding) string {
	path := provenance.DisplayField(f.Workflow)
	if f.Line <= 0 {
		return path
	}
	return path + ":" + strconv.Itoa(f.Line)
}

// findingLabel names the job and step as a reader would find them in the file.
func findingLabel(f provenance.ConfigurationFinding) string {
	label := "job " + provenance.DisplayField(f.Job)
	switch {
	case f.Step != "":
		return label + ", step " + provenance.QuotedName(f.Step)
	case f.Publisher != "":
		return label + ", uses " + provenance.DisplayField(f.Publisher)
	case f.Command != "":
		return label + ", " + unnamedRunStep
	}
	return label
}

// blobURL links to the finding at the inspected commit. Path segments are
// escaped so repository-controlled names cannot alter the URL.
func blobURL(report ProvenanceReport, f provenance.ConfigurationFinding) string {
	segments := strings.Split(f.Workflow, "/")
	for i, segment := range segments {
		segments[i] = url.PathEscape(segment)
	}
	link := report.Target.WebURL() + "/blob/" + url.PathEscape(report.Scan.SHA) + "/" + strings.Join(segments, "/")
	if f.Line > 0 {
		link += "#L" + strconv.Itoa(f.Line)
	}
	return link
}

func repositoryReference(target repository.Target) string {
	return provenance.RepositoryReference(target.Owner, target.Name)
}

// assistableJobs returns whether assist would draft a fix for a finding,
// judged from the same default-branch source the report describes. Assist
// works only with github.com remotes, and each workflow is checked once.
func assistableJobs(report ProvenanceReport) func(provenance.ConfigurationFinding) bool {
	byWorkflow := make(map[string]map[string]bool)
	return func(f provenance.ConfigurationFinding) bool {
		if !provenance.AssistSupports(f) || provenance.EnterpriseHost(report.Target.Host) != "" {
			return false
		}
		jobs, checked := byWorkflow[f.Workflow]
		if !checked {
			if source, ok := report.Scan.Sources[f.Workflow]; ok {
				jobs = provenance.AssistableJobs(source, f.Workflow, report.Scan.SHA,
					report.Target.Owner+"/"+report.Target.Name)
			}
			byWorkflow[f.Workflow] = jobs
		}
		return jobs[f.Job]
	}
}

func plural(count int, singular, many string) string {
	if count == 1 {
		return "1 " + singular
	}
	return strconv.Itoa(count) + " " + many
}

// shellArgument makes repository-controlled text safe to paste into a shell
// command: escaped for display, then single-quoted unless plainly safe.
func shellArgument(value string) string {
	shown := provenance.DisplayField(value)
	if shown != "" && strings.Trim(shown, shellSafe) == "" {
		return shown
	}
	return "'" + strings.ReplaceAll(shown, "'", `'\''`) + "'"
}
