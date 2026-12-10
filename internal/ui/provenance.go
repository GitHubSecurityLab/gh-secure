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
	provenanceTitle   = "Build Provenance"
	provenanceScope   = "Scope: workflow files on the default branch only. No workflow runs, releases, registries or signatures were checked."
	configuredCaveat  = "The check stops at the first attestation step it finds; it doesn't confirm that every published file is covered."
	reviewCaveat      = "These don't fail the check."
	unrecognizedNote  = "gh secure doesn't read scripts, so it can't rule them out."
	assistDisclosure  = "sends the full workflow file to GitHub Copilot via the Copilot CLI and prints a patch for you to review"
	detailsCommand    = "provenance --details --repo %s"
	assistCommand     = "provenance assist --repo %s --workflow %s --job %s --consent"
	shellSafe         = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"
	snippetIndent     = "      "
	findingIndent     = "    "
	unnamedRunStep    = "unnamed run step"
	locationSeparator = "  "
)

// ProvenanceReport is the result of one workflow attestation configuration check.
type ProvenanceReport struct {
	Target   repository.Target
	Scan     provenance.WorkflowScan
	Findings []provenance.ConfigurationFinding
	// Details lists unrecognized run steps instead of only counting them.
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

// RenderProvenance writes a verdict first, then what to fix, what to check
// manually and what wasn't covered. Repository-controlled text is escaped.
func (s Streams) RenderProvenance(report ProvenanceReport) error {
	var text strings.Builder
	s.provenanceHeader(&text, report)
	if report.Scan.Absent {
		s.verdict(&text, "–", muted, absentVerdict(report.Scan))
		s.provenanceFooter(&text)
		return writeAll(s.Out, "provenance report", text.String())
	}
	groups := groupFindings(report.Findings)
	if groups.configured != nil {
		s.renderConfigured(&text, report, *groups.configured)
		return writeAll(s.Out, "provenance report", text.String())
	}
	icon, color, message := verdictFor(groups, len(report.Scan.Sources))
	s.verdict(&text, icon, color, message)
	assistable := assistableJobs(report)
	for _, f := range groups.missing {
		s.renderMissing(&text, report, f, assistable(f))
	}
	s.renderReview(&text, report, groups)
	s.renderUnrecognized(&text, report, groups.unrecognized)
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

func absentVerdict(scan provenance.WorkflowScan) string {
	if scan.SHA == "" {
		return "The default branch has no commits, so there are no workflows to check"
	}
	return "No .github/workflows directory on the default branch, so there are no workflows to check"
}

func verdictFor(groups provenanceGroups, workflows int) (string, string, string) {
	switch {
	case len(groups.missing) > 0:
		return "✗", red, plural(len(groups.missing), "publishing step has", "publishing steps have") +
			" no build provenance attestation"
	case len(groups.review) > 0:
		return "⚠", yellow, plural(len(groups.review), "step", "steps") +
			" might publish; check " + pronoun(len(groups.review)) + " manually. " + reviewCaveat
	}
	return "–", muted, "No publishing steps recognized in " + plural(workflows, "workflow file", "workflow files")
}

func (s Streams) verdict(text *strings.Builder, icon, color, message string) {
	if !s.TerminalOutput {
		fmt.Fprintf(text, "Result: %s\n", message)
		return
	}
	fmt.Fprintf(text, "%s %s\n", s.style(color, icon), s.style(bold, message))
}

func (s Streams) renderConfigured(text *strings.Builder, report ProvenanceReport, f provenance.ConfigurationFinding) {
	s.verdict(text, "✓", green, "Build provenance attestation is configured")
	text.WriteString("\n")
	s.findingLocation(text, f)
	fmt.Fprintf(text, "%s%s\n", findingIndent, configuredCaveat)
	s.provenanceFooter(text)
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
	for _, line := range strings.Split(strings.TrimRight(remedy.Snippet, "\n"), "\n") {
		fmt.Fprintf(text, "%s%s\n", snippetIndent, line)
	}
	if offerAssist {
		fmt.Fprintf(text, "\n%sOr draft it with Copilot (%s):\n%s%s\n", findingIndent, assistDisclosure, snippetIndent,
			ghSecure(report.Target, assistCommand, shellArgument(repositoryReference(report.Target)),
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
	if len(groups.missing) > 0 {
		text.WriteString("\n")
		s.verdict(text, "⚠", yellow, plural(len(groups.review), "more step", "more steps")+
			" might publish; check "+pronoun(len(groups.review))+" manually. "+reviewCaveat)
	}
	for _, f := range groups.review {
		text.WriteString("\n")
		s.findingLocation(text, f)
		fmt.Fprintf(text, "%s%s\n", findingIndent, provenance.DisplayField(f.Detail))
		s.findingField(text, "View", blobURL(report, f))
	}
}

func (s Streams) renderUnrecognized(text *strings.Builder, report ProvenanceReport, steps []provenance.ConfigurationFinding) {
	if len(steps) == 0 {
		return
	}
	other := "other "
	if len(report.Findings) == len(steps) {
		other = ""
	}
	text.WriteString("\n")
	summary := fmt.Sprintf("%s weren't recognized as publishing. %s",
		plural(len(steps), other+"run step", other+"run steps"), unrecognizedNote)
	if !report.Details {
		s.note(text, summary+" List them with:")
		fmt.Fprintf(text, "%s%s\n", findingIndent,
			ghSecure(report.Target, detailsCommand, shellArgument(repositoryReference(report.Target))))
		return
	}
	s.note(text, summary)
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
	fmt.Fprintf(text, "\n%s\n%s\n", s.style(muted, provenanceScope), s.style(muted, "Learn more: "+provenance.AttestationDocsURL))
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

// ghSecure formats a gh secure subcommand for target. gh secure takes the
// host from GH_HOST, so commands for other hosts set it.
func ghSecure(target repository.Target, format string, args ...any) string {
	command := "gh secure " + fmt.Sprintf(format, args...)
	if host := provenance.EnterpriseHost(target.Host); host != "" {
		command = "GH_HOST=" + shellArgument(host) + " " + command
	}
	return command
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

func pronoun(count int) string {
	if count == 1 {
		return "it"
	}
	return "them"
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
