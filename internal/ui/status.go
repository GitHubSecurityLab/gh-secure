package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

// RenderStatus writes check results and independent active-ruleset information.
// Not-applicable checks are excluded from totals; unknown checks never count as enabled.
func (s Streams) RenderStatus(report security.StatusReport) error {
	var text strings.Builder
	if s.TerminalOutput {
		s.heading(&text, "Security Status")
		fmt.Fprintf(&text, "%s Repository: %s\n", s.style(blue, "ℹ"), report.Repository.Target)
	} else {
		fmt.Fprintf(&text, "Security status for %s\n", report.Repository.Target)
	}
	fmt.Fprintf(&text, "Default branch: %q\n", report.Repository.DefaultBranch)
	fmt.Fprintf(&text, "Visibility: %s\n", report.Repository.Visibility)
	if report.Repository.VisibilityDetail != "" {
		fmt.Fprintf(&text, "  %s\n", report.Repository.VisibilityDetail)
	}
	if control, blocked := security.ConfigurationControl(report.Repository, security.LegacyProtection); blocked {
		fmt.Fprintf(&text, "Security configuration: %s\n", control.Detail)
	}
	if report.Repository.Visibility != repository.VisibilityPublic {
		fmt.Fprintf(&text, "Secret scanning: %s\n", statusMetadata(report.Repository.SecretScanning))
	}
	text.WriteString("\n")

	rows := [][]string{{"Check", "State"}}
	for _, check := range report.Checks {
		if !check.Inspection.State.Valid() {
			return fmt.Errorf("invalid inspection state for %s", check.ID)
		}
		if !s.TerminalOutput {
			rows = append(rows, []string{check.Label, string(check.Inspection.State)})
		}
	}
	if !s.TerminalOutput {
		if err := writeTable(&text, rows); err != nil {
			return fmt.Errorf("render status table: %w", err)
		}
	}
	for _, check := range report.Checks {
		if s.TerminalOutput {
			icon, color := stateMarker(check.Inspection.State)
			s.checkRow(&text, icon, color, check.Label, string(check.Inspection.State))
		}
		if check.Inspection.Detail != "" {
			fmt.Fprintf(&text, "  %s: %s\n", check.Label, check.Inspection.Detail)
		}
		if check.ID == security.LegacyProtection {
			fmt.Fprintf(&text, "  Active rulesets: %s\n", rulesetsSummary(report.Rulesets))
		}
	}
	total := security.CheckCount()
	complete := len(report.Checks) == total
	summaryLabel := fmt.Sprintf("Summary (%d checks)", total)
	if !complete {
		summaryLabel = "Partial summary"
	}
	if complete && report.ApplicableCount() != total {
		summaryLabel = fmt.Sprintf("Summary (%d applicable checks)", report.ApplicableCount())
	}
	fmt.Fprintf(&text, "\n%s: %d enabled, %d disabled, %d unknown, %d unsupported\n",
		summaryLabel, report.Count(security.Enabled), report.Count(security.Disabled),
		report.Count(security.Unknown), report.Count(security.Unsupported))
	if !complete {
		fmt.Fprintf(&text, "Inspection incomplete: %d/%d checks completed\n", len(report.Checks), total)
	}
	baseURL := report.Repository.Target.WebURL()
	text.WriteByte('\n')
	if s.TerminalOutput {
		fmt.Fprintln(&text, s.style(bold, "Next Steps"))
	}
	s.followUp(&text, "Security settings", baseURL+"/settings/security_analysis")
	s.followUp(&text, "Security overview", baseURL+"/security")
	for _, check := range report.Checks {
		if check.ID == security.PrivateReporting && check.Inspection.State == security.Enabled {
			s.followUp(&text, "Private reporting", baseURL+"/security/advisories/new")
		}
	}
	return writeAll(s.Out, "security status", text.String())
}

func stateMarker(state security.State) (string, string) {
	switch state {
	case security.Enabled:
		return "✓", green
	case security.Unknown:
		return "⚠", magenta
	case security.Disabled:
		return "○", yellow
	default:
		return "⊘", muted
	}
}

func statusMetadata(value string) string {
	switch value {
	case "enabled", "disabled":
		return value
	default:
		return "unknown"
	}
}

// rulesetsSummary describes active rulesets without implying branch protection.
func rulesetsSummary(rulesets security.Rulesets) string {
	if !rulesets.Known {
		return "unknown; " + rulesets.Detail
	}
	if len(rulesets.Active) == 0 {
		return "0; not proof of default-branch protection"
	}
	names := make([]string, len(rulesets.Active))
	for index, name := range rulesets.Active {
		names[index] = strconv.Quote(name)
	}
	return fmt.Sprintf("%d (%s); not proof of default-branch protection", len(names), strings.Join(names, ", "))
}
