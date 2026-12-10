package ui

import (
	"fmt"
	"io"
	"strings"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

// securityFeaturesDocs explains every feature and links to its product documentation.
const securityFeaturesDocs = "https://github.com/GitHubSecurityLab/gh-secure#security-features"

// featureGuidance names each feature.
var featureGuidance = map[security.Feature]struct{ title string }{
	security.BranchProtection:       {title: "Branch Protection"},
	security.VulnerabilityReporting: {title: "Private Vulnerability Reporting"},
	security.SecretScanning:         {title: "Secret Scanning"},
	security.Dependabot:             {title: "Dependabot"},
	security.CodeScanning:           {title: "Code Scanning (CodeQL)"},
	security.ImmutableReleases:      {title: "Immutable Releases"},
}

// writeSideEffects flags what changes for the repository's contributors when
// a planned write is applied.
var writeSideEffects = map[security.CheckID]string{
	security.LegacyProtection:    "changes to the default branch will need a reviewed pull request with resolved conversations; force pushes and deletions are blocked",
	security.PushProtection:      "pushes containing supported secrets such as API keys and tokens will be blocked",
	security.DependabotUpdates:   "Dependabot will open pull requests that update vulnerable dependencies",
	security.ReleaseImmutability: "release workflows that upload assets after publishing must create a draft, attach assets, then publish",
}

// RenderPreflight warns when visibility changes feature availability.
func (s Streams) RenderPreflight(repo repository.Repository) error {
	switch repo.Visibility {
	case repository.VisibilityPublic:
		return nil
	case repository.VisibilityPrivate, repository.VisibilityInternal:
		return writeAll(s.ErrOut, "repository warning", fmt.Sprintf(
			"Warning: %s is %s. Private vulnerability reporting is not applicable; "+
				"secret scanning and CodeQL availability may depend on product entitlements or enforced organization/enterprise policy.\n",
			repo.Target, repo.Visibility))
	default:
		return writeAll(s.ErrOut, "repository warning", fmt.Sprintf(
			"Warning: %s visibility is unknown. Visibility-dependent checks require known visibility; secret-scanning changes require positive entitlement evidence.\n",
			repo.Target))
	}
}

// RenderPlan lists one row per setting, then notes to weigh before approving.
func (s Streams) RenderPlan(plans []security.FeaturePlan, dryRun bool) error {
	var text strings.Builder
	s.renderPlanHeader(&text, plans, dryRun)
	rows, notes := planRowsAndNotes(plans, dryRun)
	if s.TerminalOutput {
		s.writePlanRows(&text, rows)
	} else if err := writePlainPlanRows(&text, rows); err != nil {
		return fmt.Errorf("render plan table: %w", err)
	}
	s.writePlanSummary(&text, rows)
	s.writePlanNotes(&text, notes)
	if s.TerminalOutput {
		fmt.Fprintf(&text, "\n%s\n\n", s.style(muted, "Learn more: "+securityFeaturesDocs))
	} else {
		fmt.Fprintf(&text, "\nLearn more: %s\n\n", securityFeaturesDocs)
	}
	return writeAll(s.Out, "enablement plan", text.String())
}

type planRow struct {
	label, alias string
	state        security.State
	outcome      security.Outcome
	action       string
}

type planNote struct{ subject, text string }

func (s Streams) renderPlanHeader(text *strings.Builder, plans []security.FeaturePlan, dryRun bool) {
	if s.TerminalOutput {
		s.heading(text, "GitHub Security Features Enablement Tool")
		text.WriteByte('\n')
	}
	if dryRun {
		if s.TerminalOutput {
			fmt.Fprintln(text, s.style(yellow, "🔍 DRY RUN — no changes will be made"))
		} else {
			text.WriteString("Dry run: settings are inspected, but no changes will be made.\n")
		}
	}
	if len(plans) == 0 {
		return
	}
	repo := plans[0].Repository()
	if s.TerminalOutput {
		fmt.Fprintf(text, "%s Repository: %s\n  %s\n\n",
			s.style(blue, "ℹ"), s.style(bold, repo.Target.String()),
			s.style(muted, fmt.Sprintf("Visibility: %s · Default branch: %q", repo.Visibility, repo.DefaultBranch)))
		s.writeFeatureList(text, plans)
		s.heading(text, "Security Enablement Plan")
	} else {
		fmt.Fprintf(text, "Security enablement plan for %s (default branch %q)\n", repo.Target, repo.DefaultBranch)
		s.writeFeatureList(text, plans)
	}
	if control, blocked := security.ConfigurationControl(repo, security.LegacyProtection); blocked {
		fmt.Fprintf(text, "Policy control could not be verified: %s\n", control.Detail)
	}
	text.WriteByte('\n')
}

// skippedFeature replaces the description of features outside the selection.
const skippedFeature = "skipped"

// writeFeatureList explains every feature in one line and marks unselected ones skipped.
func (s Streams) writeFeatureList(text *strings.Builder, plans []security.FeaturePlan) {
	selected := make(map[security.Feature]bool, len(plans))
	for _, plan := range plans {
		selected[plan.Feature()] = true
	}
	definitions := security.Features()
	nameWidth := 0
	for _, definition := range definitions {
		nameWidth = max(nameWidth, len(featureName(definition)))
	}
	if s.TerminalOutput {
		s.heading(text, "Security Features to Configure")
	} else {
		text.WriteString("\nSecurity features to configure:\n")
	}
	for _, definition := range definitions {
		s.writeFeatureLine(text, featureName(definition), definition.Description, nameWidth, selected[definition.Name])
	}
	if s.TerminalOutput {
		text.WriteByte('\n')
	}
}

func (s Streams) writeFeatureLine(text *strings.Builder, name, description string, width int, selected bool) {
	if !s.TerminalOutput {
		if !selected {
			description = skippedFeature
		}
		fmt.Fprintf(text, "  - %-*s  %s\n", width, name, description)
		return
	}
	if !selected {
		fmt.Fprintf(text, "    %s\n", s.style(muted, fmt.Sprintf("%-*s  — %s", width, name, skippedFeature)))
		return
	}
	fmt.Fprintf(text, "  %s %s  — %s\n", s.style(green, "▶"), s.padded(bold, name, width), description)
}

func featureName(definition security.FeatureDefinition) string {
	return fmt.Sprintf("%s (%s)", featureGuidance[definition.Name].title, definition.Alias)
}

func planRowsAndNotes(plans []security.FeaturePlan, dryRun bool) ([]planRow, []planNote) {
	var rows []planRow
	var notes []planNote
	for _, plan := range plans {
		planned := make(map[security.CheckID]security.OperationResult)
		for _, operation := range plan.Preview(security.ApplyOptions{AllowRulesetOverlap: true}).Operations {
			planned[operation.ID] = operation
		}
		for _, check := range plan.Checks() {
			operation := planned[check.ID]
			rows = append(rows, planRow{
				label: check.ID.Label(), alias: featureAlias(plan.Feature()),
				state: check.Inspection.State, outcome: operation.Outcome, action: plannedAction(operation.Outcome, dryRun),
			})
			if note, ok := checkNote(check, operation); ok {
				notes = append(notes, note)
			}
		}
		notes = append(notes, featureNotes(plan)...)
	}
	return rows, notes
}

func checkNote(check security.Check, operation security.OperationResult) (planNote, bool) {
	if check.Inspection.ManagedBy != "" || check.Inspection.State == security.NotApplicable {
		return planNote{check.ID.Label(), check.Inspection.Detail}, true
	}
	if planBlocked(operation.Outcome) {
		return planNote{check.ID.Label(), fmt.Sprintf("cannot enable: %v", operation.Err)}, true
	}
	if sideEffect, found := writeSideEffects[check.ID]; found && operation.Outcome == security.OutcomePlanned {
		return planNote{check.ID.Label(), sideEffect}, true
	}
	return planNote{}, false
}

func featureNotes(plan security.FeaturePlan) []planNote {
	guidance := featureGuidance[plan.Feature()]
	var notes []planNote
	if plan.Feature() == security.BranchProtection {
		notes = append(notes, planNote{guidance.title, "active rulesets: " + rulesetsSummary(plan.Rulesets())})
		if plan.RequiresRulesetConfirmation() {
			notes = append(notes, planNote{guidance.title, "adding legacy protection requires separate approval, even with --yes"})
		}
	}
	return notes
}

func featureAlias(feature security.Feature) string {
	for _, definition := range security.Features() {
		if definition.Name == feature {
			return definition.Alias
		}
	}
	return ""
}

const blockedAction = "blocked"

func plannedAction(outcome security.Outcome, dryRun bool) string {
	switch outcome {
	case security.OutcomeAlreadyEnabled:
		return "no change"
	case security.OutcomePlanned:
		if dryRun {
			return "would enable"
		}
		return "enable"
	case security.OutcomeManaged:
		return "managed by policy"
	case security.OutcomeNotApplicable:
		return "not applicable"
	default:
		return blockedAction
	}
}

func (s Streams) writePlanRows(text *strings.Builder, rows []planRow) {
	labelWidth, aliasWidth, stateWidth := len("Setting"), 0, len("State")
	for _, row := range rows {
		labelWidth = max(labelWidth, len(row.label))
		aliasWidth = max(aliasWidth, len(row.alias)+len("()"))
		stateWidth = max(stateWidth, len(row.state))
	}
	narrow := s.width > 0 && s.width < narrowTerminalWidth
	if !narrow {
		fmt.Fprintf(text, "    %s\n", s.style(muted, fmt.Sprintf("%-*s %-*s  %-*s  %s",
			labelWidth, "Setting", aliasWidth, "", stateWidth, "State", "Plan")))
	}
	for _, row := range rows {
		icon, color := outcomeMarker(row.outcome)
		_, stateTone := stateMarker(row.state)
		alias := "(" + row.alias + ")"
		if narrow {
			fmt.Fprintf(text, "  %s %s %s\n    %s → %s\n", s.style(color, icon), row.label, s.style(muted, alias),
				s.style(stateTone, string(row.state)), s.style(color, row.action))
			continue
		}
		fmt.Fprintf(text, "  %s %-*s %s  %s  %s\n", s.style(color, icon), labelWidth, row.label,
			s.padded(muted, alias, aliasWidth), s.padded(stateTone, string(row.state), stateWidth),
			s.style(color, row.action))
	}
}

// padded styles text, then pads it so escape codes do not shift later columns.
func (s Streams) padded(code, text string, width int) string {
	return s.style(code, text) + strings.Repeat(" ", max(0, width-len(text)))
}

func writePlainPlanRows(text *strings.Builder, rows []planRow) error {
	table := [][]string{{"Setting", "Alias", "State", "Plan"}}
	for _, row := range rows {
		table = append(table, []string{row.label, row.alias, string(row.state), row.action})
	}
	return writeTable(text, table)
}

// planSummaryGroups orders the plan summary; any other outcome counts as blocked.
var planSummaryGroups = []struct {
	outcome security.Outcome
	label   string
}{
	{security.OutcomePlanned, "to enable"},
	{security.OutcomeAlreadyEnabled, "already enabled"},
	{security.OutcomeManaged, "managed by policy"},
	{security.OutcomeNotApplicable, "not applicable"},
}

func planBlocked(outcome security.Outcome) bool {
	for _, group := range planSummaryGroups {
		if group.outcome == outcome {
			return false
		}
	}
	return true
}

func (s Streams) writePlanSummary(text *strings.Builder, rows []planRow) {
	counts := make(map[security.Outcome]int)
	blocked := 0
	for _, row := range rows {
		counts[row.outcome]++
		if planBlocked(row.outcome) {
			blocked++
		}
	}
	var parts []string
	for _, group := range planSummaryGroups {
		if counts[group.outcome] > 0 || group.outcome == security.OutcomePlanned {
			parts = append(parts, fmt.Sprintf("%d %s", counts[group.outcome], group.label))
		}
	}
	if blocked > 0 {
		parts = append(parts, fmt.Sprintf("%d %s", blocked, blockedAction))
	}
	if s.TerminalOutput {
		fmt.Fprintf(text, "\n  %s\n", s.style(bold, strings.Join(parts, " · ")))
	} else {
		fmt.Fprintf(text, "\nPlan: %s\n", strings.Join(parts, ", "))
	}
}

func (s Streams) writePlanNotes(text *strings.Builder, notes []planNote) {
	if len(notes) == 0 {
		return
	}
	if s.TerminalOutput {
		fmt.Fprintf(text, "\n%s\n", s.style(bold, "Notes"))
	} else {
		text.WriteString("\nNotes:\n")
	}
	for _, note := range notes {
		if s.TerminalOutput {
			fmt.Fprintf(text, "  %s %s: %s\n", s.style(yellow, "⚠"), note.subject, note.text)
		} else {
			fmt.Fprintf(text, "  - %s: %s\n", note.subject, note.text)
		}
	}
}

// RenderEnablement summarizes every feature and setting outcome, then follow-up
// links. A nil policy means the advisory lookup was skipped.
func (s Streams) RenderEnablement(result security.EnablementResult, policy *security.Policy) error {
	var text strings.Builder
	switch {
	case s.TerminalOutput:
		text.WriteByte('\n')
		title := "Enablement Summary"
		if result.DryRun {
			title = "Dry-run Summary"
		}
		s.heading(&text, title)
		fmt.Fprintf(&text, "%s %s\n", s.style(blue, "ℹ"), result.Repository.Target)
		if result.DryRun {
			fmt.Fprintln(&text, s.style(yellow, "🔍 No changes were made."))
		}
		s.renderOutcomeGroups(&text, result)
	case result.DryRun:
		fmt.Fprintf(&text, "Dry-run summary for %s (no changes were made)\n", result.Repository.Target)
	default:
		fmt.Fprintf(&text, "Enablement summary for %s\n", result.Repository.Target)
	}
	totals := make(map[security.Outcome]int)
	privateReportingOn := false
	for _, feature := range result.Features {
		if !s.TerminalOutput {
			outcome := feature.Outcome()
			totals[outcome]++
			fmt.Fprintf(&text, "  %-25s %s\n", feature.Feature, outcome)
		}
		for _, operation := range feature.Operations {
			if !s.TerminalOutput {
				fmt.Fprintf(&text, "    %-36s %s\n", operation.ID.Label(), operationDetail(operation))
			}
			if operation.ID == security.PrivateReporting &&
				(operation.Outcome == security.OutcomeApplied || operation.Outcome == security.OutcomeAlreadyEnabled) {
				privateReportingOn = true
			}
		}
	}
	if !s.TerminalOutput {
		for _, feature := range result.NotAttempted {
			fmt.Fprintf(&text, "  %-25s not attempted\n", feature)
		}
	}
	if result.Interrupted != nil {
		fmt.Fprintf(&text, "Interrupted: %v\n", result.Interrupted)
	}
	switch {
	case s.TerminalOutput:
		fmt.Fprintf(&text, "\n%s\n", s.style(bold, "Next Steps"))
	case totals[security.OutcomeManaged] == 0 && totals[security.OutcomeNotApplicable] == 0:
		fmt.Fprintf(&text, "\nTotals: %d applied, %d already enabled, %d planned, %d declined, %d partial, %d failed, %d not attempted\n",
			totals[security.OutcomeApplied], totals[security.OutcomeAlreadyEnabled], totals[security.OutcomePlanned],
			totals[security.OutcomeDeclined], totals[security.OutcomePartial], totals[security.OutcomeFailed], len(result.NotAttempted))
	default:
		fmt.Fprintf(&text, "\nTotals: %d applied, %d already enabled, %d planned, %d declined, %d managed by policy, %d not applicable, %d partial, %d failed, %d not attempted\n",
			totals[security.OutcomeApplied], totals[security.OutcomeAlreadyEnabled], totals[security.OutcomePlanned],
			totals[security.OutcomeDeclined], totals[security.OutcomeManaged], totals[security.OutcomeNotApplicable],
			totals[security.OutcomePartial], totals[security.OutcomeFailed], len(result.NotAttempted))
	}

	baseURL := result.Repository.Target.WebURL()
	if !s.TerminalOutput {
		text.WriteByte('\n')
	}
	s.followUp(&text, "Security settings", baseURL+"/settings/security_analysis")
	s.followUp(&text, "Security overview", baseURL+"/security")
	if privateReportingOn {
		s.followUp(&text, "Private reporting", baseURL+"/security/advisories/new")
	}
	if policy != nil {
		switch {
		case policy.State == security.Enabled:
			s.followUp(&text, "Security policy", policy.URL)
		case s.TerminalOutput:
			fmt.Fprintf(&text, "  %s Security policy advisory: %s\n", s.style(yellow, "⚠"), policy.Detail)
		default:
			fmt.Fprintf(&text, "Security policy advisory: %s\n", policy.Detail)
		}
	}
	return writeAll(s.Out, "enablement summary", text.String())
}

func (s Streams) renderOutcomeGroups(text *strings.Builder, result security.EnablementResult) {
	grouped := make(map[security.Outcome][]security.FeatureResult)
	for _, feature := range result.Features {
		outcome := feature.Outcome()
		grouped[outcome] = append(grouped[outcome], feature)
	}
	for _, group := range []struct {
		outcome security.Outcome
		title   string
	}{
		{security.OutcomePlanned, "Would enable"},
		{security.OutcomeApplied, "Applied"},
		{security.OutcomeAlreadyEnabled, "Already enabled"},
		{security.OutcomeManaged, "Managed by policy"},
		{security.OutcomeNotApplicable, "Not applicable"},
		{security.OutcomeDeclined, "Declined"},
		{security.OutcomePartial, "Partial"},
		{security.OutcomeFailed, "Failed"},
	} {
		matches := grouped[group.outcome]
		if len(matches) == 0 {
			continue
		}
		icon, color := outcomeMarker(group.outcome)
		fmt.Fprintf(text, "\n  %s\n", s.style(bold+";"+color, fmt.Sprintf("%s · %d", group.title, len(matches))))
		for _, feature := range matches {
			fmt.Fprintf(text, "    %s %s\n", s.style(color, icon), featureGuidance[feature.Feature].title)
			for _, operation := range feature.Operations {
				if len(feature.Operations) > 1 || operation.Outcome != group.outcome || operation.Err != nil ||
					operation.RunURL != "" || operation.ID == security.PushProtection || operation.ID == security.CodeQLSetup {
					fmt.Fprintf(text, "      %s: %s\n", operation.ID.Label(), operationDetail(operation))
				}
			}
		}
	}
	if len(result.NotAttempted) > 0 {
		fmt.Fprintf(text, "\n  %s\n", s.style(bold, fmt.Sprintf("Not attempted · %d", len(result.NotAttempted))))
		for _, feature := range result.NotAttempted {
			fmt.Fprintf(text, "    %s %s\n", s.style(muted, "⊘"), featureGuidance[feature].title)
		}
	}
}

func operationDetail(operation security.OperationResult) string {
	switch {
	case operation.Outcome == security.OutcomeFailed && operation.Err != nil:
		return "failed: " + operation.Err.Error()
	case operation.Outcome == security.OutcomePlanned:
		return "planned (would enable)"
	case operation.RunURL != "":
		return fmt.Sprintf("%s; configuration accepted, analysis may still be running: %s", operation.Outcome, operation.RunURL)
	default:
		return string(operation.Outcome)
	}
}

// writeAll writes text with one call, treating a short write as failure.
func writeAll(writer io.Writer, what, text string) error {
	written, err := io.WriteString(writer, text)
	if err == nil && written != len(text) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", what, err)
	}
	return nil
}
