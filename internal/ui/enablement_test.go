package ui

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

// TestFeatureGuidanceCoversRegistry keeps every registered feature's title from
// rendering blank.
func TestFeatureGuidanceCoversRegistry(t *testing.T) {
	for _, feature := range security.Features() {
		guidance := featureGuidance[feature.Name]
		if guidance.title == "" {
			t.Errorf("feature %q lacks guidance: %+v", feature.Name, guidance)
		}
	}
}

func TestRenderTerminalDryRun(t *testing.T) {
	repo := repository.Repository{
		Target:        repository.Target{Host: "github.com", Owner: "owner", Name: "repo"},
		DefaultBranch: "main", Visibility: repository.VisibilityPublic,
	}
	plan, err := security.PlanFeature(security.StatusReport{
		Repository: repo,
		Checks:     []security.Check{{ID: security.PrivateReporting, Inspection: security.Inspection{State: security.Disabled}}},
	}, security.VulnerabilityReporting)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	streams := Streams{Out: &out, TerminalOutput: true, ColorEnabled: true, width: 40}
	if err := streams.RenderPlan([]security.FeaturePlan{plan}, true); err != nil {
		t.Fatal(err)
	}
	assertOutputContains(t, out.String(), strings.Repeat("═", 40)+"\x1b[0m", "DRY RUN", "Security Features to Configure",
		"\x1b[32m▶\x1b[0m \x1b[1mPrivate Vulnerability Reporting (vr)\x1b[0m  — Allow private vulnerability reports",
		"\x1b[2mImmutable Releases (ir)               — skipped\x1b[0m",
		"\x1b[33m▶\x1b[0m Private vulnerability reporting \x1b[2m(vr)\x1b[0m\n    \x1b[33mdisabled\x1b[0m → \x1b[33mwould enable\x1b[0m",
		"1 to enable", "Learn more: "+securityFeaturesDocs)

	out.Reset()
	result := security.EnablementResult{
		Repository: repo, DryRun: true, NotAttempted: []security.Feature{security.CodeScanning},
		Features: []security.FeatureResult{
			{Feature: security.VulnerabilityReporting, Operations: []security.OperationResult{
				{ID: security.PrivateReporting, Outcome: security.OutcomePlanned},
			}},
			{Feature: security.BranchProtection, Operations: []security.OperationResult{
				{ID: security.LegacyProtection, Outcome: security.OutcomeAlreadyEnabled},
			}},
			{Feature: security.Dependabot, Operations: []security.OperationResult{
				{ID: security.DependabotAlerts, Outcome: security.OutcomeAlreadyEnabled},
				{ID: security.DependabotUpdates, Outcome: security.OutcomeFailed, Err: errors.New("permission denied")},
			}},
		},
	}
	if err := streams.RenderEnablement(result, nil); err != nil {
		t.Fatal(err)
	}
	assertOutputContains(t, out.String(), "No changes were made.", "Would enable · 1", "\x1b[33m▶\x1b[0m Private Vulnerability Reporting",
		"Already enabled · 1", "\x1b[32m✓\x1b[0m Branch Protection", "Partial · 1",
		"Dependabot security updates: failed: permission denied", "Not attempted · 1", "Next Steps")
	for _, unexpected := range []string{"Applied ·", "Failed · 0", "Done!", "/security/advisories/new"} {
		if strings.Contains(out.String(), unexpected) {
			t.Errorf("unexpected %q in summary:\n%s", unexpected, out.String())
		}
	}
}

// TestPlanSideEffectsOnlyForPlannedWrites warns about a setting's side effect
// only when that setting itself would be written.
func TestPlanSideEffectsOnlyForPlannedWrites(t *testing.T) {
	const updatesSideEffect = "Dependabot security updates: Dependabot will open pull requests"
	for _, test := range []struct {
		name    string
		updates security.Inspection
		want    bool
	}{
		{"updates planned", security.Inspection{State: security.Disabled}, true},
		{"updates already enabled", security.Inspection{State: security.Enabled}, false},
		{"updates blocked", security.Inspection{State: security.Unknown, Detail: "HTTP 404"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, err := security.PlanFeature(security.StatusReport{
				Repository: repository.Repository{
					Target:        repository.Target{Host: "github.com", Owner: "owner", Name: "repo"},
					DefaultBranch: "main", Visibility: repository.VisibilityPublic,
				},
				Checks: []security.Check{
					{ID: security.DependabotAlerts, Inspection: security.Inspection{State: security.Disabled}},
					{ID: security.DependabotUpdates, Inspection: test.updates},
				},
			}, security.Dependabot)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			if err := (Streams{Out: &out}).RenderPlan([]security.FeaturePlan{plan}, false); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(out.String(), updatesSideEffect); got != test.want {
				t.Errorf("side effect shown=%t; want %t in:\n%s", got, test.want, out.String())
			}
		})
	}
}

func assertOutputContains(t *testing.T, output string, fragments ...string) {
	t.Helper()
	for _, fragment := range fragments {
		if !strings.Contains(output, fragment) {
			t.Errorf("missing %q from:\n%s", fragment, output)
		}
	}
}
