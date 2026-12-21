package ui

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

// TestRenderStatus preserves unknown states, ruleset caveats, paused updates, and host links.
func TestRenderStatus(t *testing.T) {
	var out bytes.Buffer
	report := security.StatusReport{
		Repository: repository.Repository{
			Target:        repository.Target{Host: "github.example.com", Owner: "team", Name: "project"},
			DefaultBranch: "release/security", Visibility: repository.VisibilityPrivate,
			SecretScanning: "enabled",
		},
		Checks: []security.Check{
			{ID: security.LegacyProtection, Label: "Legacy branch protection", Inspection: security.Inspection{State: security.Disabled}},
			{ID: security.PrivateReporting, Label: "Private vulnerability reporting", Inspection: security.Inspection{State: security.NotApplicable, Detail: "public repositories only"}},
			{ID: security.PushProtection, Label: "Secret scanning push protection", Inspection: security.Inspection{State: security.Unknown, Detail: "permissions required"}},
			{ID: security.DependabotAlerts, Label: "Dependabot alerts", Inspection: security.Inspection{State: security.Enabled}},
			{ID: security.DependabotUpdates, Label: "Dependabot security updates", Inspection: security.Inspection{State: security.Enabled, Detail: "security updates are paused"}},
			{ID: security.CodeQLSetup, Label: "CodeQL default setup", Inspection: security.Inspection{State: security.Disabled}},
			{ID: security.ReleaseImmutability, Label: "Immutable releases", Inspection: security.Inspection{
				State: security.Enabled, ManagedBy: "the repository owner", Detail: "enforced by the repository owner",
			}},
		},
		Rulesets: security.Rulesets{Known: true, Active: []string{"organization\npolicy"}},
	}
	if err := (Streams{Out: &out}).RenderStatus(report); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"Summary (6 applicable checks): 3 enabled, 2 disabled, 1 unknown, 0 unsupported\n", "paused",
		"Immutable releases: enforced by the repository owner\n",
		`"organization\npolicy"`, "not proof of default-branch protection",
		"https://github.example.com/team/project/settings/security_analysis",
		"https://github.example.com/team/project/security",
	} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("missing %q from %q", text, out.String())
		}
	}
	if strings.Contains(out.String(), "organization\npolicy") || strings.Contains(out.String(), "Private reporting:") {
		t.Errorf("unsafe ruleset name or unsupported reporting link: %q", out.String())
	}
}

func TestRenderStatusUnknownSecretScanningMetadata(t *testing.T) {
	var out bytes.Buffer
	report := security.StatusReport{
		Repository: repository.Repository{
			Visibility: repository.VisibilityPrivate, SecretScanning: "unexpected\nvalue",
		},
	}
	if err := (Streams{Out: &out}).RenderStatus(report); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Secret scanning: unknown\n") || strings.Contains(out.String(), "unexpected") {
		t.Fatalf("unrecognized metadata was presented as a status: %q", out.String())
	}
}

type failedWriter struct{}

// Write simulates a closed output stream.
func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestRenderStatusErrors surfaces invalid states and output failures.
func TestRenderStatusErrors(t *testing.T) {
	if err := (Streams{Out: failedWriter{}}).RenderStatus(security.StatusReport{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("write failure lost: %v", err)
	}

	report := security.StatusReport{Checks: []security.Check{{Inspection: security.Inspection{State: "invalid"}}}}
	if err := (Streams{Out: io.Discard}).RenderStatus(report); err == nil {
		t.Fatal("invalid inspection state was rendered as a valid result")
	}
}

// TestRenderPartialStatus distinguishes uninspected checks from unknown results.
func TestRenderPartialStatus(t *testing.T) {
	var out bytes.Buffer
	report := security.StatusReport{
		Repository: repository.Repository{
			Target:        repository.Target{Host: "github.com", Owner: "owner", Name: "repo"},
			DefaultBranch: "main",
		},
		Checks: []security.Check{
			{ID: security.CodeQLSetup, Label: "CodeQL default setup", Inspection: security.Inspection{State: security.Enabled}},
		},
	}
	if err := (Streams{Out: &out}).RenderStatus(report); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		"Partial summary: 1 enabled, 0 disabled, 0 unknown, 0 unsupported\n",
		"Inspection incomplete: 1/7 checks completed\n",
	} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("missing %q from %q", text, out.String())
		}
	}
	if strings.Contains(out.String(), "Summary (7 checks)") {
		t.Error("partial inspection was presented as a complete summary")
	}
}

// TestRulesetsSummary pins the exact ruleset annotation for each inspection outcome.
func TestRulesetsSummary(t *testing.T) {
	for _, test := range []struct {
		rulesets security.Rulesets
		want     string
	}{
		{security.Rulesets{Detail: "HTTP 403"}, "unknown; HTTP 403"},
		{security.Rulesets{Known: true}, "0; not proof of default-branch protection"},
		{security.Rulesets{Known: true, Active: []string{"org", "repo"}}, `2 ("org", "repo"); not proof of default-branch protection`},
	} {
		if got := rulesetsSummary(test.rulesets); got != test.want {
			t.Errorf("rulesetsSummary(%+v)=%q; want %q", test.rulesets, got, test.want)
		}
	}
}

func TestRenderStatusTablePlainWhenPiped(t *testing.T) {
	var out bytes.Buffer
	report := security.StatusReport{Checks: []security.Check{
		{ID: security.LegacyProtection, Label: "Legacy branch protection", Inspection: security.Inspection{State: security.Enabled}},
		{ID: security.PushProtection, Label: "Secret scanning push protection", Inspection: security.Inspection{State: security.Unknown}},
	}}
	if err := (Streams{Out: &out}).RenderStatus(report); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"Check", "State", "Legacy branch protection", "enabled", "Secret scanning push protection", "unknown"} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("plain status table missing %q in:\n%s", text, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("piped output contains ANSI color: %q", out.String())
	}
}

func TestRenderTerminalStatusColorsAndAlignsStates(t *testing.T) {
	var out bytes.Buffer
	report := security.StatusReport{Checks: []security.Check{
		{ID: security.LegacyProtection, Label: "Legacy branch protection", Inspection: security.Inspection{State: security.Enabled}},
		{ID: security.PushProtection, Label: "Secret scanning push protection", Inspection: security.Inspection{State: security.Unknown}},
		{ID: security.DependabotAlerts, Label: "Dependabot alerts", Inspection: security.Inspection{State: security.Disabled}},
	}}
	streams := Streams{Out: &out, TerminalOutput: true, ColorEnabled: true}
	if err := streams.RenderStatus(report); err != nil {
		t.Fatal(err)
	}
	styledStates := []string{"\x1b[32menabled\x1b[0m", "\x1b[35munknown\x1b[0m", "\x1b[33mdisabled\x1b[0m"}
	for _, text := range styledStates {
		if !strings.Contains(out.String(), text) {
			t.Errorf("colored status missing %q in:\n%q", text, out.String())
		}
	}
	stripColor := strings.NewReplacer("\x1b[32m", "", "\x1b[35m", "", "\x1b[33m", "", "\x1b[0m", "")
	var stateColumns []int
	for _, line := range strings.Split(out.String(), "\n") {
		for _, state := range styledStates {
			if prefix, ok := strings.CutSuffix(line, state); ok {
				stateColumns = append(stateColumns, len([]rune(stripColor.Replace(prefix))))
			}
		}
	}
	if len(stateColumns) != 3 || stateColumns[0] != stateColumns[1] || stateColumns[0] != stateColumns[2] {
		t.Errorf("status values are not aligned in colored output: columns=%v\n%s", stateColumns, stripColor.Replace(out.String()))
	}
}

func TestOutputColorRequiresTerminalAndUnsetNoColor(t *testing.T) {
	tests := []struct {
		name           string
		terminalOutput bool
		noColorSet     bool
		colorSupported bool
		want           bool
	}{
		{name: "terminal color", terminalOutput: true, colorSupported: true, want: true},
		{name: "piped output", colorSupported: true},
		{name: "NO_COLOR", terminalOutput: true, noColorSet: true, colorSupported: true},
		{name: "unsupported terminal color", terminalOutput: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := outputColorEnabled(test.terminalOutput, test.noColorSet, test.colorSupported); got != test.want {
				t.Errorf("outputColorEnabled()=%t, want %t", got, test.want)
			}
		})
	}
}
