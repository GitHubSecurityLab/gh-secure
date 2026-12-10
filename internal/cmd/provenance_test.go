package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/GitHubSecurityLab/gh-secure/internal/github"
	"github.com/GitHubSecurityLab/gh-secure/internal/provenance"
	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/ui"
)

func TestProvenanceCommandContract(t *testing.T) {
	tests := []struct {
		args     []string
		expected int
		called   bool
	}{
		{
			args:     []string{"provenance"},
			expected: 0,
			called:   true,
		},
		{
			args:     []string{"provenance", "--repo", "o/r"},
			expected: 0,
			called:   true,
		},
		{
			args:     []string{"provenance", "--details"},
			expected: 0,
			called:   true,
		},
		{
			args:     []string{"provenance", "assist", "--details", "--workflow", ".github/workflows/release.yml", "--job", "publish", "--consent"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "--help"},
			expected: 0,
			called:   false,
		},
		{
			args:     []string{"provenance", "assist", "--help"},
			expected: 0,
			called:   false,
		},
		{
			args:     []string{"provenance", "--run-limit", "0"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "--run-limit", "5"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"--deep-provenance"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"status", "--deep-provenance"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "--release-limit", "20"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "--repo", "../escape"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "anything"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "--yes"},
			expected: 0,
			called:   true,
		},
		{
			args:     []string{"provenance", "assist", "--yes", "--workflow", ".github/workflows/release.yml", "--job", "publish", "--consent"},
			expected: 2,
			called:   false,
		},
		{
			args:     []string{"provenance", "assist"},
			expected: 2,
			called:   false,
		},
		{
			args: []string{
				"provenance", "assist",
				"--workflow", ".github/workflows/release.yml",
				"--job", "publish",
			},
			expected: 2,
			called:   false,
		},
		{
			args: []string{
				"provenance", "assist",
				"--workflow", ".github/workflows/release.yml",
				"--job", "publish",
				"--consent",
			},
			expected: 0,
			called:   true,
		},
		{
			args: []string{
				"provenance", "assist",
				"--workflow", ".github/workflows/release.yml",
				"--job", "publish",
				"--dry-run",
			},
			expected: 0,
			called:   true,
		},
		{
			args: []string{
				"provenance", "assist",
				"--workflow", "../release.yml",
				"--job", "publish",
				"--consent",
			},
			expected: 2,
			called:   false,
		},
	}
	for _, tt := range tests {
		t.Run(joinArgs(tt.args), func(t *testing.T) {
			called := false
			code, _, errOut := execute(t, tt.args, Dependencies{
				Provenance: func(_ context.Context, options ProvenanceOptions) error {
					called = true
					return nil
				},
			})
			if code != tt.expected || called != tt.called {
				t.Fatalf("code %d called %v, want %d/%v: %s", code, called, tt.expected, tt.called, errOut)
			}
		})
	}
}

func joinArgs(args []string) string {
	return strings.Join(args, " ")
}

func TestDefaultChecksShareResolvedTarget(t *testing.T) {
	for _, args := range [][]string{nil, {"status"}} {
		resolutions, checks := 0, 0
		target := repository.Target{Host: "example.ghe.com", Owner: "o", Name: "r"}
		check := func(ctx context.Context) error {
			got, ok := ctx.Value(targetContextKey{}).(repository.Target)
			if !ok || got != target {
				t.Fatalf("shared target missing: %+v", got)
			}
			checks++
			return nil
		}
		code, _, _ := execute(t, args, Dependencies{
			Resolve: func(context.Context, string) (repository.Target, error) {
				resolutions++
				return target, nil
			},
			Enable:        func(ctx context.Context, _ EnableOptions) error { return check(ctx) },
			Status:        func(ctx context.Context, _ StatusOptions) error { return check(ctx) },
			WorkflowCheck: func(ctx context.Context, _ StatusOptions) error { return check(ctx) },
		})
		if code != 0 || resolutions != 1 || checks != 2 {
			t.Fatalf("exit %d resolutions %d checks %d", code, resolutions, checks)
		}
	}
}

func TestProvenanceOperationalFailure(t *testing.T) {
	code, _, _ := execute(t, []string{"provenance"}, Dependencies{
		Provenance: func(context.Context, ProvenanceOptions) error { return errors.New("incomplete") },
	})
	if code != 1 {
		t.Fatalf("got exit %d", code)
	}
}

func TestNormalCommandsCheckWorkflowConfigurationWithoutRuntimeInspection(t *testing.T) {
	tests := []struct {
		args []string
		want bool
	}{
		{
			args: nil,
			want: true,
		},
		{
			args: []string{"--dry-run"},
			want: true,
		},
		{
			args: []string{"status"},
			want: true,
		},
		{
			args: []string{"dependabot"},
			want: false,
		},
		{
			args: []string{"--help"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(joinArgs(tt.args), func(t *testing.T) {
			called := false
			code, _, _ := execute(t, tt.args, Dependencies{
				Enable: func(context.Context, EnableOptions) error { return nil },
				Status: func(context.Context, StatusOptions) error { return nil },
				WorkflowCheck: func(context.Context, StatusOptions) error {
					called = true
					return errors.New("configuration requires review")
				},
				Provenance: func(context.Context, ProvenanceOptions) error {
					t.Fatal("default commands must not enumerate runtime artifacts or invoke assistance")
					return nil
				},
			})
			if called != tt.want || tt.want && code != 1 || !tt.want && code != 0 {
				t.Fatalf("called %v exit %d", called, code)
			}
		})
	}
}

var testTarget = repository.Target{Host: "github.com", Owner: "o", Name: "r"}

func TestReportedFailuresAreNotRepeatedAsDiagnostics(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		wantOut string
	}{
		{"reported only", errors.Join(reportedError{errProvenanceNotSetUp}, reportedError{errIncompleteCoverage}), ""},
		{"other failures still shown", errors.Join(reportedError{errProvenanceNotSetUp}, errors.New("settings failed")), "settings failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, errOut := execute(t, []string{"provenance"}, Dependencies{
				Provenance: func(context.Context, ProvenanceOptions) error { return tt.err },
			})
			if code != 1 || strings.Contains(errOut, errProvenanceNotSetUp.Error()) || !strings.Contains(errOut, tt.wantOut) ||
				(tt.wantOut == "") != (errOut == "") {
				t.Fatalf("exit %d diagnostics %q", code, errOut)
			}
			if !errors.Is(tt.err, errProvenanceNotSetUp) {
				t.Fatal("reported failures must stay matchable")
			}
		})
	}
}

func TestConfiguredProvenanceSkipsAssistance(t *testing.T) {
	// No consent, selected workflow, or checkout is needed once configuration exists.
	// Reaching the assistance path would fail this test before any model call.
	var output bytes.Buffer
	err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{Assist: true},
		testTarget, provenance.WorkflowScan{SHA: strings.Repeat("a", 40)},
		[]provenance.ConfigurationFinding{{State: provenance.StateConfigured}})
	if err != nil || !strings.Contains(output.String(), "is set up") {
		t.Fatalf("output %s error %v", output.String(), err)
	}
}

func TestProvenanceIsNotSetUpWithoutAnAttestationStep(t *testing.T) {
	for name, findings := range map[string][]provenance.ConfigurationFinding{
		"no publishing steps":   nil,
		"possible publishing":   {{State: provenance.StateReview}},
		"unrecognized run step": {{State: provenance.StateReview, Unrecognized: true}},
	} {
		var output bytes.Buffer
		err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{},
			testTarget, provenance.WorkflowScan{SHA: strings.Repeat("a", 40)}, findings)
		if !errors.Is(err, errProvenanceNotSetUp) || !strings.Contains(output.String(), "isn't set up") {
			t.Fatalf("%s: output %s error %v", name, output.String(), err)
		}
	}
	var output bytes.Buffer
	err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{},
		testTarget, provenance.WorkflowScan{SHA: strings.Repeat("a", 40)},
		[]provenance.ConfigurationFinding{{State: provenance.StateReview}, {
			State: provenance.StateMissing, Kind: provenance.KindOCI, Publisher: "docker/build-push-action@v6",
		}})
	if !errors.Is(err, errProvenanceNotSetUp) || !strings.Contains(output.String(), "Fix:") {
		t.Fatalf("output %s error %v", output.String(), err)
	}
}

func TestSkippedWorkflowEntriesAreNotClean(t *testing.T) {
	var output bytes.Buffer
	scan := provenance.WorkflowScan{
		SHA:     strings.Repeat("a", 40),
		Skipped: []provenance.SkippedWorkflow{{Entry: ".github/workflows/linked.yml", Reason: "entry type \"symlink\" is not inspected"}},
	}
	err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{}, testTarget, scan, nil)
	if !errors.Is(err, errIncompleteCoverage) || !errors.Is(err, errProvenanceNotSetUp) || !strings.Contains(output.String(), ".github/workflows/linked.yml: entry type") {
		t.Fatalf("output %s error %v", output.String(), err)
	}
}

func TestDryRunDoesNotInvokeAssistance(t *testing.T) {
	var output bytes.Buffer
	err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{Assist: true, DryRun: true},
		testTarget, provenance.WorkflowScan{SHA: strings.Repeat("a", 40)},
		[]provenance.ConfigurationFinding{{State: provenance.StateMissing}})
	if !errors.Is(err, errProvenanceNotSetUp) || !strings.Contains(output.String(), "Fix:") {
		t.Fatalf("output %s error %v", output.String(), err)
	}
}

func TestPatchPreviewEscapesTerminalControls(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := printPatch(ui.Streams{Out: &out, ErrOut: &errOut}, "+      - name: \x1b]52;c;ZXZpbA==\x07\n"); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(out.String(), "\x1b\x07") || !strings.Contains(out.String(), `\x1b]52;c;ZXZpbA==\x07`) ||
		!strings.Contains(errOut.String(), "cannot be applied verbatim") {
		t.Fatalf("out %q err %q", out.String(), errOut.String())
	}
}

func TestDetailsFlagListsUnrecognizedSteps(t *testing.T) {
	var details bool
	code, _, errOut := execute(t, []string{"provenance", "--details"}, Dependencies{
		Provenance: func(_ context.Context, options ProvenanceOptions) error {
			details = options.Details
			return nil
		},
	})
	if code != 0 || !details {
		t.Fatalf("exit %d details %v: %s", code, details, errOut)
	}
	findings := []provenance.ConfigurationFinding{{
		Workflow: ".github/workflows/ci.yml", Job: "test", Command: "pytest",
		State: provenance.StateReview, Unrecognized: true,
	}}
	for _, listed := range []bool{false, true} {
		var output bytes.Buffer
		err := handleWorkflowSources(t.Context(), ui.Streams{Out: &output}, ProvenanceOptions{Details: listed},
			testTarget, provenance.WorkflowScan{SHA: strings.Repeat("a", 40)}, findings)
		if !errors.Is(err, errProvenanceNotSetUp) || strings.Contains(output.String(), "pytest") != listed {
			t.Fatalf("details %v output %s error %v", listed, output.String(), err)
		}
	}
}

type modelFunc func(context.Context, string) ([]byte, error)

func (f modelFunc) Suggest(ctx context.Context, prompt string) ([]byte, error) { return f(ctx, prompt) }

const prWorkflow = ".github/workflows/release.yml"

const prReleaseWorkflow = `on: push
permissions:
  contents: write
jobs:
  release:
    steps:
      - uses: actions/checkout@pin
      - run: gh release create v1 dist/*
`

func prReleaseDraft() string {
	withPermissions := strings.Replace(prReleaseWorkflow, "  release:\n",
		"  release:\n    permissions:\n      contents: write\n      id-token: write\n      attestations: write\n", 1)
	return withPermissions + "      - name: " + provenance.AttestStepName + "\n        uses: " + provenance.AttestAction +
		"\n        with:\n          subject-path: dist/*\n"
}

// recordingPR fakes every outside effect of the pull request offer.
type recordingPR struct {
	answer    bool
	asked     int
	suggested int
	proposed  []github.WorkflowChange
}

func (r *recordingPR) deps(suggestion string) attestationPR {
	return attestationPR{
		confirm: func(context.Context, int, int) (bool, error) { r.asked++; return r.answer, nil },
		model: modelFunc(func(context.Context, string) ([]byte, error) {
			r.suggested++
			if suggestion == "" {
				return nil, errors.New("model unavailable")
			}
			return json.Marshal(provenance.Suggestion{Workflow: prWorkflow, Content: suggestion})
		}),
		propose: func(_ context.Context, _ repository.Target, change github.WorkflowChange) (github.PullRequest, error) {
			r.proposed = append(r.proposed, change)
			return github.PullRequest{Number: 3, URL: "https://github.com/o/r/pull/3"}, nil
		},
		now: func() time.Time { return time.Unix(1700000000, 0) },
	}
}

func TestAttestationPROffer(t *testing.T) {
	scan := provenance.WorkflowScan{SHA: strings.Repeat("a", 40), Sources: map[string][]byte{prWorkflow: []byte(prReleaseWorkflow)}}
	notSetUp := reportedError{errProvenanceNotSetUp}
	tests := []struct {
		name                     string
		options                  ProvenanceOptions
		canPrompt, answer        bool
		target                   repository.Target
		suggestion               string
		asked, suggested, opened int
		wantErr                  error
	}{
		{name: "declined", canPrompt: true, asked: 1, wantErr: errProvenanceNotSetUp},
		{name: "accepted", canPrompt: true, answer: true, suggestion: prReleaseDraft(), asked: 1, suggested: 1, opened: 1},
		{name: "yes skips the question", options: ProvenanceOptions{Yes: true}, suggestion: prReleaseDraft(), suggested: 1, opened: 1},
		{name: "no terminal", wantErr: errProvenanceNotSetUp},
		{name: "dry run", options: ProvenanceOptions{Yes: true, DryRun: true}, wantErr: errProvenanceNotSetUp},
		{name: "enterprise host", options: ProvenanceOptions{Yes: true},
			target: repository.Target{Host: "github.example.com", Owner: "o", Name: "r"}, wantErr: errProvenanceNotSetUp},
		{name: "nothing drafted", options: ProvenanceOptions{Yes: true}, suggested: 1, wantErr: errNothingDrafted},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			target := testTarget
			if test.target.Host != "" {
				target = test.target
			}
			var out, errOut bytes.Buffer
			fake := &recordingPR{answer: test.answer}
			err := offerAttestationPR(t.Context(), ui.Streams{Out: &out, ErrOut: &errOut, CanPrompt: test.canPrompt},
				test.options, target, "main", scan, notSetUp, fake.deps(test.suggestion))
			if !errors.Is(err, test.wantErr) || (test.wantErr == nil) != (err == nil) {
				t.Fatalf("error %v, want %v", err, test.wantErr)
			}
			if fake.asked != test.asked || fake.suggested != test.suggested || len(fake.proposed) != test.opened {
				t.Fatalf("asked %d suggested %d opened %d", fake.asked, fake.suggested, len(fake.proposed))
			}
			if test.opened == 0 {
				return
			}
			change := fake.proposed[0]
			if change.BaseSHA != scan.SHA || change.Base != "main" || change.Branch != "gh-secure/build-provenance-1700000000" ||
				change.Files[prWorkflow] != prReleaseDraft() || !strings.Contains(change.Body, "`release`") ||
				!strings.Contains(out.String(), "https://github.com/o/r/pull/3") {
				t.Fatalf("change %+v output %s", change, out.String())
			}
		})
	}
}
