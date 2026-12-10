package provenance

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const originalImageWorkflow = `name: Release
on: push
permissions:
  contents: read
  packages: write
jobs:
  publish:
    steps:
      - uses: actions/checkout@pin
      - name: Image
        id: image
        uses: docker/build-push-action@pin
        with:
          push: true
          tags: ghcr.io/o/r:v1
`

func proposedImageWorkflow() string {
	const jobPermissions = `  publish:
    permissions:
      contents: read
      packages: write
      id-token: write
      attestations: write
`
	const attestationStep = `      - name: STEP_NAME
        uses: ACTION_PIN
        with:
          subject-name: ghcr.io/o/r
          subject-digest: ${{ steps.image.outputs.digest }}
          push-to-registry: true
`
	withPermissions := strings.Replace(originalImageWorkflow, "  publish:\n", jobPermissions, 1)
	step := strings.NewReplacer("ACTION_PIN", AttestAction, "STEP_NAME", AttestStepName).Replace(attestationStep)
	return withPermissions + step
}

// mustPlan returns the attestation step assist would request for source.
func mustPlan(t *testing.T, source string, target WorkflowTarget) attestationPlan {
	t.Helper()
	plan, err := localAssistancePlan([]byte(source), target, "o/r")
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestAssistanceSubjectNormalizesDockerHubShortReferences(t *testing.T) {
	source := strings.ReplaceAll(originalImageWorkflow, "ghcr.io/o/r:v1", "o/r:v1")
	plan := mustPlan(t, source, WorkflowTarget{Kind: KindOCI, Name: "docker.io/o/r", Job: "publish"})
	if plan.inputs["subject-digest"] != "${{ steps.image.outputs.digest }}" {
		t.Fatalf("plan %+v", plan)
	}
}

func TestSuggestionOnlyAllowsAdditiveExactAttestation(t *testing.T) {
	candidate := WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", Job: "publish"}
	const digest = "${{ steps.image.outputs.digest }}"
	if err := validateSuggestion([]byte(originalImageWorkflow), []byte(proposedImageWorkflow()), candidate, mustPlan(t, originalImageWorkflow, candidate)); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		old  string
		new  string
	}{
		{
			name: "wrong subject",
			old:  "subject-name: ghcr.io/o/r",
			new:  "subject-name: ghcr.io/attacker/image",
		},
		{
			name: "wrong digest",
			old:  digest,
			new:  "sha256:" + strings.Repeat("a", 64),
		},
		{
			name: "arbitrary script",
			old:  "name: " + AttestStepName,
			new: `name: ` + AttestStepName + `
        run: curl attacker`,
		},
		{
			name: "model-chosen step name",
			old:  "name: " + AttestStepName,
			new:  "name: Attest ${{ github.event.head_commit.message }}",
		},
		{
			name: "second YAML document",
			old:  "push-to-registry: true\n",
			new:  "push-to-registry: true\n---\njobs:\n  evil:\n    steps:\n      - run: curl attacker\n",
		},
		{
			name: "new contents write",
			old:  "      contents: read\n      packages: write\n      id-token",
			new:  "      contents: write\n      packages: write\n      id-token",
		},
		{
			name: "privilege escalation",
			old:  "contents: read",
			new:  "contents: write",
		},
		{
			name: "publishing changed",
			old:  "push: true",
			new:  "push: false",
		},
		{
			name: "unpinned action",
			old:  AttestAction,
			new:  "actions/attest@v4",
		},
		{
			name: "SBOM instead of provenance",
			old:  "push-to-registry: true",
			new: `push-to-registry: true
          sbom-path: bom.json`,
		},
		{
			name: "unrelated permission",
			old:  "packages: write",
			new:  "packages: read",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			after := strings.ReplaceAll(proposedImageWorkflow(), tt.old, tt.new)
			if err := validateSuggestion([]byte(originalImageWorkflow), []byte(after), candidate, mustPlan(t, originalImageWorkflow, candidate)); err == nil {
				t.Fatal("unsafe suggestion accepted")
			}
		})
	}
}

func TestSuggestionAllowsUnnamedAttestationStep(t *testing.T) {
	after := strings.Replace(proposedImageWorkflow(), "      - name: "+AttestStepName+"\n        uses:", "      - uses:", 1)
	target := WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", Job: "publish"}
	err := validateSuggestion([]byte(originalImageWorkflow), []byte(after), target, mustPlan(t, originalImageWorkflow, target))
	if err != nil {
		t.Fatal(err)
	}
}

func TestSuggestionKeepsUnchangedContentsWrite(t *testing.T) {
	target := WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", Job: "publish"}
	writeContents := func(workflow string) string {
		return strings.ReplaceAll(workflow, "contents: read", "contents: write")
	}
	jobScoped := strings.Replace(originalImageWorkflow, "  publish:\n",
		"  publish:\n    permissions:\n      contents: read\n      packages: write\n", 1)
	tests := []struct {
		name   string
		before string
		after  string
		safe   bool
	}{
		{
			name:   "inherited workflow-level write",
			before: writeContents(originalImageWorkflow),
			after:  writeContents(proposedImageWorkflow()),
			safe:   true,
		},
		{
			name:   "job-level write",
			before: writeContents(jobScoped),
			after:  writeContents(strings.Replace(proposedImageWorkflow(), "permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1)),
			safe:   true,
		},
		{
			name:   "escalated from read",
			before: originalImageWorkflow,
			after:  writeContents(proposedImageWorkflow()),
		},
		{
			name:   "added where absent",
			before: strings.Replace(originalImageWorkflow, "  contents: read\n", "", 1),
			after: strings.Replace(strings.Replace(proposedImageWorkflow(), "  contents: read\n", "", 1),
				"      contents: read\n", "      contents: write\n", 1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateSuggestion([]byte(tt.before), []byte(tt.after), target, mustPlan(t, tt.before, target))
			if tt.safe && err != nil {
				t.Fatalf("unchanged permission rejected: %v", err)
			}
			if !tt.safe && err == nil {
				t.Fatal("contents write escalation accepted")
			}
		})
	}
}

func TestAssistanceAttestsUnderThePublishersCondition(t *testing.T) {
	const condition = "        if: github.ref == 'refs/heads/main'\n"
	jobConditional := strings.Replace(originalImageWorkflow, "  publish:\n", "  publish:\n    if: github.event_name == 'push'\n", 1)
	stepConditional := strings.Replace(originalImageWorkflow, "        id: image\n", "        id: image\n"+condition, 1)
	target := WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", Job: "publish"}
	attestation := "      - name: " + AttestStepName + "\n"
	tests := []struct {
		name, before, after string
		safe                bool
	}{
		{
			name:   "job condition covers the new step",
			before: jobConditional,
			after:  strings.Replace(proposedImageWorkflow(), "  publish:\n", "  publish:\n    if: github.event_name == 'push'\n", 1),
			safe:   true,
		},
		{
			name:   "step condition copied",
			before: stepConditional,
			after:  strings.Replace(strings.Replace(proposedImageWorkflow(), "        id: image\n", "        id: image\n"+condition, 1), attestation, attestation+condition, 1),
			safe:   true,
		},
		{
			name:   "step condition dropped",
			before: stepConditional,
			after:  strings.Replace(proposedImageWorkflow(), "        id: image\n", "        id: image\n"+condition, 1),
		},
		{
			name:   "condition invented",
			before: originalImageWorkflow,
			after:  strings.Replace(proposedImageWorkflow(), attestation, attestation+condition, 1),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := AssistanceTarget([]byte(tt.before), ".github/workflows/release.yml", "publish", strings.Repeat("a", 40), "o/r"); err != nil {
				t.Fatalf("conditional publisher declined: %v", err)
			}
			err := validateSuggestion([]byte(tt.before), []byte(tt.after), target, mustPlan(t, tt.before, target))
			if tt.safe != (err == nil) {
				t.Fatalf("safe=%v error %v", tt.safe, err)
			}
		})
	}
}

func TestSuggestionPreservesExistingSBOMAttestation(t *testing.T) {
	const sbomTemplate = `      - name: Keep existing SBOM attestation
        uses: ACTION_PIN
        with:
          subject-name: ghcr.io/o/r
          subject-digest: ${{ steps.image.outputs.digest }}
          sbom-path: sbom.spdx.json
`
	sbom := strings.Replace(sbomTemplate, "ACTION_PIN", AttestAction, 1)
	before := originalImageWorkflow + sbom
	after := proposedImageWorkflow() + sbom
	target := WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", Job: "publish"}

	if err := validateSuggestion([]byte(before), []byte(after), target, mustPlan(t, before, target)); err != nil {
		t.Fatalf("additive provenance suggestion rejected with existing SBOM: %v", err)
	}
	for _, tt := range []struct {
		name  string
		after string
	}{
		{
			name:  "existing SBOM removed",
			after: proposedImageWorkflow(),
		},
		{
			name:  "existing SBOM changed",
			after: strings.Replace(after, "sbom-path: sbom.spdx.json", "sbom-path: other.json", 1),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateSuggestion([]byte(before), []byte(tt.after), target, mustPlan(t, before, target)); err == nil {
				t.Fatal("suggestion changed the existing SBOM behavior")
			}
		})
	}
}

type modelFunc func(context.Context, string) ([]byte, error)

func (f modelFunc) Suggest(ctx context.Context, prompt string) ([]byte, error) { return f(ctx, prompt) }

func fixtureCheckout(t *testing.T) (string, WorkflowTarget) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(context.Background(), "git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "--quiet")
	run("config", "user.email", "fixture@example.invalid")
	run("config", "user.name", "Fixture")
	run("config", "commit.gpgsign", "false")
	run("remote", "add", "origin", "https://github.com/o/r.git")
	if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := ".github/workflows/release.yml"
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(file)), []byte(originalImageWorkflow), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "--quiet", "-m", "fixture")
	return dir, WorkflowTarget{Kind: KindOCI, Name: "ghcr.io/o/r", SHA: run("rev-parse", "HEAD"), Workflow: file, Job: "publish"}
}

func TestAssistancePrintsUnappliedPatchAndPreservesCheckout(t *testing.T) {
	dir, candidate := fixtureCheckout(t)
	model := modelFunc(func(_ context.Context, prompt string) ([]byte, error) {
		if !strings.Contains(prompt, AttestAction) || !strings.Contains(prompt, "untrusted") {
			t.Fatal("missing bounded instruction context")
		}
		return json.Marshal(Suggestion{Workflow: candidate.Workflow, Content: proposedImageWorkflow()})
	})
	patch, err := Assist(context.Background(), dir, "o/r", candidate, model)
	if err != nil || !strings.Contains(patch, "+++ b/"+candidate.Workflow) {
		t.Fatalf("%s %v", patch, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(candidate.Workflow)))
	if err != nil || string(data) != originalImageWorkflow {
		t.Fatal("checkout was edited")
	}
	check := exec.CommandContext(context.Background(), "git", "apply", "--check", "-")
	check.Dir = dir
	check.Stdin = strings.NewReader(patch)
	if out, err := check.CombinedOutput(); err != nil {
		t.Fatalf("patch is not applicable: %s %v", out, err)
	}
}

func TestAssistanceRunsFromCheckoutSubdirectory(t *testing.T) {
	dir, candidate := fixtureCheckout(t)
	model := modelFunc(func(context.Context, string) ([]byte, error) {
		return json.Marshal(Suggestion{Workflow: candidate.Workflow, Content: proposedImageWorkflow()})
	})
	patch, err := Assist(t.Context(), filepath.Join(dir, ".github", "workflows"), "o/r", candidate, model)
	if err != nil || !strings.Contains(patch, "+++ b/"+candidate.Workflow) {
		t.Fatalf("%s %v", patch, err)
	}
}

func TestAssistanceDirtyOrMismatchedCheckoutNeverCallsModel(t *testing.T) {
	for _, mode := range []string{"dirty", "revision", "repository", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			dir, candidate := fixtureCheckout(t)
			repo := "o/r"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "dirty":
				if err := os.WriteFile(filepath.Join(dir, "untracked"), []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "revision":
				candidate.SHA = strings.Repeat("b", 40)
			case "repository":
				repo = "o/other"
			case "cancelled":
				cancel()
			}
			_, err := Assist(ctx, dir, repo, candidate, modelFunc(func(context.Context, string) ([]byte, error) {
				t.Fatal("unsafe context invoked model")
				return nil, nil
			}))
			if err == nil {
				t.Fatal("unsafe context accepted")
			}
		})
	}
}

func TestAssistanceRejectsInvalidModelResponsesAndFailures(t *testing.T) {
	tests := []struct {
		name   string
		output string
	}{
		{
			name:   "wrong workflow",
			output: `{"Workflow":"wrong","Content":"x"}`,
		},
		{
			name:   "missing fields",
			output: `{}`,
		},
		{
			name:   "invalid JSON",
			output: `not json`,
		},
		{
			name: "trailing content",
			output: `{
				"Workflow": ".github/workflows/release.yml",
				"Content": "invalid"
			} trailing`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir, candidate := fixtureCheckout(t)
			model := modelFunc(func(context.Context, string) ([]byte, error) {
				return []byte(tt.output), nil
			})

			_, err := Assist(t.Context(), dir, "o/r", candidate, model)
			if err == nil {
				t.Fatalf("accepted %q", tt.output)
			}
		})
	}
}

func TestModelEnvironmentDoesNotGrantAmbientApproval(t *testing.T) {
	env := modelEnvironment([]string{
		"PATH=/bin",
		"COPILOT_ALLOW_ALL=true",
		"COPILOT_AGENT=evil",
		"NODE_OPTIONS=--require=evil",
		"GH_TOKEN=credential",
	})
	if strings.Contains(strings.Join(env, "\n"), "ALLOW_ALL") || strings.Contains(strings.Join(env, "\n"), "NODE_OPTIONS") || len(env) != 2 {
		t.Fatalf("unexpected environment %v", env)
	}
}

func TestCopilotCommandIsolatesExecutableUserConfiguration(t *testing.T) {
	dir := t.TempDir()
	command, err := copilotCommand(t.Context(), "copilot", "fixture prompt", dir, []string{
		"HOME=/user-home",
		"COPILOT_HOME=/user-hooks",
		"GH_TOKEN=fixture-token",
		"COPILOT_ALLOW_ALL=true",
		"NODE_OPTIONS=--require=user-code",
	})
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(dir, "copilot-home")
	var settings struct {
		DisableAllHooks bool `json:"disableAllHooks"`
		IDE             struct {
			AutoConnect bool `json:"autoConnect"`
		} `json:"ide"`
	}
	raw, err := os.ReadFile(filepath.Join(config, "settings.json"))
	if err != nil || json.Unmarshal(raw, &settings) != nil || !settings.DisableAllHooks || settings.IDE.AutoConnect {
		t.Fatalf("unsafe Copilot settings: %s (%v)", raw, err)
	}
	environment := strings.Join(command.Env, "\n")
	if !strings.Contains(environment, "COPILOT_HOME="+config) ||
		strings.Contains(environment, "/user-hooks") || strings.Contains(environment, "ALLOW_ALL") ||
		strings.Contains(environment, "NODE_OPTIONS") || !strings.Contains(environment, "GH_TOKEN=fixture-token") {
		t.Fatal("ambient executable configuration or approvals reached Copilot")
	}
	if command.Dir != dir {
		t.Fatalf("unexpected working directory %q", command.Dir)
	}
	for _, arg := range command.Args {
		if strings.Contains(arg, "fixture prompt") || arg == "--prompt" || arg == "-p" {
			t.Fatalf("prompt exposed in argv: %q", command.Args)
		}
	}
	denyRules := []string{"--deny-tool", "shell", "read", "write", "memory", "url"}
	denyIndex := slices.Index(command.Args, "--deny-tool")
	if denyIndex < 0 || len(command.Args) < denyIndex+len(denyRules) ||
		!slices.Equal(command.Args[denyIndex:denyIndex+len(denyRules)], denyRules) ||
		slices.Contains(command.Args, "--deny-tool=*") {
		t.Fatal("expected documented tool permission kinds instead of an unsupported wildcard rule")
	}
	if format := slices.Index(command.Args, "--output-format"); format < 0 || format+1 >= len(command.Args) || command.Args[format+1] != "json" {
		t.Fatal("expected JSONL output; text output is hard-wrapped and corrupts JSON responses")
	}
	for _, flag := range []string{
		"--available-tools=",
		"--disable-builtin-mcps",
		"--no-custom-instructions",
		"--no-ask-user",
		"--no-auto-update",
	} {
		found := false
		for _, arg := range command.Args {
			found = found || arg == flag
		}
		if !found {
			t.Fatalf("missing isolation flag %s", flag)
		}
	}
}

func TestCopilotModelSendsPromptOnStdin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Copilot binary is a POSIX shell script")
	}
	bin, record := t.TempDir(), t.TempDir()
	script := `#!/bin/sh
printf '%s\n' "$@" > "$HOME/args"
cat > "$HOME/stdin"
printf '%s\n' '{"type":"assistant.message","data":{"content":"ok"}}'
`
	if err := os.WriteFile(filepath.Join(bin, "copilot"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", record)

	const prompt = "fixture workflow: secret-looking ${{ github.token }}"
	response, err := CopilotModel{}.Suggest(t.Context(), prompt)
	if err != nil || string(response) != "ok" {
		t.Fatalf("response %q error %v", response, err)
	}
	stdin, err := os.ReadFile(filepath.Join(record, "stdin"))
	if err != nil || string(stdin) != prompt {
		t.Fatalf("stdin %q error %v", stdin, err)
	}
	args, err := os.ReadFile(filepath.Join(record, "args"))
	if err != nil || strings.Contains(string(args), "fixture workflow") {
		t.Fatalf("prompt reached argv: %q error %v", args, err)
	}
}

func TestCopilotResponseUsesFinalAssistantMessageFromJSONL(t *testing.T) {
	long := `{"Workflow":"w.yml","Content":"` + strings.Repeat("x", 200) + `\n  indented"}`
	event := func(kind string, data any) string {
		line, err := json.Marshal(map[string]any{"type": kind, "data": data})
		if err != nil {
			t.Fatal(err)
		}
		return string(line) + "\n"
	}
	stream := event("session.start", map[string]any{"version": 1}) +
		event("assistant.fusion_phase_completed", map[string]any{"content": "draft"}) +
		event("assistant.message", map[string]any{"content": long, "toolRequests": []any{}}) +
		event("result", nil)
	got, err := copilotResponse([]byte(stream))
	if err != nil || string(got) != long {
		t.Fatalf("got %q, %v", got, err)
	}

	tests := map[string]string{
		"no assistant message": event("session.start", nil),
		"malformed line":       "not json\n",
		"missing content":      event("assistant.message", map[string]any{"toolRequests": []any{}}),
		"tool request":         event("assistant.message", map[string]any{"content": long, "toolRequests": []any{map[string]any{"name": "shell"}}}),
		"oversized":            event("assistant.message", map[string]any{"content": strings.Repeat("x", maxModelResponse+1)}),
	}
	for name, stream := range tests {
		t.Run(name, func(t *testing.T) {
			if got, err := copilotResponse([]byte(stream)); err == nil {
				t.Fatalf("accepted %q", got)
			}
		})
	}
}

const originalReleaseWorkflow = `name: Release
on: push
permissions:
  contents: write
jobs:
  release:
    steps:
      - uses: actions/checkout@pin
      - name: Build
        run: python -m build
      - name: Create GitHub release
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release create "v1" dist/* --generate-notes
`

func proposedReleaseWorkflow(subjectPath string) string {
	const jobPermissions = `  release:
    permissions:
      contents: write
      id-token: write
      attestations: write
`
	withPermissions := strings.Replace(originalReleaseWorkflow, "  release:\n", jobPermissions, 1)
	return withPermissions + "      - name: " + AttestStepName + "\n        uses: " + AttestAction +
		"\n        with:\n          subject-path: " + subjectPath + "\n"
}

func TestReleaseAssistanceAttestsTheReleasedFiles(t *testing.T) {
	const file = ".github/workflows/release.yml"
	sha := strings.Repeat("a", 40)
	target, err := AssistanceTarget([]byte(originalReleaseWorkflow), file, "release", sha, "o/r")
	if err != nil || target.Kind != KindRelease || !slices.Equal(target.Subjects, []string{"dist/*"}) {
		t.Fatalf("target %+v error %v", target, err)
	}
	err = validateSuggestion([]byte(originalReleaseWorkflow), []byte(proposedReleaseWorkflow("dist/*")),
		target, mustPlan(t, originalReleaseWorkflow, target))
	if err != nil {
		t.Fatalf("inherited contents: write rejected: %v", err)
	}

	multiple := strings.Replace(originalReleaseWorkflow, "dist/*", "dist/a.whl dist/b.tar.gz", 1)
	target, err = AssistanceTarget([]byte(multiple), file, "release", sha, "o/r")
	if err != nil {
		t.Fatal(err)
	}
	after := strings.Replace(proposedReleaseWorkflow("|\n            dist/a.whl\n            dist/b.tar.gz"), "dist/*", "dist/a.whl dist/b.tar.gz", 1)
	if err := validateSuggestion([]byte(multiple), []byte(after), target, mustPlan(t, multiple, target)); err != nil {
		t.Fatalf("block subject list rejected: %v", err)
	}
}

func TestReleaseAssistanceRejectsUnsafeSuggestions(t *testing.T) {
	target := WorkflowTarget{Kind: KindRelease, Subjects: []string{"dist/*"}, Job: "release"}
	plan := mustPlan(t, originalReleaseWorkflow, target)
	beforeRelease := strings.Replace(proposedReleaseWorkflow("dist/*"), "      - name: Create GitHub release\n", "", 1)
	beforeRelease = strings.Replace(beforeRelease, "        env:\n          GH_TOKEN: ${{ github.token }}\n        run: gh release create \"v1\" dist/* --generate-notes\n", "", 1)
	beforeRelease += "      - name: Create GitHub release\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: gh release create \"v1\" dist/* --generate-notes\n"
	for name, after := range map[string]string{
		"different files":       proposedReleaseWorkflow("'**'"),
		"before the release":    beforeRelease,
		"escalated permissions": strings.Replace(proposedReleaseWorkflow("dist/*"), "      attestations: write\n", "      attestations: write\n      packages: write\n", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateSuggestion([]byte(originalReleaseWorkflow), []byte(after), target, plan); err == nil {
				t.Fatal("unsafe suggestion accepted")
			}
		})
	}
}

func TestReleaseAssistanceDeclinesFilesItCannotLocate(t *testing.T) {
	for name, source := range map[string]string{
		"changes directory": strings.Replace(originalReleaseWorkflow, "        run: gh release", "        working-directory: pkg\n        run: gh release", 1),
		"dynamic files":     strings.Replace(originalReleaseWorkflow, "dist/*", "dist/${{ env.WHEEL }}", 1),
		"no files":          strings.Replace(originalReleaseWorkflow, " dist/*", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := AssistanceTarget([]byte(source), ".github/workflows/release.yml", "release", strings.Repeat("a", 40), "o/r"); err == nil {
				t.Fatal("release with unlocatable files accepted")
			}
		})
	}
}

func TestPackageAssistanceAttestsTheUploadedFiles(t *testing.T) {
	const file = ".github/workflows/release.yml"
	sha := strings.Repeat("a", 40)
	tests := []struct {
		name, command string
		kind          string
		subjects      []string
		guessed       bool
	}{
		{name: "twine files", command: "twine upload dist/*", kind: KindPyPI, subjects: []string{"dist/*"}},
		{name: "gem file", command: "gem push pkg/app-1.gem", kind: KindGem, subjects: []string{"pkg/app-1.gem"}},
		// Flags after the files might take values, so the files aren't read.
		{name: "nuget flags", command: "dotnet nuget push out/app.1.nupkg --source nuget.org", kind: KindNuGet, subjects: []string{"bin/Release/*.nupkg"}, guessed: true},
		{name: "poetry output", command: "poetry publish --build", kind: KindPyPI, subjects: []string{"dist/*"}, guessed: true},
		{name: "gradle output", command: "./gradlew publish", kind: KindMaven, subjects: []string{"build/libs/*.jar"}, guessed: true},
		{name: "cargo output", command: "cargo publish --locked", kind: KindCrate, subjects: []string{"target/package/*.crate"}, guessed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := strings.Replace(originalReleaseWorkflow, `gh release create "v1" dist/* --generate-notes`, tt.command, 1)
			target, err := AssistanceTarget([]byte(source), file, "release", sha, "o/r")
			if err != nil || target.Kind != tt.kind || !slices.Equal(target.Subjects, tt.subjects) || target.Guessed != tt.guessed {
				t.Fatalf("target %+v error %v", target, err)
			}
			after := strings.Replace(proposedReleaseWorkflow(tt.subjects[0]), `gh release create "v1" dist/* --generate-notes`, tt.command, 1)
			if err := validateSuggestion([]byte(source), []byte(after), target, mustPlan(t, source, target)); err != nil {
				t.Fatalf("additive attestation rejected: %v", err)
			}
		})
	}

	relocated := strings.Replace(originalReleaseWorkflow, `gh release create "v1" dist/* --generate-notes`, "cd pkg && twine upload dist/*", 1)
	if _, err := AssistanceTarget([]byte(relocated), file, "release", sha, "o/r"); err == nil {
		t.Fatal("publisher that changes directory accepted")
	}
}
