package provenance

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDraftAttestationsContinuesPastFailedJobs(t *testing.T) {
	const releaseFile, imageFile = ".github/workflows/release.yml", ".github/workflows/image.yml"
	sources := map[string][]byte{
		releaseFile:                []byte(originalReleaseWorkflow),
		imageFile:                  []byte(originalImageWorkflow),
		".github/workflows/ci.yml": []byte("jobs:\n  test:\n    steps:\n      - run: go test ./...\n"),
	}
	model := modelFunc(func(_ context.Context, prompt string) ([]byte, error) {
		if strings.Contains(prompt, imageFile) {
			return nil, errors.New("model unavailable")
		}
		return json.Marshal(Suggestion{Workflow: releaseFile, Content: proposedReleaseWorkflow("dist/*")})
	})

	drafts, failures := DraftAttestations(context.Background(), sources, strings.Repeat("a", 40), "o/r", model)
	if len(drafts) != 1 || drafts[0].Workflow != releaseFile || drafts[0].After != proposedReleaseWorkflow("dist/*") ||
		len(drafts[0].Targets) != 1 || drafts[0].Targets[0].Kind != KindRelease {
		t.Fatalf("drafts %+v", drafts)
	}
	if len(failures) != 1 || failures[0].Workflow != imageFile || failures[0].Job != "publish" {
		t.Fatalf("failures %+v", failures)
	}
	if jobs, files := AssistableJobCount(sources, strings.Repeat("a", 40), "o/r"); jobs != 2 || files != 2 {
		t.Fatalf("count %d jobs in %d files", jobs, files)
	}
}

func TestAttestationPullRequestBodyQuotesWorkflowValues(t *testing.T) {
	drafts := []Draft{{Workflow: ".github/workflows/release.yml", Targets: []WorkflowTarget{
		{Kind: KindCrate, Job: "publish`\n# injected", Subjects: []string{"target/package/*.crate"}, Guessed: true},
		{Kind: KindOCI, Job: "image", Name: "ghcr.io/o/r"},
	}}}
	failures := []DraftFailure{{Workflow: ".github/workflows/npm.yml", Job: "npm", Err: errors.New("secret detail")}}
	body := AttestationPullRequestBody(drafts, failures, "o/r")
	for _, want := range []string{
		"`publish' # injected`: crates.io package `target/package/*.crate` (the conventional build output",
		"`image`: container image `ghcr.io/o/r`\n",
		"## Not drafted", "`.github/workflows/npm.yml` job `npm`",
		"gh attestation verify <artifact> --repo o/r",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "\n# injected") || strings.Contains(body, "secret detail") {
		t.Fatalf("body leaks workflow structure or errors:\n%s", body)
	}
}
