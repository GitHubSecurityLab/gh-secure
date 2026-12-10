package provenance

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// Draft is one workflow file with validated attestation steps added for
// each of Targets. It is a proposal; nothing is written or pushed.
type Draft struct {
	Workflow      string
	Before, After string
	Targets       []WorkflowTarget
}

// DraftFailure is a job assist could not draft, which needs manual guidance.
type DraftFailure struct {
	Workflow, Job string
	Err           error
}

// DraftAttestations asks model for an attestation step in every job of
// sources that assist supports, one job at a time, chaining validated edits
// within a file. A failed job doesn't stop the rest. sources are workflow
// files read at sha, the revision the drafts apply to.
func DraftAttestations(ctx context.Context, sources map[string][]byte, sha, repo string, model Model) ([]Draft, []DraftFailure) {
	var drafts []Draft
	var failures []DraftFailure
	for _, file := range sortedKeys(sources) {
		draft := Draft{Workflow: file, Before: string(sources[file]), After: string(sources[file])}
		for _, jobID := range sortedKeys(AssistableJobs(sources[file], file, sha, repo)) {
			target, content, err := draftJob(ctx, []byte(draft.After), file, jobID, sha, repo, model)
			if err != nil {
				failures = append(failures, DraftFailure{Workflow: file, Job: jobID, Err: err})
				continue
			}
			draft.After = content
			draft.Targets = append(draft.Targets, target)
		}
		if len(draft.Targets) > 0 {
			drafts = append(drafts, draft)
		}
	}
	return drafts, failures
}

// AssistableJobCount is how many jobs DraftAttestations would ask the model about.
func AssistableJobCount(sources map[string][]byte, sha, repo string) (jobs, files int) {
	for file, data := range sources {
		if count := len(AssistableJobs(data, file, sha, repo)); count > 0 {
			jobs += count
			files++
		}
	}
	return jobs, files
}

func draftJob(ctx context.Context, data []byte, file, jobID, sha, repo string, model Model) (WorkflowTarget, string, error) {
	target, err := AssistanceTarget(data, file, jobID, sha, repo)
	if err != nil {
		return target, "", err
	}
	content, err := suggest(ctx, data, target, repo, model)
	return target, content, err
}

func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// AttestationPullRequestTitle names the pull request that proposes drafts.
const AttestationPullRequestTitle = "Add build provenance attestations"

// AttestationPullRequestBody explains drafts to reviewers. Workflow-controlled
// values appear only in code spans, so they can't inject Markdown.
func AttestationPullRequestBody(drafts []Draft, failures []DraftFailure, repo string) string {
	var body strings.Builder
	body.WriteString("Adds build provenance attestations, so anyone can verify that these artifacts were built by this " +
		"repository's workflows from a specific commit.\n\n## Attested\n\n")
	for _, draft := range drafts {
		for _, target := range draft.Targets {
			fmt.Fprintf(&body, "- %s job %s: %s %s\n", codeSpan(draft.Workflow), codeSpan(target.Job), targetWhat(target), targetSubjects(target))
		}
	}
	if len(failures) > 0 {
		body.WriteString("\n## Not drafted\n\nThese jobs still need an attestation step; run `gh secure provenance` for manual guidance.\n\n")
		for _, failure := range failures {
			fmt.Fprintf(&body, "- %s job %s\n", codeSpan(failure.Workflow), codeSpan(failure.Job))
		}
	}
	fmt.Fprintf(&body, "\n## Review\n\n"+
		"- GitHub Copilot drafted each attestation step. `gh secure` checked that every job gains exactly one attestation "+
		"step and the `id-token: write` and `attestations: write` permissions it needs, and that nothing else changed.\n"+
		"- Check that the attested paths match what each job publishes.\n"+
		"- After the next publish, verify an artifact with `gh attestation verify <artifact> --repo %s`.\n", codeSpanText(repo))
	return body.String()
}

func targetWhat(target WorkflowTarget) string {
	if found := detectorFor(target.Kind); found != nil {
		return found.what
	}
	return target.Kind
}

func targetSubjects(target WorkflowTarget) string {
	if target.Kind == KindOCI {
		return codeSpan(target.Name)
	}
	spans := make([]string, len(target.Subjects))
	for i, subject := range target.Subjects {
		spans[i] = codeSpan(subject)
	}
	subjects := strings.Join(spans, ", ")
	if target.Guessed {
		subjects += " (the conventional build output; confirm it matches what the job uploads)"
	}
	return subjects
}

func codeSpan(text string) string {
	return "`" + codeSpanText(text) + "`"
}

func codeSpanText(text string) string {
	flat := strings.NewReplacer("`", "'", "\r", " ", "\n", " ").Replace(text)
	return DisplayField(flat)
}
