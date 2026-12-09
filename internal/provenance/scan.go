package provenance

import (
	"fmt"
	"strings"
)

// SkippedWorkflow is a workflow listing entry that was not inspected.
type SkippedWorkflow struct {
	// Entry is the workflow path, or the listing position when no valid path exists.
	Entry  string
	Reason string
}

// WorkflowScan is the default-branch workflow source coverage of one repository.
type WorkflowScan struct {
	// SHA is the inspected commit; empty when the default branch has no commits.
	SHA     string
	Sources map[string][]byte
	Skipped []SkippedWorkflow
	// Absent is set only when GitHub confirms there are no workflow sources.
	Absent bool
}

// RenderAbsentWorkflows explains a confirmed absence of workflow sources.
func RenderAbsentWorkflows(scan WorkflowScan) string {
	if scan.SHA == "" {
		return "\nWorkflow provenance attestation adoption: the default branch has no commits; no workflows to inspect.\n"
	}
	return fmt.Sprintf("\nWorkflow provenance attestation adoption: no .github/workflows directory at default branch %s; no workflows to inspect.\n",
		displayField(scan.SHA))
}

// RenderSkipped lists workflow entries excluded from inspection.
func RenderSkipped(skipped []SkippedWorkflow) string {
	if len(skipped) == 0 {
		return ""
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Not inspected (%d workflow entries; coverage is incomplete):\n", len(skipped))
	for _, s := range skipped {
		fmt.Fprintf(&out, "  %s: %s\n", displayField(s.Entry), displayField(s.Reason))
	}
	return out.String()
}
