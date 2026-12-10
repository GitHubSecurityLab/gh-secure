package provenance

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
