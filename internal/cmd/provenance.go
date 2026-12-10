package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"
	"github.com/spf13/cobra"

	"github.com/GitHubSecurityLab/gh-secure/internal/github"
	"github.com/GitHubSecurityLab/gh-secure/internal/provenance"
	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/ui"
)

// NewWorkflowCheckHandler performs the default source-only configuration check.
func NewWorkflowCheckHandler(streams ui.Streams, resolve func(context.Context, string) (repository.Target, error)) func(context.Context, StatusOptions) error {
	check := NewProvenanceHandler(streams, resolve)
	return func(ctx context.Context, options StatusOptions) error {
		return check(ctx, ProvenanceOptions{Repository: options.Repository})
	}
}

// ProvenanceOptions selects workflow configuration or consented enablement assistance.
type ProvenanceOptions struct {
	Repository, Workflow, Job string
	Assist, Consent, DryRun   bool
	// Details lists every unrecognized run step instead of only counting them.
	Details bool
}

func provenanceCommand(version string, repo *string, deps Dependencies) *cobra.Command {
	var options ProvenanceOptions
	execute := func(assist bool) func(*cobra.Command, []string) error {
		return func(command *cobra.Command, args []string) error {
			if len(args) > 0 {
				return invalidInvocation(errors.New("provenance does not accept positional arguments"))
			}
			if err := validateRepository(*repo, command.Flags().Changed("repo")); err != nil {
				return invalidInvocation(err)
			}
			options.Repository, options.Assist = *repo, assist
			if assist && (!provenance.WorkflowPath(options.Workflow) || options.Job == "") {
				return invalidInvocation(errors.New("assist requires --workflow .github/workflows/file.yml and --job job-id"))
			}
			if assist && !options.Consent && !options.DryRun {
				return invalidInvocation(errors.New("assist requires --consent: the full selected workflow file is sent to GitHub Copilot via the Copilot CLI and uses your Copilot allowance"))
			}
			if deps.Provenance == nil {
				return errors.New("provenance execution handler is unavailable")
			}
			return deps.Provenance(command.Context(), options)
		}
	}
	parent := &cobra.Command{
		Use: "provenance", Short: "Check whether workflows configure build provenance attestations",
		Long: "Read the default branch's workflows for publishing steps and recognizable build provenance attestation configuration.\n\n" +
			"Each publishing step without an attestation is reported with its location and a suggested fix. " +
			"Run steps that aren't recognized as publishing are counted; --details lists them.\n\n" +
			"The check changes no files and does not verify published artifacts; use gh attestation verify for that.",
		Version: version, RunE: execute(false),
	}
	parent.PersistentFlags().BoolVarP(&options.DryRun, "dry-run", "n", false, "Never invoke Copilot; the check itself never changes anything")
	parent.Flags().BoolVar(&options.Details, "details", false, "List every run step that isn't recognized as publishing")
	assist := &cobra.Command{
		Use: "assist", Short: "Print an unapplied Copilot-assisted attestation enablement patch",
		Long: "Suggest attestation steps for a supported Docker publishing job and print a patch for you to review and apply.\n\n" +
			"Run inside a clean checkout of the repository, at its root or any subdirectory. --workflow is the workflow path " +
			"from the repository root, such as .github/workflows/release.yml; --job is the job's key under jobs: in that file.\n\n" +
			"--consent sends the full selected workflow file to GitHub Copilot via the Copilot CLI and uses your Copilot allowance. " +
			"No files are changed.",
		Version: version, RunE: execute(true),
	}
	assist.Flags().StringVar(&options.Workflow, "workflow", "", "Workflow path to extend")
	assist.Flags().StringVar(&options.Job, "job", "", "Publishing job ID")
	assist.Flags().BoolVar(&options.Consent, "consent", false, "Consent to sending the full selected workflow file to GitHub Copilot via the Copilot CLI, using your Copilot allowance")
	parent.AddCommand(assist)
	return parent
}

// NewProvenanceHandler checks source configuration, never published artifacts.
func NewProvenanceHandler(
	streams ui.Streams,
	resolve func(context.Context, string) (repository.Target, error),
) func(context.Context, ProvenanceOptions) error {
	return func(ctx context.Context, options ProvenanceOptions) error {
		target, err := resolve(ctx, options.Repository)
		if err != nil {
			return err
		}
		if err = requireAuthentication(target.Host); err != nil {
			return err
		}
		client, err := github.NewClient(api.ClientOptions{Host: target.Host})
		if err != nil {
			return err
		}
		meta, err := repositoryMetadata(ctx, client, target)
		if err != nil {
			return err
		}
		reader := github.WorkflowReader{Client: client, Target: target}
		scan, err := reader.WorkflowSources(ctx, meta.DefaultBranch)
		if err != nil {
			return fmt.Errorf("workflow attestation configuration: %w", err)
		}
		if scan.Absent {
			return streams.RenderProvenance(ui.ProvenanceReport{Target: target, Scan: scan})
		}
		findings, err := provenance.CheckWorkflowSources(scan.Sources)
		if err != nil {
			return err
		}
		return handleWorkflowSources(ctx, streams, options, target, scan, findings)
	}
}

// errMissingProvenance reports recognized publishers without provenance.
// Review findings alone are informational and do not fail the check.
var errMissingProvenance = errors.New("workflow attestation configuration is missing for recognized publishers")

// errIncompleteCoverage reports workflow entries that were not inspected.
var errIncompleteCoverage = errors.New("some workflow entries were not inspected; publication coverage is incomplete")

func handleWorkflowSources(ctx context.Context, streams ui.Streams, options ProvenanceOptions, target repository.Target, scan provenance.WorkflowScan, findings []provenance.ConfigurationFinding) error {
	report := ui.ProvenanceReport{Target: target, Scan: scan, Findings: findings, Details: options.Details}
	if err := streams.RenderProvenance(report); err != nil {
		return err
	}
	if provenance.Configured(findings) {
		// Configuration anywhere means no enablement work, including no model invocation.
		return nil
	}
	var coverage error
	if len(scan.Skipped) > 0 {
		coverage = reportedError{errIncompleteCoverage}
	}
	if len(findings) == 0 {
		return coverage
	}
	if options.Assist && !options.DryRun {
		return suggestWorkflowPatch(ctx, streams, options, target.Owner+"/"+target.Name, scan.SHA, scan.Sources)
	}
	if hasMissing(findings) {
		return errors.Join(reportedError{errMissingProvenance}, coverage)
	}
	return coverage
}

func hasMissing(findings []provenance.ConfigurationFinding) bool {
	for _, f := range findings {
		if f.State == provenance.StateMissing {
			return true
		}
	}
	return false
}

func suggestWorkflowPatch(ctx context.Context, streams ui.Streams, options ProvenanceOptions, repo, sha string, sources map[string][]byte) error {
	if !options.Consent {
		return errors.New("copilot consent was not provided")
	}
	source, ok := sources[options.Workflow]
	if !ok {
		return errors.New("selected workflow was not found in the default-branch sources")
	}
	target, err := provenance.AssistanceTarget(source, options.Workflow, options.Job, sha, repo)
	if err != nil {
		return err
	}
	directory, err := os.Getwd()
	if err != nil {
		return err
	}
	patch, err := provenance.Assist(ctx, directory, repo, target, provenance.CopilotModel{})
	if err != nil {
		return err
	}
	return printPatch(streams, patch)
}

// printPatch shows the suggestion without letting workflow content control
// the terminal. Escaped content cannot be applied verbatim, so say so.
func printPatch(streams ui.Streams, patch string) error {
	fmt.Fprintln(streams.ErrOut, "Unapplied enablement suggestion only: review the patch, OIDC/attestation permissions and publishing behavior. Then apply, commit and open a PR yourself.")
	safe, escaped := provenance.TerminalSafe(strings.TrimSpace(patch))
	if escaped {
		fmt.Fprintln(streams.ErrOut, "The workflow contains terminal control characters, shown as escapes; this patch cannot be applied verbatim. Edit the workflow directly.")
	}
	_, err := fmt.Fprint(streams.Out, "\n"+safe+"\n")
	return err
}
