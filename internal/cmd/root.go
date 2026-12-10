// Package cmd builds the command tree and maps execution results to exit codes.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
	"github.com/GitHubSecurityLab/gh-secure/internal/ui"
)

// EnableOptions contains validated command-line input for enablement.
type EnableOptions struct {
	// Repository is an explicit owner/repo target, or empty for later discovery.
	Repository string
	// Features contains unique feature groups in canonical execution order.
	Features []security.Feature
	// ExplicitSelection distinguishes feature arguments from the default selection.
	ExplicitSelection bool
	// Yes bypasses ordinary confirmations, but never the active-ruleset safeguard.
	Yes bool
	// DryRun requests inspection and planning without mutations.
	DryRun bool
}

// StatusOptions contains validated command-line input for repository inspection.
type StatusOptions struct {
	// Repository is an explicit owner/repo target, or empty for later discovery.
	Repository string
}

// Dependencies supplies execution handlers invoked only after input validation.
// A nil handler makes its command fail explicitly as unavailable.
type Dependencies struct {
	// Resolve pins one target for settings and the default workflow check.
	Resolve func(context.Context, string) (repository.Target, error)
	// WorkflowCheck inspects publication configuration without enumerating runs.
	WorkflowCheck func(context.Context, StatusOptions) error
	// Enable handles the selected feature groups and enablement flags.
	Enable func(context.Context, EnableOptions) error
	// Status handles inspection of all six settings checks.
	Status func(context.Context, StatusOptions) error
	// Provenance handles workflow attestation configuration checks and local enablement assistance.
	Provenance func(context.Context, ProvenanceOptions) error
	// Authenticate confirms GitHub CLI credentials for the resolved host before
	// enablement or status makes any request. Nil skips the check.
	Authenticate func(host string) error
}

type invocationError struct {
	err error
}

// Error returns the invalid-invocation diagnostic.
func (e *invocationError) Error() string { return e.err.Error() }

// Unwrap exposes the underlying validation or flag-parsing error.
func (e *invocationError) Unwrap() error { return e.err }

func invalidInvocation(err error) error {
	return &invocationError{err: err}
}

// NewRoot constructs an independent command tree with injected streams and handlers.
// Construction performs no repository discovery or API requests.
func NewRoot(version string, streams ui.Streams, deps Dependencies) *cobra.Command {
	var repo string
	var yes, dryRun bool
	var selected []security.Feature

	root := &cobra.Command{
		Use:           "gh-secure [flags] [feature ...]",
		Short:         "Configure repository security features",
		Long:          helpText(),
		Version:       version,
		SilenceErrors: true,
		SilenceUsage:  true,
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
		Args: func(command *cobra.Command, args []string) error {
			if err := validateRepository(repo, command.Flags().Changed("repo")); err != nil {
				return invalidInvocation(err)
			}
			var err error
			selected, err = security.SelectFeatures(args)
			if err != nil {
				return invalidInvocation(err)
			}
			return nil
		},
		RunE: func(command *cobra.Command, args []string) error {
			if err := command.Context().Err(); err != nil {
				return err
			}
			if deps.Enable == nil {
				return errors.New("enablement execution handler is unavailable; no repository was inspected or changed")
			}
			ctx, err := commandTarget(command.Context(), repo, deps)
			if err != nil {
				return err
			}
			err = deps.Enable(ctx, EnableOptions{
				Repository:        repo,
				Features:          selected,
				ExplicitSelection: len(args) > 0,
				Yes:               yes,
				DryRun:            dryRun,
			})
			if len(args) == 0 && deps.WorkflowCheck != nil && !metadataFailed(ctx) {
				err = errors.Join(err, deps.WorkflowCheck(ctx, StatusOptions{
					Repository: repo,
				}))
			}
			return err
		},
	}
	root.SetIn(streams.In)
	root.SetOut(streams.Out)
	root.SetErr(streams.ErrOut)
	root.SetVersionTemplate("gh-secure {{.Version}}\n")
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return invalidInvocation(err)
	})
	root.PersistentFlags().StringVarP(&repo, "repo", "r", "", "Target owner/repo (default: current repository)")
	root.PersistentFlags().BoolP("version", "v", false, "Print version")
	root.Flags().BoolVarP(&yes, "yes", "y", false, "Bypass ordinary confirmations, never the active-ruleset safeguard")
	root.Flags().BoolVarP(&dryRun, "dry-run", "n", false, "Inspect and preview without mutations")

	statusCommand := &cobra.Command{
		Use:     "status",
		Short:   "Inspect repository settings and workflow provenance configuration",
		Long:    "Inspect six settings checks and default-branch workflow provenance configuration without making changes.\n\nPublic-only checks are not applicable on private/internal repositories and are excluded from totals. Unknown visibility remains unknown. Active rulesets are reported separately and do not count as legacy branch protection. Workflow source inspection does not verify published artifact provenance.",
		Version: version,
		Args: func(command *cobra.Command, args []string) error {
			if len(args) > 0 {
				return invalidInvocation(fmt.Errorf("status does not accept feature selectors or positional arguments: %q", args[0]))
			}
			if err := validateRepository(repo, command.Flags().Changed("repo")); err != nil {
				return invalidInvocation(err)
			}
			return nil
		},
		RunE: func(command *cobra.Command, _ []string) error {
			if err := command.Context().Err(); err != nil {
				return err
			}
			if deps.Status == nil {
				return errors.New("status execution handler is unavailable; no repository was inspected or changed")
			}
			ctx, err := commandTarget(command.Context(), repo, deps)
			if err != nil {
				return err
			}
			err = deps.Status(ctx, StatusOptions{Repository: repo})
			if deps.WorkflowCheck != nil && !metadataFailed(ctx) {
				err = errors.Join(err, deps.WorkflowCheck(ctx, StatusOptions{
					Repository: repo,
				}))
			}
			return err
		},
	}
	root.AddCommand(statusCommand)
	root.AddCommand(provenanceCommand(version, &repo, deps))
	return root
}

type targetContextKey struct{}

// commandTarget pins one authenticated target and one repository metadata
// lookup for the settings handler and the workflow check. The workflow check is
// skipped when that lookup fails, so an access error is reported once.
func commandTarget(ctx context.Context, repo string, deps Dependencies) (context.Context, error) {
	ctx = withSharedMetadata(ctx)
	if deps.Resolve == nil {
		return ctx, nil
	}
	target, err := deps.Resolve(ctx, repo)
	if err != nil {
		return ctx, err
	}
	if deps.Authenticate != nil {
		if err := deps.Authenticate(target.Host); err != nil {
			return ctx, err
		}
	}
	return context.WithValue(ctx, targetContextKey{}, target), nil
}

// Execute runs args, writes diagnostics to streams.ErrOut, and returns an exit code:
// 0 for success, 1 for operational failure or cancellation, and 2 for invalid input.
func Execute(ctx context.Context, args []string, version string, streams ui.Streams, deps Dependencies) int {
	root := NewRoot(version, streams, deps)
	root.SetArgs(append([]string{}, args...))
	err := root.ExecuteContext(ctx)
	if err == nil {
		return 0
	}

	if diagnostic := unreported(err); diagnostic != nil {
		if renderErr := streams.RenderError(diagnostic); renderErr != nil {
			fmt.Fprintln(streams.ErrOut, renderErr)
		}
	}
	var invocation *invocationError
	if errors.As(err, &invocation) {
		fmt.Fprintln(streams.ErrOut, "Run 'gh secure --help' for usage.")
		return 2
	}
	return 1
}

// reportedError is a failure the command's report already explains. The
// command still exits 1, but Execute does not repeat it as a diagnostic.
type reportedError struct{ err error }

func (e reportedError) Error() string { return e.err.Error() }
func (e reportedError) Unwrap() error { return e.err }

// unreported removes reported failures from err, keeping every other
// failure, including those joined with a reported one.
func unreported(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var rest []error
		for _, child := range joined.Unwrap() {
			rest = append(rest, unreported(child))
		}
		return errors.Join(rest...)
	}
	var reported reportedError
	if errors.As(err, &reported) {
		return nil
	}
	return err
}

func validateRepository(repo string, explicit bool) error {
	if !explicit {
		return nil
	}
	return repository.ValidateName(repo)
}

func helpText() string {
	var text strings.Builder
	text.WriteString("Configure security features for one repository.\n\n")
	text.WriteString("Enablement inspects, plans, and confirms every change before writing. Status is read-only.\n\n")
	text.WriteString("Visibility-aware behavior: private vulnerability reporting is public-only. Secret scanning enables push protection only; private/internal repositories require existing base scanning. Enforced or uncertain security configuration control blocks writes.\n\n")
	text.WriteString("Without feature selectors, enablement and status also check whether default-branch workflows configure build provenance attestations.\n")
	text.WriteString("Provenance is set up when a workflow runs actions/attest or actions/attest-build-provenance; otherwise the command exits 1 with guidance.\n")
	text.WriteString("This static check does not verify published artifacts; that belongs to gh attestation verify.\n\n")
	text.WriteString("Features (default: all; selected features run once in this order):\n")
	for _, feature := range security.Features() {
		fmt.Fprintf(&text, "  %-25s (%s)  %s\n", feature.Name, feature.Alias, feature.Description)
	}
	text.WriteString("\n--yes never approves overlapping legacy protection when active rulesets exist.")
	return text.String()
}
