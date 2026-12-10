package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/GitHubSecurityLab/gh-secure/internal/provenance"
	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
)

// WorkflowChange proposes new workflow file contents on a new branch.
type WorkflowChange struct {
	// BaseSHA is the commit the contents were derived from; the new commit's parent.
	BaseSHA string
	// Base is the branch the pull request targets.
	Base string
	// Branch is the new branch to create; it must not exist.
	Branch string
	// Files maps workflow paths to their complete new contents.
	Files                map[string]string
	Message, Title, Body string
}

// PullRequest is an opened pull request.
type PullRequest struct {
	Number int    `json:"number"`
	URL    string `json:"html_url"`
}

// BranchCreatedError reports a pull request that failed after its branch was
// pushed, so the user can open it themselves or delete the branch.
type BranchCreatedError struct {
	Branch string
	Err    error
}

func (e *BranchCreatedError) Error() string {
	return fmt.Sprintf("branch %s was created but the pull request was not opened: %v", e.Branch, e.Err)
}

func (e *BranchCreatedError) Unwrap() error { return e.Err }

// ErrWorkflowScope hints at the OAuth scope GitHub requires to change workflow files.
var ErrWorkflowScope = errors.New("changing workflow files needs a token with the workflow scope; run gh auth refresh -s workflow")

var branchName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)

const workflowFileMode = "100644"

// ProposeWorkflowChange commits change.Files as one commit on a new branch
// and opens a pull request into change.Base. Each request is sent once; a
// failure is never retried, so no partial state is duplicated.
func (c *Client) ProposeWorkflowChange(ctx context.Context, target repository.Target, change WorkflowChange) (PullRequest, error) {
	if err := validChange(change); err != nil {
		return PullRequest{}, err
	}
	base := repoPath(target)
	var parent struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if _, err := c.get(ctx, base+"/git/commits/"+change.BaseSHA, &parent, http.StatusOK); err != nil {
		return PullRequest{}, err
	}
	if !objectID(parent.Tree.SHA) {
		return PullRequest{}, errors.New("base commit tree SHA is unavailable")
	}
	type treeFile struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	files := make([]treeFile, 0, len(change.Files))
	for _, file := range sortedPaths(change.Files) {
		files = append(files, treeFile{Path: file, Mode: workflowFileMode, Type: "blob", Content: change.Files[file]})
	}
	var tree, commit struct {
		SHA string `json:"sha"`
	}
	if _, err := c.request(ctx, http.MethodPost, base+"/git/trees",
		map[string]any{"base_tree": parent.Tree.SHA, "tree": files}, &tree, http.StatusCreated); err != nil {
		return PullRequest{}, workflowScopeHint(err)
	}
	if _, err := c.request(ctx, http.MethodPost, base+"/git/commits",
		map[string]any{"message": change.Message, "tree": tree.SHA, "parents": []string{change.BaseSHA}}, &commit, http.StatusCreated); err != nil {
		return PullRequest{}, err
	}
	if !objectID(commit.SHA) {
		return PullRequest{}, errors.New("created commit SHA is unavailable")
	}
	if _, err := c.request(ctx, http.MethodPost, base+"/git/refs",
		map[string]string{"ref": "refs/heads/" + change.Branch, "sha": commit.SHA}, nil, http.StatusCreated); err != nil {
		return PullRequest{}, workflowScopeHint(err)
	}
	var pull PullRequest
	if _, err := c.request(ctx, http.MethodPost, base+"/pulls",
		map[string]string{"title": change.Title, "head": change.Branch, "base": change.Base, "body": change.Body},
		&pull, http.StatusCreated); err != nil {
		return PullRequest{}, &BranchCreatedError{Branch: change.Branch, Err: err}
	}
	return pull, nil
}

func validChange(change WorkflowChange) error {
	if !objectID(change.BaseSHA) || !branchName.MatchString(change.Branch) || change.Base == "" || len(change.Files) == 0 {
		return errors.New("invalid workflow change")
	}
	for file := range change.Files {
		if !provenance.WorkflowPath(file) {
			return fmt.Errorf("invalid workflow path %q", file)
		}
	}
	return nil
}

// workflowScopeHint explains the failure GitHub returns when a token without
// the workflow scope writes under .github/workflows: a 404, 403, or 422 that
// mentions workflows.
func workflowScopeHint(err error) error {
	var failure *api.HTTPError
	if !errors.As(err, &failure) {
		return err
	}
	switch {
	case failure.StatusCode == http.StatusNotFound, failure.StatusCode == http.StatusForbidden && !rateLimited(failure),
		failure.StatusCode == http.StatusUnprocessableEntity && strings.Contains(strings.ToLower(failure.Message), "workflow"):
		return fmt.Errorf("%w: %w", ErrWorkflowScope, err)
	}
	return err
}

func sortedPaths(files map[string]string) []string {
	paths := make([]string, 0, len(files))
	for file := range files {
		paths = append(paths, file)
	}
	slices.Sort(paths)
	return paths
}
