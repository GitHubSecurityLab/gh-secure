package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/GitHubSecurityLab/gh-secure/internal/provenance"
	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
)

// WorkflowReader reads workflow source in one resolved repository.
type WorkflowReader struct {
	Client *Client
	Target repository.Target
}

func (r WorkflowReader) read(ctx context.Context, suffix string, dest any) error {
	p := repoPath(r.Target) + suffix
	response, err := r.Client.rest.RequestWithContext(ctx, http.MethodGet, p, nil)
	if err != nil {
		return &requestError{method: http.MethodGet, path: p, cause: err}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: unexpected HTTP %d", p, response.StatusCode)
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return fmt.Errorf("GET %s: response read failed", p)
	}
	if len(data) > limit {
		return fmt.Errorf("GET %s: metadata exceeds 8 MiB limit", p)
	}
	if err := json.Unmarshal(data, dest); err != nil {
		return fmt.Errorf("GET %s: invalid JSON metadata", p)
	}
	return nil
}

const (
	workflowDirectory = ".github/workflows"
	// maxWorkflowListing is the contents API directory listing limit; a listing
	// this large may be truncated.
	maxWorkflowListing = 1000
	maxWorkflowSources = 100
)

// errUnsupportedWorkflowSource marks a listed workflow whose content cannot be inspected.
var errUnsupportedWorkflowSource = errors.New("workflow source is unsupported or exceeds 1 MiB")

// WorkflowSources pins a default-branch scan without reading Actions run history.
// Finding adoption deliberately stops retrieval before complete workflow coverage.
// Absence is reported only when GitHub confirms it; an unexplained 404 is an error.
func (r WorkflowReader) WorkflowSources(ctx context.Context, branch string) (provenance.WorkflowScan, error) {
	var commit struct {
		SHA    string `json:"sha"`
		Commit struct {
			Tree struct {
				SHA string `json:"sha"`
			} `json:"tree"`
		} `json:"commit"`
	}
	if err := r.read(ctx, "/commits/"+url.PathEscape(branch), &commit); err != nil {
		if emptyRepository(err) {
			return provenance.WorkflowScan{Absent: true}, nil
		}
		return provenance.WorkflowScan{}, err
	}
	if !objectID(commit.SHA) {
		return provenance.WorkflowScan{}, errors.New("default branch commit SHA is unavailable")
	}
	scan := provenance.WorkflowScan{SHA: commit.SHA}
	var entries []struct{ Path, Type string }
	if err := r.read(ctx, "/contents/"+workflowDirectory+"?ref="+url.QueryEscape(commit.SHA), &entries); err != nil {
		if notFound(err) && r.workflowDirectoryAbsent(ctx, commit.Commit.Tree.SHA) {
			scan.Absent = true
			return scan, nil
		}
		// A 404 can also mean inaccessible content. Never report that as no workflows.
		return scan, fmt.Errorf("workflow directory unavailable; publication coverage unknown: %w", err)
	}
	if entries == nil || len(entries) >= maxWorkflowListing {
		return scan, errors.New("workflow directory listing absent or potentially truncated")
	}
	scan.Sources = make(map[string][]byte)
	for i, entry := range entries {
		skip, reason := listingSkip(i, entry.Path, entry.Type)
		if skip == "" {
			continue
		}
		if reason != "" {
			scan.Skipped = append(scan.Skipped, provenance.SkippedWorkflow{Entry: skip, Reason: reason})
			continue
		}
		if len(scan.Sources) >= maxWorkflowSources {
			scan.Skipped = append(scan.Skipped, provenance.SkippedWorkflow{
				Entry: entry.Path, Reason: fmt.Sprintf("workflow source limit (%d) reached", maxWorkflowSources),
			})
			continue
		}
		data, err := r.File(ctx, entry.Path, commit.SHA)
		if errors.Is(err, errUnsupportedWorkflowSource) {
			scan.Skipped = append(scan.Skipped, provenance.SkippedWorkflow{Entry: entry.Path, Reason: err.Error()})
			continue
		}
		if err != nil {
			return scan, err
		}
		scan.Sources[entry.Path] = data
		if _, adopted := provenance.AttestationConfiguration(data, entry.Path); adopted {
			scan.Skipped = nil
			break
		}
	}
	return scan, nil
}

// listingSkip names a workflow listing entry and why it is not inspected.
// It returns an empty entry for known non-workflow files and an empty reason
// for inspectable workflow files.
func listingSkip(index int, file, kind string) (entry, reason string) {
	if provenance.WorkflowPath(file) {
		if kind != "file" {
			return file, fmt.Sprintf("entry type %q is not inspected", kind)
		}
		return file, ""
	}
	// GitHub runs only .yml and .yaml files directly in the workflow directory.
	if path.Dir(file) == workflowDirectory && path.Clean(file) == file &&
		!strings.HasSuffix(file, ".yml") && !strings.HasSuffix(file, ".yaml") {
		return "", ""
	}
	return fmt.Sprintf("listing entry %d", index+1), "no valid workflow path"
}

// workflowDirectoryAbsent confirms through the pinned commit tree that no
// .github/workflows directory exists. Any uncertainty reports false.
func (r WorkflowReader) workflowDirectoryAbsent(ctx context.Context, rootTree string) bool {
	dotGitHub, ok, err := r.treeEntry(ctx, rootTree, ".github")
	if err != nil {
		return false
	}
	if !ok {
		return true
	}
	if dotGitHub.Type != "tree" {
		return false
	}
	_, ok, err = r.treeEntry(ctx, dotGitHub.SHA, "workflows")
	return err == nil && !ok
}

type treeEntry struct {
	Path, Type, SHA string
}

func (r WorkflowReader) treeEntry(ctx context.Context, tree, name string) (treeEntry, bool, error) {
	if !objectID(tree) {
		return treeEntry{}, false, errors.New("commit tree SHA is unavailable")
	}
	var listing struct {
		Tree      []treeEntry `json:"tree"`
		Truncated bool        `json:"truncated"`
	}
	if err := r.read(ctx, "/git/trees/"+tree, &listing); err != nil {
		return treeEntry{}, false, err
	}
	if listing.Tree == nil || listing.Truncated {
		return treeEntry{}, false, errors.New("commit tree listing absent or truncated")
	}
	for _, entry := range listing.Tree {
		if entry.Path == name {
			return entry, true, nil
		}
	}
	return treeEntry{}, false, nil
}

// emptyRepository recognizes GitHub's 409 for a repository without commits.
func emptyRepository(err error) bool {
	var failure *api.HTTPError
	return errors.As(err, &failure) && failure.StatusCode == http.StatusConflict &&
		strings.Contains(strings.ToLower(failure.Message), emptyRepositoryMessage)
}

const emptyRepositoryMessage = "repository is empty"

func notFound(err error) bool {
	var failure *api.HTTPError
	return errors.As(err, &failure) && failure.StatusCode == http.StatusNotFound
}

func objectID(value string) bool {
	return len(value) == 40 && strings.Trim(value, "0123456789abcdef") == ""
}

// File reads only an immutable workflow revision, never an artifact or manifest.
func (r WorkflowReader) File(ctx context.Context, file, sha string) ([]byte, error) {
	if !provenance.WorkflowPath(file) || !objectID(sha) {
		return nil, errors.New("invalid workflow source identity")
	}
	var response struct {
		Encoding, Content string
		Size              int
		Type              string
	}
	err := r.read(ctx, "/contents/"+url.PathEscape(file)+"?ref="+url.QueryEscape(sha), &response)
	if err != nil {
		return nil, err
	}
	if response.Type != "file" || response.Encoding != "base64" || response.Size > 1<<20 || response.Size < 0 {
		return nil, errUnsupportedWorkflowSource
	}
	data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(response.Content, "\n", ""))
	if err != nil || len(data) > 1<<20 {
		return nil, fmt.Errorf("%w: invalid encoding or size", errUnsupportedWorkflowSource)
	}
	return data, nil
}
