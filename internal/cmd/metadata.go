package cmd

import (
	"context"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

type metadataContextKey struct{}

// sharedMetadata holds one invocation's repository metadata lookup so the
// settings handlers and the workflow check do not repeat it. Handlers run
// sequentially, so it is not synchronized.
type sharedMetadata struct {
	looked bool
	target repository.Target
	repo   repository.Repository
	err    error
}

type metadataReader interface {
	Repository(context.Context, repository.Target) (repository.Repository, error)
}

func withSharedMetadata(ctx context.Context) context.Context {
	return context.WithValue(ctx, metadataContextKey{}, &sharedMetadata{})
}

// repositoryMetadata reuses this invocation's lookup for the same target.
func repositoryMetadata(ctx context.Context, reader metadataReader, target repository.Target) (repository.Repository, error) {
	shared, ok := ctx.Value(metadataContextKey{}).(*sharedMetadata)
	if !ok {
		return reader.Repository(ctx, target)
	}
	if !shared.looked || shared.target != target {
		shared.repo, shared.err = reader.Repository(ctx, target)
		shared.looked, shared.target = true, target
	}
	return shared.repo, shared.err
}

// metadataFailed reports whether this invocation's metadata lookup failed.
func metadataFailed(ctx context.Context) bool {
	shared, ok := ctx.Value(metadataContextKey{}).(*sharedMetadata)
	return ok && shared.looked && shared.err != nil
}

// sharedMetadataReader routes status inspection through the shared lookup.
type sharedMetadataReader struct {
	security.Reader
}

// Repository returns the invocation's shared metadata lookup.
func (r sharedMetadataReader) Repository(ctx context.Context, target repository.Target) (repository.Repository, error) {
	return repositoryMetadata(ctx, r.Reader, target)
}
