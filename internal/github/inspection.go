package github

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/cli/go-gh/v2/pkg/api"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

// Inspect performs one endpoint-specific check without issuing mutations.
// Ambiguous failures and omitted security fields remain unknown, never disabled.
func (c *Client) Inspect(ctx context.Context, repo repository.Repository, check security.CheckID) security.Inspection {
	inspection := c.inspectSetting(ctx, repo, check)
	switch check {
	case security.PushProtection, security.DependabotAlerts, security.DependabotUpdates, security.CodeQLSetup:
		control, _ := security.ConfigurationControl(repo, check)
		if control.ManagedBy != "" {
			inspection.ManagedBy = control.ManagedBy
			if inspection.Detail != "" {
				inspection.Detail += "; "
			}
			inspection.Detail += control.Detail
			if (inspection.State == security.Enabled || inspection.State == security.Disabled) && inspection.State != control.State {
				inspection.Detail += "; observed setting differs from the enforced configuration"
			}
		}
	}
	return inspection
}

func (c *Client) inspectSetting(ctx context.Context, repo repository.Repository, check security.CheckID) security.Inspection {
	if err := ctx.Err(); err != nil {
		return unknown(err)
	}
	base := repoPath(repo.Target)
	switch check {
	case security.LegacyProtection:
		path := base + "/branches/" + url.PathEscape(repo.DefaultBranch) + "/protection"
		var response struct {
			// URL identifies the returned legacy protection configuration.
			URL *string `json:"url"`
		}
		if _, err := c.get(ctx, path, &response, http.StatusOK); err != nil {
			// The API documents 404 only as resource not found:
			// https://docs.github.com/en/rest/branches/branch-protection#get-branch-protection
			// The observed explicit message distinguishes an unprotected branch from ambiguous 404s.
			var failure *api.HTTPError
			if errors.As(err, &failure) && failure.StatusCode == http.StatusNotFound &&
				failure.Message == "Branch not protected" {
				return security.Inspection{State: security.Disabled}
			}
			return unknown(err)
		}
		if response.URL == nil || *response.URL == "" {
			return security.Inspection{State: security.Unknown, Detail: "branch protection response is missing its URL"}
		}
		return security.Inspection{State: security.Enabled}
	case security.PrivateReporting:
		switch repo.Visibility {
		case repository.VisibilityPrivate, repository.VisibilityInternal:
			return security.Inspection{State: security.NotApplicable, Detail: "private vulnerability reporting is available only for public repositories"}
		case repository.VisibilityUnknown:
			return security.Inspection{State: security.Unknown, Detail: "repository visibility is unknown; private vulnerability reporting was not requested"}
		}
		return c.enabledSetting(ctx, base+"/private-vulnerability-reporting")
	case security.PushProtection:
		if security.SecretProtectionEstablished(repo) {
			return pushProtectionInspection(repo.PushProtection)
		}
		// Explicitly disabled is shown as disabled; planning still refuses the
		// write until entitlement is established.
		state := security.Unknown
		if repo.PushProtection == "disabled" {
			state = security.Disabled
		}
		return security.Inspection{State: state, Detail: security.SecretProtectionDetail}
	case security.DependabotAlerts:
		if _, err := c.get(ctx, base+"/vulnerability-alerts", nil, http.StatusNoContent); err != nil {
			// GitHub documents 204 as enabled and 404 as disabled:
			// https://docs.github.com/en/rest/repos/repos#check-if-vulnerability-alerts-are-enabled-for-a-repository
			// Require the explicit disabled message; generic 404s can hide access failures.
			var failure *api.HTTPError
			if errors.As(err, &failure) && failure.StatusCode == http.StatusNotFound &&
				failure.Message == "Vulnerability alerts are disabled." {
				return security.Inspection{State: security.Disabled}
			}
			return unknown(err)
		}
		return security.Inspection{State: security.Enabled}
	case security.DependabotUpdates:
		var response struct {
			// Enabled reports security-update configuration.
			Enabled *bool `json:"enabled"`
			// Paused distinguishes configured updates from active updates.
			Paused *bool `json:"paused"`
		}
		if _, err := c.get(ctx, base+"/automated-security-fixes", &response, http.StatusOK); err != nil {
			return unknown(err)
		}
		if response.Enabled == nil || response.Paused == nil {
			return security.Inspection{State: security.Unknown, Detail: "security-updates response is missing enabled or paused"}
		}
		result := booleanInspection(response.Enabled)
		if *response.Paused {
			result.Detail = "security updates are paused"
		}
		return result
	case security.CodeQLSetup:
		var response struct {
			// State reports default-setup configuration, not analysis completion.
			State *string `json:"state"`
		}
		if _, err := c.get(ctx, base+"/code-scanning/default-setup", &response, http.StatusOK); err != nil {
			return unknown(err)
		}
		state := ""
		if response.State != nil {
			state = *response.State
		}
		switch state {
		case "configured":
			return security.Inspection{State: security.Enabled}
		case "not-configured":
			return security.Inspection{State: security.Disabled}
		default:
			return security.Inspection{State: security.Unknown, Detail: "CodeQL default-setup state is missing or unrecognized"}
		}
	case security.ReleaseImmutability:
		return c.inspectImmutableReleases(ctx, base)
	default:
		return security.Inspection{State: security.Unknown, Detail: "unrecognized security check"}
	}
}

// immutableReleasesPath is the repository-relative immutable releases endpoint.
const immutableReleasesPath = "/immutable-releases"

// immutableReleasesOwnerControl names who controls an owner-enforced setting.
const immutableReleasesOwnerControl = "the repository owner"

// inspectImmutableReleases trusts only a 200 response with both documented
// booleans. GitHub documents 404 as "not enabled", but the same generic
// 404 is returned without admin access or for a missing repository, so every
// error, including 404, is unknown:
// https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository
func (c *Client) inspectImmutableReleases(ctx context.Context, base string) security.Inspection {
	var response struct {
		// Enabled reports whether future releases are immutable.
		Enabled *bool `json:"enabled"`
		// EnforcedByOwner reports that the owner's policy controls the setting.
		EnforcedByOwner *bool `json:"enforced_by_owner"`
	}
	if _, err := c.get(ctx, base+immutableReleasesPath, &response, http.StatusOK); err != nil {
		return unknown(err)
	}
	if response.Enabled == nil || response.EnforcedByOwner == nil {
		return security.Inspection{State: security.Unknown, Detail: "immutable-releases response is missing enabled or enforced_by_owner"}
	}
	result := booleanInspection(response.Enabled)
	if *response.EnforcedByOwner {
		result.ManagedBy = immutableReleasesOwnerControl
		result.Detail = "enforced by " + immutableReleasesOwnerControl + "; ask the owner's administrator to change it"
	}
	return result
}

func pushProtectionInspection(status string) security.Inspection {
	switch status {
	case "enabled":
		return security.Inspection{State: security.Enabled}
	case "disabled":
		return security.Inspection{State: security.Disabled}
	default:
		return security.Inspection{
			State:  security.Unknown,
			Detail: "push-protection status is missing or unrecognized; check security-setting permissions and feature availability",
		}
	}
}

func (c *Client) enabledSetting(ctx context.Context, path string) security.Inspection {
	var response struct {
		// Enabled preserves the difference between false and absent.
		Enabled *bool `json:"enabled"`
	}
	if _, err := c.get(ctx, path, &response, http.StatusOK); err != nil {
		return unknown(err)
	}
	return booleanInspection(response.Enabled)
}

func booleanInspection(enabled *bool) security.Inspection {
	if enabled == nil {
		return security.Inspection{State: security.Unknown, Detail: "enabled field is missing from the setting response"}
	}
	if *enabled {
		return security.Inspection{State: security.Enabled}
	}
	return security.Inspection{State: security.Disabled}
}

func unknown(err error) security.Inspection {
	return security.Inspection{State: security.Unknown, Detail: err.Error()}
}
