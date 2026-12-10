package security

import (
	"strconv"
	"strings"

	"github.com/GitHubSecurityLab/gh-secure/internal/repository"
)

// ConfigurationControl reports policy control or uncertainty that blocks a write.
// The check state is populated only when an enforced configuration sets it.
func ConfigurationControl(repo repository.Repository, check CheckID) (Inspection, bool) {
	if repo.Visibility == repository.VisibilityPublic {
		return Inspection{}, false
	}
	if repo.SecurityConfigurationError != "" {
		return unknownConfiguration(repo.SecurityConfigurationError), true
	}
	configuration := repo.SecurityConfiguration
	if configuration == nil {
		return unknownConfiguration("no configuration result was received"), true
	}
	switch {
	case configuration.Status == repository.ConfigurationDetached || configuration.Status == repository.ConfigurationNone:
		return Inspection{}, false
	case configuration.Status == "attached" && configuration.Enforcement == "unenforced":
		return Inspection{}, false
	case configuration.Status == "enforced" &&
		(configuration.Enforcement == "enforced" || configuration.Enforcement == "enterprise_enforced"):
		return enforcedConfigurationControl(configuration, check)
	default:
		return unknownConfiguration("configuration attachment or enforcement is missing, inconsistent, or in transition"), true
	}
}

func enforcedConfigurationControl(configuration *repository.SecurityConfiguration, check CheckID) (Inspection, bool) {
	var value string
	switch check {
	case LegacyProtection, ReleaseImmutability:
		// Code security configurations do not configure legacy branch protection
		// or release immutability; owner enforcement of the latter is inspected
		// directly from its endpoint.
		return Inspection{}, false
	case PrivateReporting:
		value = configuration.PrivateVulnerabilityReporting
	case PushProtection:
		value = configuration.PushProtection
	case DependabotAlerts:
		value = configuration.DependabotAlerts
	case DependabotUpdates:
		value = configuration.DependabotUpdates
	case CodeQLSetup:
		value = configuration.CodeScanning
	default:
		return unknownConfiguration("the selected setting is not recognized"), true
	}
	state := State("")
	switch value {
	case "not_set":
		return Inspection{}, false
	case "enabled":
		state = Enabled
	case "disabled":
		state = Disabled
	default:
		return unknownConfiguration("the configuration's setting is missing or unrecognized"), true
	}
	name := strings.TrimSpace(configuration.Name)
	described := strconv.Quote(name)
	if name == "" {
		name = "an organization or enterprise security configuration"
		described = name
	}
	return Inspection{
		State: state, ManagedBy: name,
		Detail: "controlled by enforced security configuration " + described +
			"; contact the organization or enterprise administrator to change it",
	}, true
}

// SecretProtectionDetail explains why push protection is not enabled without
// confirmed Secret Protection entitlement.
const SecretProtectionDetail = "Secret Protection entitlement is not established by repository metadata; " +
	"contact the organization or enterprise administrator before enabling secret scanning"

// SecretProtectionEstablished reports whether repository metadata establishes
// that push protection can be enabled: the repository is public, or secret
// scanning or push protection is already enabled.
func SecretProtectionEstablished(repo repository.Repository) bool {
	return repo.Visibility == repository.VisibilityPublic ||
		repo.SecretScanning == "enabled" || repo.PushProtection == "enabled"
}

func unknownConfiguration(reason string) Inspection {
	return Inspection{
		State: Unknown,
		Detail: "security configuration control is unknown: " + reason +
			"; contact the organization or enterprise administrator before changing settings",
	}
}
