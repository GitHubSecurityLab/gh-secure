package provenance

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigurationFinding concerns source configuration, never a published digest.
type ConfigurationFinding struct {
	Workflow, Job, Publisher, State, Detail string
}

// AttestationConfiguration recognizes provenance adoption, not complete coverage.
// SBOM and custom-predicate attestations do not establish provenance adoption.
func AttestationConfiguration(data []byte, file string) (ConfigurationFinding, bool) {
	var w workflow
	if yaml.Unmarshal(data, &w) != nil {
		return ConfigurationFinding{}, false
	}
	return workflowAdoption(w, file)
}

// Finding states. Only missing findings indicate a recognized publisher without
// identifiable provenance; review findings are informational.
const (
	StateAdopted = "adopted"
	StateMissing = "missing"
	StateReview  = "review"
)

// workflowAdoption accepts only unconditional provenance configuration. A
// condition might never run for published artifacts, so it needs review.
func workflowAdoption(w workflow, file string) (ConfigurationFinding, bool) {
	for _, key := range sortedJobs(w) {
		j := w.Jobs[key]
		if j.If != "" {
			continue
		}
		for _, s := range j.Steps {
			if s.If != "" || !stepDeclaresProvenance(s) {
				continue
			}
			return ConfigurationFinding{
				Workflow: file, Job: key, Publisher: provenanceLabel(s), State: StateAdopted,
				Detail: "provenance attestation configuration is present; adoption check stops here, without assessing correctness, completeness or published artifacts",
			}, true
		}
	}
	return ConfigurationFinding{}, false
}

func provenanceLabel(s step) string {
	if s.Uses == "" {
		return "npm publisher with --provenance"
	}
	return s.Uses
}

func stepDeclaresProvenance(s step) bool {
	if nativeNPMProvenance(s.Run) {
		return true
	}
	action, ref, _ := strings.Cut(s.Uses, "@")
	switch action {
	case "actions/attest-build-provenance":
		return ref != ""
	case "actions/attest":
		// The unified action defaults to provenance, but can instead attest
		// an SBOM or a custom predicate. Neither substitutes for provenance.
		return ref != "" && s.With["sbom-path"] == "" &&
			s.With["predicate-path"] == "" && s.With["predicate-type"] == ""
	case "docker/build-push-action":
		value := s.With["provenance"]
		return value == "true" || strings.HasPrefix(value, "mode=")
	case "pypa/gh-action-pypi-publish":
		return s.With["attestations"] == "true"
	default:
		return false
	}
}

// CheckWorkflowSources gives repository-wide adoption precedence over other
// findings, including malformed workflows, regardless of source traversal order.
func CheckWorkflowSources(sources map[string][]byte) ([]ConfigurationFinding, error) {
	paths := make([]string, 0, len(sources))
	for file := range sources {
		paths = append(paths, file)
	}
	sort.Strings(paths)
	for _, file := range paths {
		if adopted, ok := AttestationConfiguration(sources[file], file); ok {
			return []ConfigurationFinding{adopted}, nil
		}
	}
	var findings []ConfigurationFinding
	for _, file := range paths {
		result, err := CheckConfiguration(sources[file], file)
		if err != nil {
			return nil, err
		}
		findings = append(findings, result...)
	}
	return findings, nil
}

// CheckConfiguration performs no execution, registry lookup, or run enumeration.
func CheckConfiguration(data []byte, file string) ([]ConfigurationFinding, error) {
	var w workflow
	if err := yaml.Unmarshal(data, &w); err != nil {
		return nil, fmt.Errorf("%s: unsupported workflow YAML", displayField(file))
	}
	if adopted, ok := workflowAdoption(w, file); ok {
		return []ConfigurationFinding{adopted}, nil
	}
	if len(w.Jobs) == 0 {
		return nil, fmt.Errorf("%s: workflow has no supported jobs", displayField(file))
	}
	var findings []ConfigurationFinding
	for _, key := range sortedJobs(w) {
		j := w.Jobs[key]
		if neverRuns(j.If) {
			continue
		}
		if j.Uses != "" {
			findings = append(findings, ConfigurationFinding{
				Workflow: file, Job: key, Publisher: j.Uses, State: StateReview,
				Detail: "reusable workflow is not expanded; publication coverage is unknown",
			})
			continue
		}
		conditional := hasConditionalProvenance(j)
		for i, s := range j.Steps {
			if neverRuns(s.If) {
				continue
			}
			finding, relevant := stepConfiguration(s, i)
			if !relevant {
				continue
			}
			if conditional && finding.State == StateMissing {
				finding.State = StateReview
				finding.Detail = "recognized publisher shares a job with conditional provenance configuration; confirm the condition covers published artifacts"
			}
			finding.Workflow, finding.Job = file, key
			findings = append(findings, finding)
		}
	}
	return findings, nil
}

// hasConditionalProvenance reports provenance configuration in a job that
// workflowAdoption rejected, which is only possible behind a live condition.
func hasConditionalProvenance(j job) bool {
	for _, s := range j.Steps {
		if !neverRuns(s.If) && stepDeclaresProvenance(s) {
			return true
		}
	}
	return false
}

func stepConfiguration(s step, index int) (ConfigurationFinding, bool) {
	if stepDeclaresProvenance(s) {
		return ConfigurationFinding{
			Publisher: provenanceLabel(s), State: StateReview,
			Detail: "provenance configuration runs only under a condition; confirm it covers published artifacts",
		}, true
	}
	kind := publisher(s)
	if kind == "" && s.Uses != "" && !nonPublishingAction(s.Uses) {
		kind = "unsupported"
	}
	if kind == "" && s.Run == "" {
		return ConfigurationFinding{}, false
	}
	finding := ConfigurationFinding{Publisher: s.Uses, State: StateReview}
	if finding.Publisher == "" {
		finding.Publisher = fmt.Sprintf("shell step %d", index+1)
	}
	if dockerBuildPush(s) {
		switch dockerRegistryPush(s.With) {
		case pushNever:
			return ConfigurationFinding{}, false
		case pushDynamic:
			finding.Detail = "push or outputs is set by an expression; cannot determine whether images are published"
			return finding, true
		}
	}
	switch kind {
	case "", "unsupported":
		finding.Detail = "script or action is not expanded; cannot rule out publishing or establish provenance configuration"
	default:
		finding.State = StateMissing
		finding.Detail = "recognized " + kind + " publisher has no identifiable attestation path; publisher-native provenance may exist"
	}
	return finding, true
}

type registryPush int

const (
	pushNever registryPush = iota
	pushLiteral
	pushDynamic
)

func dockerBuildPush(s step) bool {
	action, _, _ := strings.Cut(strings.ToLower(s.Uses), "@")
	return action == "docker/build-push-action"
}

// dockerRegistryPush follows docker/build-push-action defaults: images are
// built locally unless push is true or an output exports to a registry.
func dockerRegistryPush(with map[string]string) registryPush {
	push, outputs := strings.TrimSpace(with["push"]), with["outputs"]
	if strings.EqualFold(push, "true") || registryOutput(outputs) {
		return pushLiteral
	}
	if strings.Contains(push, "${{") || strings.Contains(outputs, "${{") {
		return pushDynamic
	}
	return pushNever
}

// registryOutput recognizes newline-separated outputs whose CSV attributes
// export to a registry: type=registry, or type=image with push=true.
func registryOutput(outputs string) bool {
	for _, line := range strings.Split(outputs, "\n") {
		attributes := make(map[string]string)
		for _, field := range strings.Split(line, ",") {
			key, value, _ := strings.Cut(strings.TrimSpace(field), "=")
			attributes[strings.ToLower(key)] = strings.TrimSpace(value)
		}
		switch strings.ToLower(attributes["type"]) {
		case "registry":
			return true
		case "image":
			if strings.EqualFold(attributes["push"], "true") {
				return true
			}
		}
	}
	return false
}

func sortedJobs(w workflow) []string {
	keys := make([]string, 0, len(w.Jobs))
	for key := range w.Jobs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func nativeNPMProvenance(script string) bool {
	args := strings.Fields(script)
	for i, arg := range args {
		if arg == "--provenance" || arg == "--provenance=true" {
			withoutFlag := append(append([]string{}, args[:i]...), args[i+1:]...)
			return literalNPMPublish(strings.Join(withoutFlag, " "))
		}
	}
	return false
}

func nonPublishingAction(uses string) bool {
	action, _, _ := strings.Cut(uses, "@")
	switch action {
	case "actions/checkout", "actions/cache", "actions/cache/save", "actions/cache/restore",
		"actions/upload-artifact", "actions/download-artifact",
		"actions/setup-node", "actions/setup-go", "actions/setup-python", "actions/setup-java",
		"actions/setup-dotnet", "actions/attest-sbom", "docker/login-action", "docker/metadata-action",
		"docker/setup-buildx-action", "docker/setup-qemu-action":
		return true
	}
	return false
}

// RenderConfiguration reports whether any recognized publisher is missing
// provenance. Review findings are informational and do not count.
func RenderConfiguration(findings []ConfigurationFinding, sha string) (string, bool) {
	var out strings.Builder
	fmt.Fprintf(&out, "\nWorkflow provenance attestation adoption (default branch at %s)\n", displayField(sha))
	out.WriteString("Static source inspection only; no Actions runs or registries queried, no artifact signatures verified. Other branches and historical releases are outside coverage.\n")
	states := make(map[string]int)
	for _, f := range findings {
		fmt.Fprintf(&out, "  %s %s job %s [%s]: %s\n", displayField(f.State), displayField(f.Workflow),
			displayField(f.Job), displayField(f.Publisher), displayField(f.Detail))
		states[f.State]++
	}
	if len(findings) == 0 {
		out.WriteString("  No recognized distribution publishers found; this is not proof that this repository publishes nothing.\n")
	}
	if states[StateReview] > 0 {
		out.WriteString("Review findings are informational: inspect the listed scripts, actions and reusable workflows manually.\n")
	}
	missing := states[StateMissing] > 0
	if missing {
		out.WriteString("Guidance: add provenance for each missing publisher with actions/attest or publisher-native provenance and job-scoped id-token/attestations permissions. " +
			"For a supported Docker publishing job, gh secure provenance assist --workflow PATH --job ID --consent sends the full selected workflow file to GitHub Copilot via the Copilot CLI and prints a patch for you to review. " +
			"To verify an attested artifact, use gh attestation verify.\n")
	}
	return out.String(), missing
}

// Adopted reports whether the findings record provenance adoption.
func Adopted(findings []ConfigurationFinding) bool {
	for _, f := range findings {
		if f.State == StateAdopted {
			return true
		}
	}
	return false
}
