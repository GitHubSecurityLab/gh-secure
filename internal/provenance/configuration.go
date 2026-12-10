package provenance

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ConfigurationFinding concerns source configuration, never a published digest.
type ConfigurationFinding struct {
	// Workflow is the workflow file path; Job is the job ID within it.
	Workflow, Job string
	// Publisher is the step's action or reusable-workflow reference; empty for run steps.
	Publisher string
	// State is StateConfigured, StateMissing or StateReview.
	State string
	// Detail explains the finding in plain language.
	Detail string
	// Kind is the recognized publisher kind (KindRelease, KindOCI, ...), if any.
	Kind string
	// Step is the step's name, if it has one.
	Step string
	// Line is the 1-based line of the step or job in Workflow, or 0 when unknown.
	Line int
	// Command is the most relevant line of the step's run script.
	Command string
	// Subjects are literal file arguments of a gh release create/upload command.
	Subjects []string
	// StepID is the id guidance uses to read an image publisher's outputs: the
	// step's own id, or one unused in its job when NewStepID is set. It is
	// empty when the step's id can't be referenced as steps.<id>.
	StepID    string
	NewStepID bool
	// Unrecognized marks a run step with no publishing signal. It still might
	// publish, so it is never evidence of no publishing; renderers may count these.
	Unrecognized bool
}

// AttestationConfiguration recognizes provenance adoption, not complete coverage.
// SBOM and custom-predicate attestations do not establish provenance adoption.
func AttestationConfiguration(data []byte, file string) (ConfigurationFinding, bool) {
	w, err := decodeWorkflow(data)
	if err != nil {
		return ConfigurationFinding{}, false
	}
	return workflowAdoption(w, file)
}

// Finding states. Only missing findings indicate a recognized publisher without
// identifiable provenance; review findings are informational. Configured means
// recognizable configuration exists, never that artifacts are verified.
const (
	StateConfigured = "configured"
	StateMissing    = "missing"
	StateReview     = "review"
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
				Workflow: file, Job: key, Publisher: provenanceLabel(s), State: StateConfigured,
				Step: s.Name, Line: s.Line, Command: commandLine(s.Run, KindNPM),
				Detail: "build provenance attestation is configured here; the check stops at the first one, without assessing correctness, completeness or published artifacts",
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
	w, err := decodeWorkflow(data)
	if err != nil {
		return nil, fmt.Errorf("%s: unsupported workflow YAML", DisplayField(file))
	}
	if adopted, ok := workflowAdoption(w, file); ok {
		return []ConfigurationFinding{adopted}, nil
	}
	if len(w.Jobs) == 0 {
		return nil, fmt.Errorf("%s: workflow has no supported jobs", DisplayField(file))
	}
	var findings []ConfigurationFinding
	for _, key := range sortedJobs(w) {
		j := w.Jobs[key]
		if neverRuns(j.If) {
			continue
		}
		if j.Uses != "" {
			findings = append(findings, ConfigurationFinding{
				Workflow: file, Job: key, Publisher: j.Uses, State: StateReview, Line: j.Line,
				Detail: "calls a reusable workflow, which isn't inspected; check whether it publishes and attests what it publishes",
			})
			continue
		}
		conditional := hasConditionalProvenance(j)
		outputs := outputStepIDs(j)
		for i, s := range j.Steps {
			if neverRuns(s.If) {
				continue
			}
			finding, relevant := stepConfiguration(s, outputs[i], j, w)
			if !relevant {
				continue
			}
			if conditional && finding.State == StateMissing {
				finding.State = StateReview
				finding.Detail = "publishes, but this job's attestation step runs only under an if: condition; check that the condition covers what this step publishes"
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

func stepConfiguration(s step, output outputStepID, j job, w workflow) (ConfigurationFinding, bool) {
	finding := ConfigurationFinding{Publisher: s.Uses, State: StateReview, Step: s.Name, Line: s.Line}
	if stepDeclaresProvenance(s) {
		finding.Publisher, finding.Command = provenanceLabel(s), commandLine(s.Run, KindNPM)
		finding.Detail = "the attestation step runs only when its if: condition is true; check that it covers everything published"
		return finding, true
	}
	kind := publisher(s)
	finding.Command = commandLine(s.Run, kind)
	if dockerBuildPush(s) {
		switch dockerRegistryPush(s.With) {
		case pushNever:
			return ConfigurationFinding{}, false
		case pushDynamic:
			finding.Detail = "push or outputs is set by an expression, so whether this step pushes an image can't be determined"
			return finding, true
		}
	}
	switch {
	case kind == kindUnsupported:
		finding.Detail = "mentions publishing or deploying but isn't a recognized publisher; check whether it publishes anything"
	case kind != "":
		finding.State, finding.Kind = StateMissing, kind
		switch {
		case kind == KindRelease && !relocated(s, j, w):
			finding.Subjects = releaseSubjects(s.Run)
		case dockerBuildPush(s):
			finding.StepID, finding.NewStepID = output.id, output.proposed
		}
		finding.Detail = "recognized " + kind + " publisher has no attestation step; publisher-native provenance configured elsewhere isn't detected"
	case s.Uses != "" && !nonPublishingAction(s.Uses):
		finding.Detail = "action isn't recognized; check whether it publishes anything"
	case s.Run != "":
		finding.Unrecognized = true
		finding.Detail = "run step isn't recognized as publishing; its scripts aren't inspected"
	default:
		return ConfigurationFinding{}, false
	}
	return finding, true
}

// outputStepID is the id guidance uses to read a Docker build step's outputs.
type outputStepID struct {
	id       string
	proposed bool
}

// outputStepIDs names, for each step of j, its own id if expressions can use
// it, or for a Docker build step without one, an id that no other step or
// proposal in the job uses.
func outputStepIDs(j job) []outputStepID {
	used := make(map[string]bool)
	for _, s := range j.Steps {
		used[strings.ToLower(s.ID)] = true
	}
	outputs := make([]outputStepID, len(j.Steps))
	next := 1
	for i, s := range j.Steps {
		switch {
		case s.ID != "":
			if regexpID(s.ID) {
				outputs[i].id = s.ID
			}
		case dockerBuildPush(s):
			id := "build"
			for used[id] {
				next++
				id = "build-" + strconv.Itoa(next)
			}
			used[id] = true
			outputs[i] = outputStepID{id: id, proposed: true}
		}
	}
	return outputs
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

// Configured reports whether the findings record recognizable provenance configuration.
func Configured(findings []ConfigurationFinding) bool {
	for _, f := range findings {
		if f.State == StateConfigured {
			return true
		}
	}
	return false
}
