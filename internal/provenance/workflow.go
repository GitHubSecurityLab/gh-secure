// Package provenance detects workflow attestation configuration and helps enable it.
// It does not resolve published artifacts or verify attestations.
package provenance

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type workflow struct {
	Env      map[string]string `yaml:"env"`
	Defaults defaults          `yaml:"defaults"`
	Jobs     map[string]job    `yaml:"jobs"`
}

type defaults struct {
	Run struct {
		WorkingDirectory string `yaml:"working-directory"`
	} `yaml:"run"`
}

type job struct {
	If       string            `yaml:"if"`
	Uses     string            `yaml:"uses"`
	Env      map[string]string `yaml:"env"`
	Defaults defaults          `yaml:"defaults"`
	Steps    []step            `yaml:"steps"`
	// Line is the 1-based line of the job's first key, or 0 when unknown.
	Line int `yaml:"-"`
}

type step struct {
	ID               string            `yaml:"id"`
	Name             string            `yaml:"name"`
	If               string            `yaml:"if"`
	Uses             string            `yaml:"uses"`
	Run              string            `yaml:"run"`
	WorkingDirectory string            `yaml:"working-directory"`
	With             map[string]string `yaml:"with"`
	Env              map[string]string `yaml:"env"`
	// Line is the 1-based line where the step starts, or 0 when unknown.
	Line int `yaml:"-"`
}

// decodeWorkflow decodes with one decoder, so yaml.v3's alias expansion limit
// applies to the whole document, then records job and step lines from the
// parsed node tree.
func decodeWorkflow(data []byte) (workflow, error) {
	var w workflow
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return w, err
	}
	if len(document.Content) == 0 {
		return w, nil
	}
	if err := document.Decode(&w); err != nil {
		return w, err
	}
	jobs := mappingValue(document.Content[0], "jobs")
	if jobs == nil {
		return w, nil
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		key, node := jobs.Content[i].Value, resolveAlias(jobs.Content[i+1])
		j, ok := w.Jobs[key]
		if !ok {
			continue
		}
		j.Line = node.Line
		if steps := mappingValue(node, "steps"); steps != nil && steps.Kind == yaml.SequenceNode {
			// Decoding drops null items, so they take no slot in j.Steps.
			k := 0
			for _, item := range steps.Content {
				item = resolveAlias(item)
				if item.Tag == "!!null" || k >= len(j.Steps) {
					continue
				}
				j.Steps[k].Line = item.Line
				k++
			}
		}
		w.Jobs[key] = j
	}
	return w, nil
}

func resolveAlias(node *yaml.Node) *yaml.Node {
	for node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	return node
}

// mappingValue returns the value of key in a mapping node, or nil.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	node = resolveAlias(node)
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return resolveAlias(node.Content[i+1])
		}
	}
	return nil
}

// neverRuns recognizes only literal false conditions. Any other condition may
// run, so it neither establishes nor rules out publication or provenance.
func neverRuns(condition string) bool {
	value := strings.TrimSpace(condition)
	if inner, ok := strings.CutPrefix(value, "${{"); ok {
		if inner, ok = strings.CutSuffix(inner, "}}"); ok {
			value = strings.TrimSpace(inner)
		}
	}
	return strings.EqualFold(value, "false")
}

var exactSHA = regexp.MustCompile(`^[a-f0-9]{40}$`)

// WorkflowPath permits only ordinary repository workflow files.
func WorkflowPath(value string) bool {
	return strings.HasPrefix(value, ".github/workflows/") &&
		path.Dir(value) == ".github/workflows" &&
		!strings.ContainsAny(value, "\\\x00\r\n$") && path.Clean(value) == value &&
		(strings.HasSuffix(value, ".yml") || strings.HasSuffix(value, ".yaml"))
}

var ghReleaseCommand = regexp.MustCompile(`(?:^|[\s;&|])gh[ \t]+release[ \t]+(?:create|upload)(?:[\s;&|]|$)`)

func literalNPMPublish(text string) bool {
	return slices.Contains([]string{"npm publish", "npm publish --access public", "pnpm publish", "yarn npm publish"}, strings.TrimSpace(text))
}
