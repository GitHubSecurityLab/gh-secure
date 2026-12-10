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
	Env  map[string]string `yaml:"env"`
	Jobs map[string]job    `yaml:"jobs"`
}

type job struct {
	If    string            `yaml:"if"`
	Uses  string            `yaml:"uses"`
	Env   map[string]string `yaml:"env"`
	Steps []step            `yaml:"steps"`
	// Line is the 1-based line of the job's first key, or 0 when unknown.
	Line int `yaml:"-"`
}

// UnmarshalYAML records where the job's definition starts.
func (j *job) UnmarshalYAML(node *yaml.Node) error {
	type plain job
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*j = job(decoded)
	j.Line = node.Line
	return nil
}

type step struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	// Line is the 1-based line where the step starts, or 0 when unknown.
	Line int `yaml:"-"`
}

// UnmarshalYAML records where the step starts so findings can link to it.
func (s *step) UnmarshalYAML(node *yaml.Node) error {
	type plain step
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*s = step(decoded)
	s.Line = node.Line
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

// Publisher kinds recognized in workflow source.
const (
	KindOCI     = "oci"
	KindPyPI    = "pypi"
	KindGem     = "gem"
	KindRelease = "release"
	KindNPM     = "npm"
	KindCrate   = "crate"
	KindMaven   = "maven"
	// kindUnsupported marks publishing-like text that is not a recognized publisher.
	kindUnsupported = "unsupported"
)

// publisher recognizes publishing configuration, not successful publication.
func publisher(s step) string {
	action, _, _ := strings.Cut(strings.ToLower(s.Uses), "@")
	switch action {
	case "docker/build-push-action":
		return KindOCI
	case "pypa/gh-action-pypi-publish":
		return KindPyPI
	case "rubygems/release-gem":
		return KindGem
	}
	return scriptPublisher(s.Run)
}

func scriptPublisher(script string) string {
	if ghReleaseCommand.MatchString(script) {
		return KindRelease
	}
	text := strings.ToLower(script)
	for _, item := range []struct{ match, kind string }{
		{"npm publish", KindNPM}, {"pnpm publish", KindNPM}, {"yarn npm publish", KindNPM},
		{"twine upload", KindPyPI}, {"cargo publish", KindCrate}, {"gem push", KindGem},
		{"mvn deploy", KindMaven}, {"mvn --batch-mode deploy", KindMaven}, {"mvn -b deploy", KindMaven},
		{"docker push", KindOCI}, {"buildx", kindUnsupported},
		{"publish", kindUnsupported}, {"deploy", kindUnsupported},
	} {
		if strings.Contains(text, item.match) {
			return item.kind
		}
	}
	return ""
}

// commandLine picks the script line that identified kind, or else the first
// non-blank line, so a finding can show what the step runs. Backslash line
// continuations are joined and runs of spaces collapsed.
func commandLine(script, kind string) string {
	first := ""
	for _, line := range strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if line == "" {
			continue
		}
		if kind != "" && scriptPublisher(line) == kind {
			return line
		}
		if first == "" {
			first = line
		}
	}
	return first
}

var ghReleaseCommand = regexp.MustCompile(`(?:^|[\s;&|])gh[ \t]+release[ \t]+(?:create|upload)(?:[\s;&|]|$)`)

func literalNPMPublish(text string) bool {
	return slices.Contains([]string{"npm publish", "npm publish --access public", "pnpm publish", "yarn npm publish"}, strings.TrimSpace(text))
}
