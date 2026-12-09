package provenance

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Fixture workflows pin actions to full commit SHAs; findings echo the ref.
const (
	fixtureBuildPush = "docker/build-push-action@10e90e3645eae34f1e60eeb005ba3a3d33f178e8"
	fixtureAttest    = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
	fixtureReusable  = "example/build/.github/workflows/publish.yml@0123456789abcdef0123456789abcdef01234567"
)

func TestWorkflowDetectionFixtures(t *testing.T) {
	tests := []struct {
		name     string
		fixtures []string
		want     []ConfigurationFinding
	}{
		{
			name:     "SBOM does not cover the image publisher",
			fixtures: []string{"sbom-only.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/sbom-only.yml",
					Job:       "publish",
					Publisher: fixtureBuildPush,
					State:     "missing",
				},
			},
		},
		{
			name:     "unified SBOM action does not cover the image publisher",
			fixtures: []string{"unified-sbom.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/unified-sbom.yml",
					Job:       "publish",
					Publisher: fixtureBuildPush,
					State:     "missing",
				},
				{
					Workflow:  ".github/workflows/unified-sbom.yml",
					Job:       "publish",
					Publisher: fixtureAttest,
					State:     "review",
				},
			},
		},
		{
			name:     "provenance action establishes adoption",
			fixtures: []string{"provenance.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/provenance.yml",
					Job:       "publish",
					Publisher: fixtureAttest,
					State:     "adopted",
				},
			},
		},
		{
			name:     "native npm provenance establishes adoption",
			fixtures: []string{"npm-native.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/npm-native.yml",
					Job:       "publish",
					Publisher: "npm publisher with --provenance",
					State:     "adopted",
				},
			},
		},
		{
			name:     "reusable publishing needs review",
			fixtures: []string{"reusable.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/reusable.yml",
					Job:       "publish",
					Publisher: fixtureReusable,
					State:     "review",
				},
			},
		},
		{
			name:     "uploads and caches are not publishers",
			fixtures: []string{"upload-only.yml"},
		},
		{
			name:     "provenance in another workflow supersedes SBOM-only findings",
			fixtures: []string{"sbom-only.yml", "provenance.yml", "reusable.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/provenance.yml",
					Job:       "publish",
					Publisher: fixtureAttest,
					State:     "adopted",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sources := make(map[string][]byte)
			for _, file := range tt.fixtures {
				data, err := os.ReadFile(filepath.Join("testdata", "workflows", file))
				if err != nil {
					t.Fatal(err)
				}
				sources[".github/workflows/"+file] = data
			}

			findings, err := CheckWorkflowSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			for i := range findings {
				if findings[i].Detail == "" {
					t.Fatal("finding has no explanation")
				}
				// Compare stable detection fields without coupling fixtures to prose.
				findings[i].Detail = ""
			}
			if !reflect.DeepEqual(findings, tt.want) {
				t.Fatalf("findings:\n%+v\nwant:\n%+v", findings, tt.want)
			}
		})
	}
}

func TestConfigurationAdoptionBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		source string
		state  string
	}{
		{
			name: "legacy provenance action",
			source: `jobs:
  ship:
    steps:
      - uses: actions/attest-build-provenance@v3
`,
			state: "adopted",
		},
		{
			name: "publisher without provenance",
			source: `jobs:
  ship:
    steps:
      - run: npm publish
`,
			state: "missing",
		},
		{
			name: "opaque script needs review",
			source: `jobs:
  ship:
    steps:
      - run: ./scripts/build-and-ship.sh
`,
			state: "review",
		},
		{
			name: "github script needs review",
			source: `jobs:
  ship:
    steps:
      - uses: actions/github-script@v8
`,
			state: "review",
		},
		{
			name: "disabled npm provenance",
			source: `jobs:
  ship:
    steps:
      - run: npm publish --provenance=false
`,
			state: "missing",
		},
		{
			name: "native Docker provenance",
			source: `jobs:
  ship:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: true
          provenance: mode=max
`,
			state: "adopted",
		},
		{
			name: "gh release publication",
			source: `jobs:
  ship:
    steps:
      - run: gh release create v1 dist/app
`,
			state: "missing",
		},
		{
			name: "release action needs review",
			source: `jobs:
  ship:
    steps:
      - uses: softprops/action-gh-release@pin
`,
			state: "review",
		},
		{
			name: "precompile action needs review",
			source: `jobs:
  ship:
    steps:
      - uses: cli/gh-extension-precompile@pin
`,
			state: "review",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := CheckConfiguration([]byte(tt.source), ".github/workflows/release.yml")
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || findings[0].State != tt.state {
				t.Fatalf("findings %+v, want state %s", findings, tt.state)
			}
			text, missing := RenderConfiguration(findings, strings.Repeat("a", 40))
			if missing != (tt.state == StateMissing) || !strings.Contains(text, "no artifact signatures verified") ||
				strings.Contains(text, "Guidance:") != missing {
				t.Fatalf("missing %v: %s", missing, text)
			}
		})
	}
}

func TestConditionalProvenanceIsNotAdoption(t *testing.T) {
	const publisher = `      - uses: docker/build-push-action@v6
        with:
          push: true
`
	tests := []struct {
		name   string
		source string
		want   []string
	}{
		{
			name: "literal false step is ignored and scanning continues",
			source: `jobs:
  ship:
    steps:
` + publisher + `      - if: false
        uses: actions/attest@v4
`,
			want: []string{StateMissing},
		},
		{
			name: "expression false job is ignored",
			source: `jobs:
  dead:
    if: ${{ FALSE }}
    steps:
      - uses: actions/attest@v4
  ship:
    steps:
` + publisher,
			want: []string{StateMissing},
		},
		{
			name: "conditional step needs review",
			source: `jobs:
  ship:
    steps:
` + publisher + `      - if: github.event_name == 'push'
        uses: actions/attest@v4
`,
			want: []string{StateReview, StateReview},
		},
		{
			name: "conditional job needs review",
			source: `jobs:
  ship:
    if: startsWith(github.ref, 'refs/tags/')
    steps:
      - uses: actions/attest-build-provenance@v3
`,
			want: []string{StateReview},
		},
		{
			name: "later unconditional provenance is still adoption",
			source: `jobs:
  a:
    steps:
      - if: false
        uses: actions/attest@v4
  b:
    steps:
      - uses: actions/attest@v4
`,
			want: []string{StateAdopted},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := CheckConfiguration([]byte(tt.source), ".github/workflows/release.yml")
			if err != nil {
				t.Fatal(err)
			}
			var states []string
			for _, finding := range findings {
				states = append(states, finding.State)
			}
			if !reflect.DeepEqual(states, tt.want) {
				t.Fatalf("states %v, want %v: %+v", states, tt.want, findings)
			}
		})
	}
}

func TestDockerBuildPushPublishesOnlyToRegistries(t *testing.T) {
	tests := []struct {
		name string
		with string
		want []string
	}{
		{name: "push omitted builds locally"},
		{name: "push false builds locally", with: "push: false"},
		{name: "local output only", with: "outputs: type=docker,dest=image.tar"},
		{name: "push true", with: "push: true", want: []string{StateMissing}},
		{name: "registry output", with: "outputs: type=registry", want: []string{StateMissing}},
		{
			name: "image output with push",
			with: "outputs: |\n            type=local,dest=out\n            type=image,name=ghcr.io/o/r,push=true",
			want: []string{StateMissing},
		},
		{name: "image output without push", with: "outputs: type=image,name=ghcr.io/o/r"},
		{
			name: "dynamic push",
			with: "push: ${{ github.event_name != 'pull_request' }}",
			want: []string{StateReview},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := "jobs:\n  ship:\n    steps:\n      - uses: docker/build-push-action@v6\n"
			if tt.with != "" {
				source += "        with:\n          " + tt.with + "\n"
			}
			findings, err := CheckConfiguration([]byte(source), ".github/workflows/release.yml")
			if err != nil {
				t.Fatal(err)
			}
			var states []string
			for _, finding := range findings {
				states = append(states, finding.State)
			}
			if !reflect.DeepEqual(states, tt.want) {
				t.Fatalf("states %v, want %v: %+v", states, tt.want, findings)
			}
		})
	}
}

func TestSBOMOnlyIsNotProvenanceAdoption(t *testing.T) {
	source := []byte(`jobs:
  attest:
    steps:
      - uses: actions/attest-sbom@v3
        with:
          sbom-path: sbom.spdx.json
`)
	if _, adopted := AttestationConfiguration(source, ".github/workflows/sbom.yml"); adopted {
		t.Fatal("SBOM attestation incorrectly established provenance adoption")
	}
	findings, err := CheckConfiguration(source, ".github/workflows/sbom.yml")
	if err != nil || len(findings) != 0 {
		t.Fatalf("SBOM action alone is not a publisher: %+v, error %v", findings, err)
	}
}

func TestAdoptionStopsBeforeOtherJobs(t *testing.T) {
	source := []byte(`jobs:
  other:
    steps:
      - run: npm publish
  attest:
    steps:
      - uses: actions/attest@v4
`)
	findings, err := CheckConfiguration(source, ".github/workflows/release.yml")
	if err != nil || len(findings) != 1 || findings[0].State != "adopted" {
		t.Fatalf("findings %+v, error %v", findings, err)
	}
}

func TestWorkflowSourceAssessmentPreservesAdoptionPrecedence(t *testing.T) {
	sources := map[string][]byte{
		".github/workflows/a-invalid.yml": []byte("jobs: ["),
		".github/workflows/z-adopted.yml": []byte(`jobs:
  ship:
    steps:
      - uses: actions/attest@v4
`),
	}
	findings, err := CheckWorkflowSources(sources)
	if err != nil || len(findings) != 1 || findings[0].State != "adopted" ||
		findings[0].Workflow != ".github/workflows/z-adopted.yml" {
		t.Fatalf("findings %+v, error %v", findings, err)
	}
	delete(sources, ".github/workflows/z-adopted.yml")
	if _, err := CheckWorkflowSources(sources); err == nil {
		t.Fatal("invalid workflow ignored without adoption evidence")
	}
}

func TestWorkflowSourceFindingsAreSorted(t *testing.T) {
	source := []byte(`jobs:
  ship:
    steps:
      - run: npm publish
`)
	findings, err := CheckWorkflowSources(map[string][]byte{
		".github/workflows/z.yml": source,
		".github/workflows/a.yml": source,
	})
	if err != nil || len(findings) != 2 || findings[0].Workflow != ".github/workflows/a.yml" ||
		findings[1].Workflow != ".github/workflows/z.yml" {
		t.Fatalf("findings %+v, error %v", findings, err)
	}
}

func TestProvenanceRecognitionBoundaries(t *testing.T) {
	tests := []struct {
		name string
		step step
		want bool
	}{
		{
			name: "unversioned official action",
			step: step{Uses: "actions/attest"},
		},
		{
			name: "empty official ref",
			step: step{Uses: "actions/attest@"},
		},
		{
			name: "SBOM-specific action",
			step: step{Uses: "actions/attest-sbom@v3"},
		},
		{
			name: "unified action in SBOM mode",
			step: step{
				Uses: "actions/attest@v4",
				With: map[string]string{"sbom-path": "sbom.spdx.json"},
			},
		},
		{
			name: "unified action with a custom predicate",
			step: step{
				Uses: "actions/attest@v4",
				With: map[string]string{
					"predicate-type": "https://example.com/custom",
					"predicate-path": "predicate.json",
				},
			},
		},
		{
			name: "explicit native OCI",
			step: step{
				Uses: "docker/build-push-action",
				With: map[string]string{"provenance": "true"},
			},
			want: true,
		},
		{
			name: "disabled native OCI",
			step: step{
				Uses: "docker/build-push-action@v6",
				With: map[string]string{"provenance": "false"},
			},
		},
		{
			name: "native PyPI",
			step: step{
				Uses: "pypa/gh-action-pypi-publish@v1",
				With: map[string]string{"attestations": "true"},
			},
			want: true,
		},
		{
			name: "other publisher",
			step: step{
				Uses: "vendor/publish@v1",
				With: map[string]string{"attestations": "true"},
			},
		},
		{
			name: "literal npm provenance",
			step: step{Run: "npm publish --provenance=true"},
			want: true,
		},
		{
			name: "dynamic npm provenance",
			step: step{Run: "npm publish --provenance=$FLAG"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stepDeclaresProvenance(tt.step); got != tt.want {
				t.Fatalf("adoption %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRenderConfigurationEscapesRepositoryControlledText(t *testing.T) {
	findings := []ConfigurationFinding{{
		Workflow:  ".github/workflows/\x1b]8;;https://example.invalid\x07x.yml",
		Job:       "ship\x1b[2J",
		Publisher: "vendor/\x9b31mpublish\u202e@v1",
		State:     StateMissing,
		Detail:    "line\nbreak",
	}}
	text, _ := RenderConfiguration(findings, strings.Repeat("a", 40))
	for _, raw := range []string{"\x1b", "\x07", "\x9b", "\u202e", "line\nbreak"} {
		if strings.Contains(text, raw) {
			t.Fatalf("raw control %q reached the terminal: %q", raw, text)
		}
	}
	for _, visible := range []string{`\x1b]8;;https://example.invalid\x07`, `ship\x1b[2J`, `\x9b31m`, `\u202e`, `line\x0abreak`} {
		if !strings.Contains(text, visible) {
			t.Fatalf("missing visible escape %q: %s", visible, text)
		}
	}
}

func TestTerminalSafeKeepsPatchLayout(t *testing.T) {
	safe, escaped := TerminalSafe("+  run: ok\n+\tkey: v")
	if escaped || safe != "+  run: ok\n+\tkey: v" {
		t.Fatalf("ordinary patch changed: %q", safe)
	}
	safe, escaped = TerminalSafe("-  run: ok\r\n+\tkey: v\r\n")
	if escaped || safe != "-  run: ok\r\n+\tkey: v\r\n" {
		t.Fatalf("CRLF patch changed: %q", safe)
	}
	safe, escaped = TerminalSafe("+  name: \x1b]0;title\x07\r+ \xff\n")
	if !escaped || safe != `+  name: \x1b]0;title\x07\x0d+ \xff`+"\n" {
		t.Fatalf("unsafe patch rendered as %q", safe)
	}
}
