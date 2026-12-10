package provenance

import (
	"fmt"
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
					Kind:      KindOCI,
					Step:      "Build and publish",
					Line:      15,
					StepID:    "image",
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
					Kind:      KindOCI,
					Step:      "Build and publish",
					Line:      15,
					StepID:    "image",
				},
				{
					Workflow:  ".github/workflows/unified-sbom.yml",
					Job:       "publish",
					Publisher: fixtureAttest,
					State:     "review",
					Step:      "Attest SBOM",
					Line:      22,
				},
			},
		},
		{
			name:     "provenance action is configured provenance",
			fixtures: []string{"provenance.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/provenance.yml",
					Job:       "publish",
					Publisher: fixtureAttest,
					State:     "configured",
					Step:      "Attest build provenance",
					Line:      22,
				},
			},
		},
		{
			name:     "native npm provenance is configured provenance",
			fixtures: []string{"npm-native.yml"},
			want: []ConfigurationFinding{
				{
					Workflow:  ".github/workflows/npm-native.yml",
					Job:       "publish",
					Publisher: "npm publisher with --provenance",
					State:     "configured",
					Step:      "Publish package",
					Line:      17,
					Command:   "npm publish --access public --provenance",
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
					Line:      9,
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
					State:     "configured",
					Step:      "Attest build provenance",
					Line:      22,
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
			state: "configured",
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
			state: "configured",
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
			name: "release action is a recognized publisher",
			source: `jobs:
  ship:
    steps:
      - uses: softprops/action-gh-release@pin
`,
			state: "missing",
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
		})
	}
}

func TestConditionalProvenanceIsAdoptionUnlessItNeverRuns(t *testing.T) {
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
			name: "conditional step counts",
			source: `jobs:
  ship:
    steps:
` + publisher + `      - if: github.event_name == 'push'
        uses: actions/attest@v4
`,
			want: []string{StateConfigured},
		},
		{
			name: "conditional job counts",
			source: `jobs:
  ship:
    if: startsWith(github.ref, 'refs/tags/')
    steps:
      - uses: actions/attest-build-provenance@v3
`,
			want: []string{StateConfigured},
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
			want: []string{StateConfigured},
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
	if err != nil || len(findings) != 1 || findings[0].State != StateConfigured {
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
	if err != nil || len(findings) != 1 || findings[0].State != StateConfigured ||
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

func TestFindingsLocateStepsForReaders(t *testing.T) {
	source := []byte(`jobs:
  release:
    steps:
      - name: Build
        run: python -m build
      - name: Create GitHub release
        run: |
          gh release create "v${VERSION}" dist/* \
            --title "v${VERSION}" \
            --generate-notes
`)
	findings, err := CheckConfiguration(source, ".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := []ConfigurationFinding{
		{
			Workflow: ".github/workflows/release.yml", Job: "release", State: StateReview,
			Step: "Build", Line: 4, Command: "python -m build", Unrecognized: true,
		},
		{
			Workflow: ".github/workflows/release.yml", Job: "release", State: StateMissing, Kind: KindRelease,
			Step: "Create GitHub release", Line: 6, Subjects: []string{"dist/*"},
			Command: `gh release create "v${VERSION}" dist/* --title "v${VERSION}" --generate-notes`,
		},
	}
	for i := range findings {
		findings[i].Detail = ""
	}
	if !reflect.DeepEqual(findings, want) {
		t.Fatalf("findings:\n%+v\nwant:\n%+v", findings, want)
	}
}

func TestReleaseSubjectsAreLiteralFileArguments(t *testing.T) {
	tests := []struct {
		name, script string
		want         []string
	}{
		{"files after the tag", `gh release create v1 dist/a.whl dist/b.tar.gz`, []string{"dist/a.whl", "dist/b.tar.gz"}},
		{"value flags are not files", `gh release create v1 --title "One two" -n notes --target main dist/*`, []string{"dist/*"}},
		{"display labels are dropped", `gh release upload v1 'app.zip#App bundle' --clobber`, []string{"app.zip"}},
		{"continuations are joined", "gh release create v1 \\\n  app.zip", []string{"app.zip"}},
		{"separators end the command", `gh release create v1 app.zip && echo done # out.zip`, []string{"app.zip"}},
		{"boolean short flags combine", `gh release create v1 -dp app.zip`, []string{"app.zip"}},
		{"dynamic files give no guess", `gh release create v1 app.zip "$ASSET"`, nil},
		{"no files", `gh release create v1 --generate-notes`, nil},
		{"unterminated quote", `gh release create v1 "app.zip`, nil},
		{"separator after the subcommand", "gh release create;cp a.zip b.zip", nil},
		{"arguments on the next line", "gh release create\nv1 a.zip", nil},
		{"several release commands", "gh release create v1 a.zip\ngh release upload v1 b.zip", nil},
		{"escapes", `gh release create v1 my\ file.zip`, nil},
		{"redirections", `gh release upload v1 a.zip 2>/dev/null "$ASSET"`, nil},
		{"short flags with a value", `gh release create v1 -dt Title a.zip`, nil},
		{"brace expansion", `gh release create v1 dist/{a,b}.zip`, nil},
		{"home directory", `gh release create v1 ~/a.zip`, nil},
		{"line separator", "gh release create v1 'a\u2028- run: evil'", nil},
		{"control character", "gh release create v1 'a\u0085b.zip'", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := releaseSubjects(tt.script); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("subjects %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReleaseRemedyKeepsReleasePermissionAndQuotesSubjects(t *testing.T) {
	tests := []struct {
		name     string
		subjects []string
		want     string
	}{
		{"glob is quoted for YAML", []string{"dist/*"}, `subject-path: "dist/*"` + "\n"},
		{"several files use a block", []string{"a.zip", "b.zip"}, "subject-path: |\n        a.zip\n        b.zip\n"},
		{"unknown files use a placeholder", nil, "subject-path: <path or glob of the files you publish>\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			remedy := RemedyFor(ConfigurationFinding{Kind: KindRelease, Step: "Ship", Subjects: tt.subjects}, "o/r", "")
			for _, want := range []string{"contents: write", "id-token: write", "attestations: write", AttestAction, tt.want} {
				if !strings.Contains(remedy.Snippet, want) {
					t.Fatalf("snippet lacks %q:\n%s", want, remedy.Snippet)
				}
			}
			if !strings.Contains(remedy.Fix, `the "Ship" step`) || !strings.Contains(remedy.Verify, "--repo o/r") {
				t.Fatalf("remedy %+v", remedy)
			}
		})
	}
}

func TestBuildAndPublishStepsAreAttestedAfterward(t *testing.T) {
	// A publishing step may build the files it uploads, so an attest step
	// placed before it could find nothing to attest.
	for _, kind := range []string{KindRelease, KindPyPI, KindCrate, KindMaven, KindGem} {
		remedy := RemedyFor(ConfigurationFinding{Kind: kind, Step: "Publish"}, "o/r", "")
		if !strings.Contains(remedy.Fix, `after the "Publish" step`) {
			t.Fatalf("%s fix should follow the publish step: %s", kind, remedy.Fix)
		}
	}
}

func TestRemedyPermissionsKeepWhatPublishersNeed(t *testing.T) {
	tests := []struct {
		name    string
		finding ConfigurationFinding
		want    []string
	}{
		{"release-gem pushes its tag", ConfigurationFinding{Kind: KindGem, Publisher: "rubygems/release-gem@v1"},
			[]string{"contents: write", "packages: write"}},
		{"gem push", ConfigurationFinding{Kind: KindGem}, []string{"contents: read", "packages: write"}},
		{"maven", ConfigurationFinding{Kind: KindMaven}, []string{"contents: read", "packages: write"}},
		{"npm", ConfigurationFinding{Kind: KindNPM}, []string{"contents: read", "packages: write", "id-token: write"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			snippet := RemedyFor(tt.finding, "o/r", "").Snippet
			for _, want := range append(tt.want, "also list any others the job uses") {
				if !strings.Contains(snippet, want) {
					t.Fatalf("snippet lacks %q:\n%s", want, snippet)
				}
			}
		})
	}
}

func TestNPMRemedyEditsTheExistingPublish(t *testing.T) {
	remedy := RemedyFor(ConfigurationFinding{Kind: KindNPM, Step: "Publish"}, "o/r", "")
	if strings.Contains(remedy.Snippet, "steps:") || strings.Contains(remedy.Snippet, "npm publish") {
		t.Fatalf("snippet adds a second publish:\n%s", remedy.Snippet)
	}
	if !strings.Contains(remedy.Fix, `Add --provenance to the publish command in the "Publish" step`) {
		t.Fatalf("fix %q", remedy.Fix)
	}
}

func TestVerifyCommandsNameEnterpriseHosts(t *testing.T) {
	for _, kind := range []string{KindRelease, KindOCI, KindCrate} {
		verify := RemedyFor(ConfigurationFinding{Kind: kind}, "o/r", "ghe.example.com").Verify
		if !strings.HasSuffix(verify, " --repo o/r --hostname ghe.example.com") {
			t.Fatalf("%s verify %q", kind, verify)
		}
	}
	if verify := RemedyFor(ConfigurationFinding{Kind: KindRelease}, "o/r", "").Verify; strings.Contains(verify, "--hostname") {
		t.Fatalf("github.com verify %q", verify)
	}
}

func TestImageRemedyReadsTheDigestFromTheStepID(t *testing.T) {
	workflow := func(firstID, pushID string) []byte {
		return []byte(`jobs:
  image:
    steps:
      - ` + firstID + `
        run: make
      - ` + pushID + `
        uses: docker/build-push-action@v6
        with:
          push: true
`)
	}
	tests := []struct {
		name, firstID, pushID, digest, fix string
	}{
		{"existing id", "name: Make", "id: push-image", "steps.push-image.outputs.digest", ""},
		{"unused id", "name: Make", "name: Push", "steps.build.outputs.digest", "give that step id: build "},
		{"taken id", "id: build", "name: Push", "steps.build-2.outputs.digest", "give that step id: build-2 "},
		{"id not usable in expressions", "name: Make", "id: ${{ matrix.id }}", "<digest the step pushed", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := CheckConfiguration(workflow(tt.firstID, tt.pushID), ".github/workflows/image.yml")
			if err != nil {
				t.Fatal(err)
			}
			var image ConfigurationFinding
			for _, f := range findings {
				if f.Kind == KindOCI {
					image = f
				}
			}
			remedy := RemedyFor(image, "o/r", "")
			if !strings.Contains(remedy.Snippet, tt.digest) {
				t.Fatalf("snippet lacks %q:\n%s", tt.digest, remedy.Snippet)
			}
			if hasFix := strings.Contains(remedy.Fix, "give that step id"); hasFix != (tt.fix != "") ||
				!strings.Contains(remedy.Fix, tt.fix) {
				t.Fatalf("fix %q, want %q", remedy.Fix, tt.fix)
			}
		})
	}
}

func TestProposedStepIDsAreUniqueWithinAJob(t *testing.T) {
	findings, err := CheckConfiguration([]byte(`jobs:
  images:
    steps:
      - uses: docker/build-push-action@v6
        with:
          push: true
      - id: build
        run: make
      - uses: docker/build-push-action@v6
        with:
          push: true
`), ".github/workflows/image.yml")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range findings {
		if f.Kind == KindOCI && f.NewStepID {
			ids = append(ids, f.StepID)
		}
	}
	if strings.Join(ids, ",") != "build-2,build-3" {
		t.Fatalf("proposed ids %v, want build-2 and build-3", ids)
	}
}

func TestReleaseSubjectsNeedLiteralRepositoryRelativePaths(t *testing.T) {
	const release = "gh release create v1 dist/a.zip"
	tests := []struct{ name, workflow string }{
		{"step working directory", "jobs:\n  r:\n    steps:\n      - working-directory: pkg\n        run: " + release + "\n"},
		{"job default", "jobs:\n  r:\n    defaults:\n      run:\n        working-directory: pkg\n    steps:\n      - run: " + release + "\n"},
		{"workflow default", "defaults:\n  run:\n    working-directory: pkg\njobs:\n  r:\n    steps:\n      - run: " + release + "\n"},
		{"cd in the script", "jobs:\n  r:\n    steps:\n      - run: cd pkg && " + release + "\n"},
		{"Set-Location in the script", "jobs:\n  r:\n    steps:\n      - shell: pwsh\n        run: Set-Location pkg; " + release + "\n"},
		{"absolute path", "jobs:\n  r:\n    steps:\n      - run: gh release create v1 /tmp/a.zip\n"},
		{"parent directory", "jobs:\n  r:\n    steps:\n      - run: gh release create v1 dist/../../a.zip\n"},
		{"leading space", "jobs:\n  r:\n    steps:\n      - run: gh release create v1 '  a.zip' b.zip\n"},
		{"subshell", "jobs:\n  r:\n    steps:\n      - run: (set -x; gh release create v1 dist/a.zip)\n"},
		{"expression tag", "jobs:\n  r:\n    steps:\n      - run: gh release create ${{ github.ref_name }} --generate-notes\n"},
		{"expression flag value", "jobs:\n  r:\n    steps:\n      - run: gh release create v1 --title ${{ github.ref_name }} dist/a.zip\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := CheckConfiguration([]byte(tt.workflow), ".github/workflows/r.yml")
			if err != nil {
				t.Fatal(err)
			}
			if len(findings) != 1 || findings[0].Kind != KindRelease || findings[0].Subjects != nil {
				t.Fatalf("findings %+v", findings)
			}
		})
	}
}

func TestFindingLinesSkipEmptyStepItems(t *testing.T) {
	findings, err := CheckConfiguration([]byte("jobs:\n  r:\n    steps:\n      -\n      - ~\n      - run: npm publish\n"), ".github/workflows/r.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Line != 6 {
		t.Fatalf("findings %+v, want the npm publish step at line 6", findings)
	}
}

func TestAliasExpansionIsLimitedAcrossTheWholeWorkflow(t *testing.T) {
	// Each layer alone stays under yaml.v3's alias limits; together they
	// would decode 50*50*50 entries if each layer were decoded separately.
	var source strings.Builder
	source.WriteString("x-anchors:\n  with: &with {")
	for i := range 50 {
		fmt.Fprintf(&source, "k%d: v, ", i)
	}
	source.WriteString("}\n  step: &step {uses: o/a@v1, with: *with}\n  steps: &steps [")
	source.WriteString(strings.Repeat("*step, ", 50))
	source.WriteString("]\n  job: &job {steps: *steps}\njobs:\n")
	for i := range 50 {
		fmt.Fprintf(&source, "  j%d: *job\n", i)
	}
	if _, err := CheckConfiguration([]byte(source.String()), ".github/workflows/bomb.yml"); err == nil {
		t.Fatal("aliased workflow was accepted")
	}
	if _, ok := AttestationConfiguration([]byte(source.String()), ".github/workflows/bomb.yml"); ok {
		t.Fatal("aliased workflow reported configuration")
	}
}

func TestLocalReusableWorkflowsAreInspectedAsTheirOwnFiles(t *testing.T) {
	source := `jobs:
  local:
    uses: ./.github/workflows/publish.yml
  external:
    uses: o/shared/.github/workflows/publish.yml@v1
`
	findings, err := CheckConfiguration([]byte(source), ".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Job != "external" || findings[0].State != StateReview {
		t.Fatalf("findings %+v, want one review finding for the external workflow", findings)
	}
}
