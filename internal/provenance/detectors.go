package provenance

import (
	"path"
	"slices"
	"strings"
)

// Publisher kinds recognized in workflow source.
const (
	KindOCI     = "oci"
	KindPyPI    = "pypi"
	KindGem     = "gem"
	KindRelease = "release"
	KindNPM     = "npm"
	KindCrate   = "crate"
	KindMaven   = "maven"
	KindNuGet   = "nuget"
	// kindUnsupported marks publishing-like text that is not a recognized publisher.
	kindUnsupported = "unsupported"
)

// detector recognizes the workflow steps that publish one type of artifact:
// actions that publish it and commands that push it to its registry.
type detector struct {
	kind string
	// what names the artifact for readers, such as "container image".
	what     string
	actions  []actionMatcher
	commands []commandMatcher
	// subject is the conventional build output to attest when the command
	// doesn't name its files. It is a guess, so guidance marks it for review.
	subject string
}

// actionMatcher recognizes a publishing action by its lowercase owner/repo
// reference. publishes, when set, decides from the step's inputs whether this
// use of the action publishes.
type actionMatcher struct {
	name      string
	publishes func(with map[string]string) bool
}

// commandMatcher recognizes a publishing command by program and arguments.
type commandMatcher struct {
	programs []string
	matches  func(args []string) bool
	// filesAfter is the argument after which the command lists the files it
	// publishes, as in "gem push pkg/x.gem"; empty when it names none.
	filesAfter string
	// subject overrides the detector's conventional subject for this tool.
	subject string
}

// detectors is ordered so that a more specific artifact wins: a Maven or
// Gradle build that pushes an image with Jib is a container publisher.
var detectors = []detector{
	{
		kind: KindRelease, what: "GitHub release files",
		actions: []actionMatcher{
			{name: "softprops/action-gh-release"},
			{name: "ncipollo/release-action"},
			{name: "goreleaser/goreleaser-action", publishes: inputMentions("args", "release")},
		},
		commands: []commandMatcher{
			{programs: []string{"gh"}, matches: anyOf(subcommand("release", "create"), subcommand("release", "upload"))},
			{programs: []string{"goreleaser"}, matches: subcommand("release")},
		},
	},
	{
		kind: KindOCI, what: "container image",
		actions: []actionMatcher{
			{name: "docker/build-push-action"},
			{name: "redhat-actions/push-to-registry"},
		},
		commands: []commandMatcher{
			{programs: []string{"docker"}, matches: anyOf(hasArgs("push"), hasArgs("--push"))},
			{programs: []string{"podman", "buildah"}, matches: hasArgs("push")},
			{programs: []string{"ko"}, matches: anyOf(subcommand("build"), subcommand("publish"))},
			{programs: []string{"crane"}, matches: anyOf(subcommand("push"), subcommand("copy"), subcommand("cp"))},
			{programs: []string{"skopeo"}, matches: subcommand("copy")},
			{programs: []string{"pack"}, matches: hasArgs("build", "--publish")},
			{programs: []string{"mvn", "mvnw"}, matches: hasArgs("jib:build")},
			{programs: []string{"gradle", "gradlew"}, matches: hasArgs("jib")},
		},
	},
	{
		kind: KindNPM, what: "npm package",
		actions: []actionMatcher{
			{name: "js-devtools/npm-publish"},
			{name: "changesets/action", publishes: inputSet("publish")},
		},
		commands: []commandMatcher{
			{programs: []string{"npm", "pnpm", "bun", "lerna", "changeset"}, matches: subcommand("publish")},
			{programs: []string{"yarn"}, matches: anyOf(subcommand("publish"), subcommand("npm", "publish"))},
		},
	},
	{
		kind: KindPyPI, what: "PyPI package", subject: "dist/*",
		actions: []actionMatcher{{name: "pypa/gh-action-pypi-publish"}},
		commands: []commandMatcher{
			{programs: []string{"twine"}, matches: subcommand("upload"), filesAfter: "upload"},
			{programs: []string{"poetry", "flit", "hatch", "uv", "pdm"}, matches: subcommand("publish")},
		},
	},
	{
		kind: KindGem, what: "RubyGems package", subject: "pkg/*.gem",
		actions: []actionMatcher{{name: "rubygems/release-gem"}},
		commands: []commandMatcher{
			{programs: []string{"gem"}, matches: subcommand("push"), filesAfter: "push"},
			{programs: []string{"rake"}, matches: anyOf(hasArgs("release"), hasArgs("release:rubygem_push"))},
		},
	},
	{
		kind: KindCrate, what: "crates.io package", subject: "target/package/*.crate",
		actions: []actionMatcher{
			{name: "katyo/publish-crates"},
			{name: "release-plz/action", publishes: func(with map[string]string) bool { return with["command"] != "release-pr" }},
		},
		commands: []commandMatcher{{programs: []string{"cargo"}, matches: subcommand("publish")}},
	},
	{
		kind: KindMaven, what: "Maven artifacts", subject: "target/*.jar",
		commands: []commandMatcher{
			{programs: []string{"mvn", "mvnw"}, matches: anyOf(hasArgs("deploy"), hasArgs("deploy:deploy"), hasArgs("release:perform"))},
			{programs: []string{"gradle", "gradlew"}, matches: gradlePublishTask, subject: "build/libs/*.jar"},
		},
	},
	{
		kind: KindNuGet, what: "NuGet package", subject: "bin/Release/*.nupkg",
		commands: []commandMatcher{
			{programs: []string{"dotnet"}, matches: subcommand("nuget", "push"), filesAfter: "push"},
			{programs: []string{"nuget"}, matches: subcommand("push"), filesAfter: "push"},
		},
	},
}

// detection is what a step publishes, as far as its source shows.
type detection struct {
	*detector
	// command is the script line that publishes, for run steps.
	command string
	// files are literal file arguments of the publishing command, if any.
	files []string
	// subject is the conventional build output for the matching tool.
	subject string
}

// detectorFor returns the detector for kind, or nil.
func detectorFor(kind string) *detector {
	for i := range detectors {
		if detectors[i].kind == kind {
			return &detectors[i]
		}
	}
	return nil
}

// detect recognizes publishing configuration, not successful publication.
func detect(s step) (detection, bool) {
	if s.Uses != "" {
		return detectAction(s)
	}
	return detectScript(s.Run)
}

func detectAction(s step) (detection, bool) {
	name, _, _ := strings.Cut(strings.ToLower(s.Uses), "@")
	for i := range detectors {
		d := &detectors[i]
		for _, action := range d.actions {
			if action.name == name && (action.publishes == nil || action.publishes(s.With)) {
				return detection{detector: d, subject: d.subject}, true
			}
		}
	}
	return detection{}, false
}

// detectScript checks each simple command of each script line in order.
func detectScript(script string) (detection, bool) {
	for _, line := range scriptLines(script) {
		for _, command := range simpleCommands(line) {
			if found, ok := detectCommand(command); ok {
				found.command = line
				return found, true
			}
		}
	}
	return detection{}, false
}

func detectCommand(command string) (detection, bool) {
	words := unwrapCommand(strings.Fields(command))
	if len(words) == 0 {
		return detection{}, false
	}
	program, args := programName(words[0]), words[1:]
	for i := range detectors {
		d := &detectors[i]
		for _, matcher := range d.commands {
			if !slices.Contains(matcher.programs, program) || !matcher.matches(args) {
				continue
			}
			found := detection{detector: d, subject: d.subject}
			if matcher.subject != "" {
				found.subject = matcher.subject
			}
			if matcher.filesAfter != "" {
				found.files = filesAfter(command, matcher.filesAfter)
			}
			return found, true
		}
	}
	return detection{}, false
}

// publisher returns the kind a step publishes, kindUnsupported for steps that
// mention publishing without a recognized publisher, or empty.
func publisher(s step) string {
	if found, ok := detect(s); ok {
		return found.kind
	}
	if s.Uses != "" {
		return ""
	}
	text := strings.ToLower(s.Run)
	for _, word := range []string{"publish", "deploy", "buildx"} {
		if strings.Contains(text, word) {
			return kindUnsupported
		}
	}
	return ""
}

// scriptLines joins backslash continuations and collapses runs of spaces.
func scriptLines(script string) []string {
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(script, "\\\n", " "), "\n") {
		if line = strings.Join(strings.Fields(line), " "); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// commandLine picks the script line that publishes kind, or else the first
// line, so a finding can show what the step runs.
func commandLine(script, kind string) string {
	lines := scriptLines(script)
	if len(lines) == 0 {
		return ""
	}
	for _, line := range lines {
		if found, ok := detectScript(line); ok && found.kind == kind {
			return line
		}
	}
	return lines[0]
}

// simpleCommands splits a line at shell command separators. Quoting isn't
// modeled; this only decides which commands to look at.
func simpleCommands(line string) []string {
	return strings.FieldsFunc(line, func(r rune) bool { return strings.ContainsRune(";&|()", r) })
}

// commandWrappers run the command that follows them.
var commandWrappers = map[string]int{
	"sudo": 1, "env": 1, "time": 1, "exec": 1, "npx": 1, "bunx": 1, "pnpx": 1,
}

// pairedWrappers are two-word prefixes that run the command that follows them.
var pairedWrappers = []string{"bundle exec", "poetry run", "uv run", "pipx run", "pdm run", "hatch run", "python -m", "python3 -m"}

// unwrapCommand drops environment assignments and wrappers so the publishing
// program comes first, as in "bundle exec rake release".
func unwrapCommand(words []string) []string {
	for len(words) > 0 {
		switch {
		case strings.Contains(words[0], "=") && !strings.HasPrefix(words[0], "-"):
			words = words[1:]
		case commandWrappers[words[0]] > 0:
			words = words[commandWrappers[words[0]]:]
		case len(words) > 1 && slices.Contains(pairedWrappers, words[0]+" "+words[1]):
			words = words[2:]
		default:
			return words
		}
	}
	return words
}

// programName normalizes ./mvnw, /usr/bin/docker and similar paths.
func programName(word string) string {
	return strings.TrimSuffix(path.Base(word), ".exe")
}

// positional returns the arguments that aren't flags.
func positional(args []string) []string {
	var words []string
	for _, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			words = append(words, arg)
		}
	}
	return words
}

// subcommand matches commands whose first positional arguments are words.
func subcommand(words ...string) func([]string) bool {
	return func(args []string) bool {
		found := positional(args)
		return len(found) >= len(words) && slices.Equal(found[:len(words)], words)
	}
}

// hasArgs matches commands with every word among their arguments.
func hasArgs(words ...string) func([]string) bool {
	return func(args []string) bool {
		for _, word := range words {
			if !slices.Contains(args, word) {
				return false
			}
		}
		return true
	}
}

func anyOf(matchers ...func([]string) bool) func([]string) bool {
	return func(args []string) bool {
		return slices.ContainsFunc(matchers, func(match func([]string) bool) bool { return match(args) })
	}
}

// gradlePublishTask matches Gradle's publish tasks, such as publish and
// publishToSonatype, but not publishToMavenLocal, which stays on the runner.
func gradlePublishTask(args []string) bool {
	return slices.ContainsFunc(args, func(task string) bool {
		task = task[strings.LastIndex(task, ":")+1:]
		return strings.HasPrefix(task, "publish") && task != "publishToMavenLocal"
	})
}

func inputSet(name string) func(map[string]string) bool {
	return func(with map[string]string) bool { return strings.TrimSpace(with[name]) != "" }
}

func inputMentions(name, word string) func(map[string]string) bool {
	return func(with map[string]string) bool { return slices.Contains(strings.Fields(with[name]), word) }
}

// filesAfter returns the literal file arguments after word in command. It
// returns nil whenever it can't read them with confidence.
func filesAfter(command, word string) []string {
	// Actions substitutes ${{ }} before the shell runs, so words can't be read.
	if strings.Contains(command, "${{") {
		return nil
	}
	words, ok := shellWords(command)
	if !ok {
		return nil
	}
	index := slices.Index(words, word)
	if index < 0 {
		return nil
	}
	var files []string
	for _, arg := range words[index+1:] {
		if strings.HasPrefix(arg, "-") {
			// Flags may take values that look like files; don't guess.
			return nil
		}
		if !literalSubject(arg) {
			return nil
		}
		files = append(files, arg)
	}
	return files
}
