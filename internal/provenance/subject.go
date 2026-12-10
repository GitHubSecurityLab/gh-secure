package provenance

import (
	"errors"
	"regexp"
	"strings"
)

var subjectExpression = regexp.MustCompile(`\$\{\{\s*([^{}]+?)\s*\}\}`)
var imageName = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)

// publisherSubject reads the name to put in a future attestation step. Tags and
// digests are not resolved: the new step references the build step's digest output.
func publisherSubject(tags, repo string, environments ...map[string]string) (string, error) {
	env := make(map[string]string)
	for _, values := range environments {
		for key, value := range values {
			env[key] = value
		}
	}
	tags = subjectExpression.ReplaceAllStringFunc(tags, func(token string) string {
		key := strings.TrimSpace(subjectExpression.FindStringSubmatch(token)[1])
		if key == "github.repository" {
			return strings.ToLower(repo)
		}
		if strings.HasPrefix(key, "env.") {
			if value, ok := env[strings.TrimPrefix(key, "env.")]; ok && !strings.Contains(value, "${{") {
				return value
			}
		}
		return token
	})
	subject := ""
	for _, tag := range strings.FieldsFunc(tags, func(r rune) bool { return r == ',' || r == '\n' }) {
		name := strings.TrimSpace(tag)
		// Remove unresolved tag expressions before examining the repository name.
		name, _, _ = strings.Cut(name, "@")
		if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
			name = name[:i]
		}
		if !imageName.MatchString(name) {
			return "", errors.New("OCI subject name is dynamic or unsupported; use manual guidance")
		}
		first, _, hasPath := strings.Cut(name, "/")
		if !strings.Contains(first, ".") && first != "localhost" {
			if !hasPath {
				name = "library/" + name
			}
			name = "docker.io/" + name
		}
		if subject != "" && subject != name {
			return "", errors.New("OCI publisher has multiple subject names; use manual guidance")
		}
		subject = name
	}
	if subject == "" {
		return "", errors.New("OCI publisher has no identifiable subject name; use manual guidance")
	}
	return subject, nil
}

// releaseValueFlags are gh release create/upload flags whose value is a separate argument.
var releaseValueFlags = map[string]bool{
	"-t": true, "--title": true, "-n": true, "--notes": true, "-F": true, "--notes-file": true,
	"--target": true, "-R": true, "--repo": true, "--discussion-category": true, "--notes-start-tag": true,
}

// changesDirectory matches a shell or PowerShell directory change, after
// which relative paths in a script are no longer relative to the repository root.
var changesDirectory = regexp.MustCompile(`(?i)(?:^|[\s;&|({])(?:cd|pushd|chdir|sl|set-location|push-location)(?:[\s;&|)}]|$)`)

// relocated reports whether relative paths in the step's script might not be
// relative to the repository root, where actions/attest resolves subject paths.
func relocated(s step, j job, w workflow) bool {
	return s.WorkingDirectory != "" || j.Defaults.Run.WorkingDirectory != "" ||
		w.Defaults.Run.WorkingDirectory != "" || changesDirectory.MatchString(s.Run)
}

// releaseSubjects returns the literal file arguments of the script's only
// gh release create/upload command. It returns nil whenever it can't read
// them with confidence, so callers show a placeholder rather than a guess.
func releaseSubjects(script string) []string {
	script = strings.ReplaceAll(script, "\\\n", " ")
	commands := ghReleaseCommand.FindAllStringIndex(script, -1)
	if len(commands) != 1 {
		return nil
	}
	end := commands[0][1]
	// The match can consume the character after "create" or "upload"; a
	// separator or newline there means no arguments follow on this line.
	if strings.ContainsAny(script[end-1:end], ";&|\n") {
		return nil
	}
	line, _, _ := strings.Cut(script[end:], "\n")
	// Actions substitutes ${{ }} before the shell runs, so words can't be read.
	if strings.Contains(line, "${{") {
		return nil
	}
	words, ok := shellWords(line)
	if !ok {
		return nil
	}
	return releaseFiles(words)
}

func releaseFiles(words []string) []string {
	var files []string
	tagSeen := false
	for i := 0; i < len(words); i++ {
		word := words[i]
		if strings.HasPrefix(word, "-") {
			if shortValueCluster(word) {
				return nil
			}
			if releaseValueFlags[word] {
				i++
			}
			continue
		}
		if !tagSeen {
			tagSeen = true
			continue
		}
		// gh accepts "file#display label"; only the file is a subject.
		file, _, _ := strings.Cut(word, "#")
		if !literalSubject(file) {
			return nil
		}
		files = append(files, file)
	}
	return files
}

// shortValueCluster reports combined short flags such as -dt, or a short flag
// with an attached value, when one of them takes a value this parser would misplace.
func shortValueCluster(word string) bool {
	return len(word) > 2 && word[1] != '-' && strings.ContainsAny(word[1:], "tnFR")
}

// literalSubject accepts a repository-relative file argument that
// actions/attest resolves as the shell did: no variables, substitutions,
// braces, subshells or ~, only globs. It must also be shown and written as a
// YAML block scalar line without escaping, so it can't start or end with space.
func literalSubject(file string) bool {
	return file != "" && strings.TrimSpace(file) == file && !strings.ContainsAny(file, "$`{}()~\u2028\u2029") &&
		DisplayField(file) == file && insideRepository(file)
}

func insideRepository(file string) bool {
	if strings.HasPrefix(file, "/") || strings.HasPrefix(file, `\`) {
		return false
	}
	for _, segment := range strings.FieldsFunc(file, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return false
		}
	}
	return true
}

// shellWords splits the arguments that follow a command, stopping at the
// first unquoted command separator or comment. Quoted text keeps $ so dynamic
// values remain detectable. It reports false for unterminated quotes, escapes
// and redirections, whose effect on the arguments it doesn't model.
func shellWords(text string) ([]string, bool) {
	var words []string
	var word strings.Builder
	inWord := false
	var quote rune
	for _, r := range text {
		switch {
		case r == '\\' && quote != '\'':
			return nil, false
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == ' ' || r == '\t':
			if inWord {
				words, inWord = append(words, word.String()), false
				word.Reset()
			}
		case r == '<' || r == '>':
			return nil, false
		case strings.ContainsRune(";&|", r) || (r == '#' && !inWord):
			if inWord {
				words = append(words, word.String())
			}
			return words, true
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, true
}
