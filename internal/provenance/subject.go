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

// releaseSubjects returns the literal file arguments of the first
// gh release create/upload command in script. It returns nil when there are
// none or any file is dynamic, so callers never present a partial guess.
func releaseSubjects(script string) []string {
	script = strings.ReplaceAll(script, "\\\n", " ")
	for _, line := range strings.Split(script, "\n") {
		location := ghReleaseCommand.FindStringIndex(line)
		if location == nil {
			continue
		}
		words, ok := shellWords(line[location[1]:])
		if !ok {
			return nil
		}
		return releaseFiles(words)
	}
	return nil
}

func releaseFiles(words []string) []string {
	var files []string
	tagSeen := false
	for i := 0; i < len(words); i++ {
		word := words[i]
		if strings.HasPrefix(word, "-") {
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
		if file == "" || strings.ContainsAny(file, "$`") {
			return nil
		}
		files = append(files, file)
	}
	return files
}

// shellWords splits the arguments that follow a command, stopping at the
// first unquoted command separator or comment. Quoted text keeps $ so dynamic
// values remain detectable. It reports false for unterminated quotes.
func shellWords(text string) ([]string, bool) {
	var words []string
	var word strings.Builder
	inWord := false
	var quote rune
	for _, r := range text {
		switch {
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
		case strings.ContainsRune(";&|<>", r) || (r == '#' && !inWord):
			if inWord && !fileDescriptor(r, word.String()) {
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

// fileDescriptor reports whether word is the descriptor of an attached
// redirection such as 2>&1, which is not a command argument.
func fileDescriptor(next rune, word string) bool {
	if next != '<' && next != '>' {
		return false
	}
	return strings.Trim(word, "0123456789") == ""
}
