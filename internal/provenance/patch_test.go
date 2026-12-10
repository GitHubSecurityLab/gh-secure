package provenance

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnifiedPatchAppliesAndShowsOnlyTheChange(t *testing.T) {
	var long strings.Builder
	for i := range 30 {
		long.WriteString("line " + strings.Repeat("x", i) + "\n")
	}
	body := long.String()
	tests := []struct {
		name, before, after string
	}{
		{"insertions far apart", "first\n" + body + "last\n", "first\nadded\n" + body + "last\nappended\n"},
		{"insertions close together", "a\nb\nc\nd\ne\n", "a\nX\nb\nc\nY\nd\ne\n"},
		{"replacement", body + "old\n" + body, body + "new\n" + body},
		{"adds a final newline", "a\nb", "a\nb\nc\n"},
		{"removes the final newline", "a\nb\n", "a\nb"},
		{"from empty", "", "a\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patch := unifiedPatch("w.yml", tt.before, tt.after)
			if strings.Count(patch, "line xxxxxxxxxxxxxxx\n") > 0 {
				t.Fatalf("patch includes lines far from any change:\n%s", patch)
			}
			dir := t.TempDir()
			file := filepath.Join(dir, "w.yml")
			if err := os.WriteFile(file, []byte(tt.before), 0o600); err != nil {
				t.Fatal(err)
			}
			apply := exec.CommandContext(t.Context(), "git", "apply", "-")
			apply.Dir = dir
			apply.Stdin = strings.NewReader(patch)
			if out, err := apply.CombinedOutput(); err != nil {
				t.Fatalf("git apply: %s %v\n%s", out, err, patch)
			}
			got, err := os.ReadFile(file)
			if err != nil || string(got) != tt.after {
				t.Fatalf("applied %q, want %q\n%s", got, tt.after, patch)
			}
		})
	}
}
