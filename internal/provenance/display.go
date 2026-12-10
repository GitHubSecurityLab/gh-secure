package provenance

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// TerminalSafe makes repository-controlled multi-line text inert on a terminal.
// Control characters (C0, DEL, C1, including ESC-initiated CSI/OSC sequences),
// bidirectional formatting and invalid UTF-8 are shown as visible escapes;
// newlines, CRLF line endings and tabs are kept. It reports whether anything
// was escaped.
func TerminalSafe(text string) (string, bool) {
	return escapeControls(text, true)
}

// DisplayField makes a single-line repository-controlled field inert on a terminal.
func DisplayField(text string) string {
	safe, _ := escapeControls(text, false)
	return safe
}

func escapeControls(text string, multiline bool) (string, bool) {
	var out strings.Builder
	escaped := false
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&out, `\x%02x`, text[i])
			escaped = true
		case multiline && (r == '\n' || r == '\t'):
			out.WriteRune(r)
		case multiline && strings.HasPrefix(text[i:], "\r\n"):
			out.WriteRune(r)
		case unicode.IsControl(r):
			fmt.Fprintf(&out, `\x%02x`, r)
			escaped = true
		case unicode.Is(unicode.Bidi_Control, r):
			fmt.Fprintf(&out, `\u%04x`, r)
			escaped = true
		default:
			out.WriteRune(r)
		}
		i += size
	}
	return out.String(), escaped
}
