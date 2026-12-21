package ui

import (
	"fmt"
	"strings"

	"github.com/GitHubSecurityLab/gh-secure/internal/security"
)

const (
	bold    = "1"
	muted   = "2"
	green   = "32"
	yellow  = "33"
	blue    = "34"
	magenta = "35"
	red     = "31"
)

// narrowTerminalWidth is the width below which rows wrap onto two lines.
const narrowTerminalWidth = 64

func (s Streams) style(code, text string) string {
	if !s.ColorEnabled {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s Streams) heading(text *strings.Builder, title string) {
	rule := s.style(muted, s.rule("═"))
	fmt.Fprintf(text, "%s\n%s\n%s\n", rule, s.style(bold, title), rule)
}

func (s Streams) followUp(text *strings.Builder, label, url string) {
	if s.TerminalOutput {
		fmt.Fprintf(text, "  %s %s\n    %s\n", s.style(blue, "ℹ"), label, url)
	} else {
		fmt.Fprintf(text, "%s: %s\n", label, url)
	}
}

func (s Streams) rule(glyph string) string {
	width := 70
	if s.width > 0 {
		width = min(width, s.width)
	}
	return strings.Repeat(glyph, width)
}

func (s Streams) checkRow(text *strings.Builder, icon, color, label, status string) {
	if s.width > 0 && s.width < narrowTerminalWidth {
		fmt.Fprintf(text, "  %s %s\n    %s\n", s.style(color, icon), label, s.style(color, status))
	} else {
		fmt.Fprintf(text, "  %s %-36s %s\n", s.style(color, icon), label, s.style(color, status))
	}
}

func outcomeMarker(outcome security.Outcome) (string, string) {
	switch outcome {
	case security.OutcomeAlreadyEnabled, security.OutcomeApplied:
		return "✓", green
	case security.OutcomePlanned:
		return "▶", yellow
	case security.OutcomePartial:
		return "⚠", yellow
	case security.OutcomeFailed:
		return "✗", red
	case security.OutcomeManaged:
		return "ℹ", blue
	default:
		return "⊘", muted
	}
}

// RenderError separates diagnostics from the report without changing their text.
func (s Streams) RenderError(err error) error {
	if !s.richErrors {
		return writeAll(s.ErrOut, "error diagnostic", fmt.Sprintf("Error: %s\n", err))
	}
	s.ColorEnabled = s.errorColor
	return writeAll(s.ErrOut, "error diagnostic", fmt.Sprintf("\n%s\n%s %s\n",
		s.style(muted, s.rule("─")), s.style(red, "✗ Error:"), err))
}
