// Package ui provides terminal streams and prompt capability for command interaction.
package ui

import (
	"io"
	"os"

	"github.com/cli/go-gh/v2/pkg/term"
)

// Streams separates command input, normal output, diagnostics, and prompt capability.
type Streams struct {
	// In supplies command input.
	In io.Reader
	// Out receives normal command output.
	Out io.Writer
	// ErrOut receives error diagnostics.
	ErrOut io.Writer
	// CanPrompt reports whether interactive input is available, independent of styling.
	CanPrompt bool
	// TerminalOutput selects the terminal layout, including when forced.
	TerminalOutput bool
	// ColorEnabled is true only when stdout is a terminal and color is supported and allowed.
	ColorEnabled bool
	richErrors   bool
	errorColor   bool
	width        int
}

// SystemStreams uses the process's standard streams and GitHub CLI terminal conventions.
// Prompt capability depends on actual terminal input, not forced terminal output.
func SystemStreams() Streams {
	terminal := term.FromEnv()
	terminalOutput, richErrors := terminal.IsTerminalOutput(), term.IsTerminal(os.Stderr)
	width := 0
	if terminalOutput || richErrors {
		if terminalWidth, _, err := terminal.Size(); err == nil {
			width = terminalWidth
		}
	}
	_, noColorSet := os.LookupEnv("NO_COLOR")
	noColor := noColorSet || term.IsColorDisabled()
	return Streams{
		In:             terminal.In(),
		Out:            terminal.Out(),
		ErrOut:         terminal.ErrOut(),
		CanPrompt:      term.IsTerminal(os.Stdin),
		TerminalOutput: terminalOutput,
		ColorEnabled:   outputColorEnabled(term.IsTerminal(os.Stdout), noColor, terminal.IsColorEnabled()),
		richErrors:     richErrors,
		errorColor:     !noColor,
		width:          width,
	}
}

func outputColorEnabled(terminalOutput, noColorSet, colorSupported bool) bool {
	return terminalOutput && !noColorSet && colorSupported
}
