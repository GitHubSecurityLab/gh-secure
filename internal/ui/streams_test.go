package ui

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSystemStreamsPresentation(t *testing.T) {
	t.Setenv("GH_FORCE_TTY", "40")
	t.Setenv("NO_COLOR", "1")
	streams := SystemStreams()
	if !streams.TerminalOutput || streams.ColorEnabled || streams.errorColor || streams.width != 40 {
		t.Fatalf("forced terminal with NO_COLOR: rich=%t, stdout color=%t, stderr color=%t, width=%d",
			streams.TerminalOutput, streams.ColorEnabled, streams.errorColor, streams.width)
	}
}

func TestRenderErrorUsesDiagnosticStreamStyle(t *testing.T) {
	var out, errOut bytes.Buffer
	err := errors.New("workflow directory unavailable\npublication coverage unknown")
	streams := Streams{Out: &out, ErrOut: &errOut, TerminalOutput: true, ColorEnabled: true}
	if renderErr := streams.RenderError(err); renderErr != nil {
		t.Fatal(renderErr)
	}
	if got := errOut.String(); got != "Error: "+err.Error()+"\n" || out.Len() != 0 {
		t.Fatalf("redirected error was not plain stderr: %q; stdout: %q", got, out.String())
	}
	errOut.Reset()
	streams.richErrors = true
	if renderErr := streams.RenderError(err); renderErr != nil {
		t.Fatal(renderErr)
	}
	assertOutputContains(t, errOut.String(), "────", "✗ Error: "+err.Error())
	if strings.Contains(errOut.String(), "\x1b") {
		t.Fatal("ANSI escapes were emitted for a no-color diagnostic")
	}
}

// TestSystemStreamsDoNotInferInputCapabilityFromForcedOutput checks prompt capability
// independently of forced terminal rendering.
func TestSystemStreamsDoNotInferInputCapabilityFromForcedOutput(t *testing.T) {
	t.Setenv("GH_FORCE_TTY", "120")
	if os.Getenv("GH_SECURE_TEST_STREAMS_SUBPROCESS") == "1" {
		streams := SystemStreams()
		if streams.In != os.Stdin || streams.Out != os.Stdout || streams.ErrOut != os.Stderr {
			t.Fatal("system streams do not use standard process streams")
		}
		if streams.CanPrompt {
			t.Fatal("forced terminal output enabled prompting with piped input")
		}
		if !streams.TerminalOutput || streams.ColorEnabled {
			t.Fatal("forced piped output must use the terminal layout without color")
		}
		return
	}

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestSystemStreamsDoNotInferInputCapabilityFromForcedOutput$")
	command.Env = append(os.Environ(), "GH_SECURE_TEST_STREAMS_SUBPROCESS=1")
	command.Stdin = strings.NewReader("owner/repo\n")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("system streams subprocess failed: %v\n%s", err, output)
	}
}
