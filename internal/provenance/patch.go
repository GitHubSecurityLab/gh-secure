package provenance

import (
	"fmt"
	"slices"
	"strings"
)

const (
	patchContext   = 3
	noFinalNewline = "\\ No newline at end of file\n"
)

type lineEdit struct {
	op   byte // ' ' kept, '-' removed, '+' added
	line string
}

// unifiedPatch returns a git-applicable diff of before and after with
// patchContext lines of context around each change.
func unifiedPatch(file, before, after string) string {
	edits := lineDiff(patchLines(before), patchLines(after))
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n", file, file)
	oldLine, newLine := 0, 0
	for start := 0; start < len(edits); {
		first := nextChange(edits, start)
		if first == len(edits) {
			break
		}
		from := max(first-patchContext, start)
		end := hunkEnd(edits, first)
		oldLine, newLine = advance(edits[start:from], oldLine, newLine)
		writeHunk(&out, edits[from:end], oldLine, newLine)
		oldLine, newLine = advance(edits[from:end], oldLine, newLine)
		start = end
	}
	return out.String()
}

// patchLines keeps each line's newline so a missing final newline is a change.
func patchLines(text string) []string {
	lines := strings.SplitAfter(text, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

func nextChange(edits []lineEdit, from int) int {
	for from < len(edits) && edits[from].op == ' ' {
		from++
	}
	return from
}

// hunkEnd extends a hunk over changes separated by at most twice the context.
func hunkEnd(edits []lineEdit, change int) int {
	last := change
	for i := change; i < len(edits) && i-last <= 2*patchContext; i++ {
		if edits[i].op != ' ' {
			last = i
		}
	}
	return min(last+1+patchContext, len(edits))
}

func advance(edits []lineEdit, oldLine, newLine int) (int, int) {
	for _, e := range edits {
		if e.op != '+' {
			oldLine++
		}
		if e.op != '-' {
			newLine++
		}
	}
	return oldLine, newLine
}

func writeHunk(out *strings.Builder, edits []lineEdit, oldLine, newLine int) {
	oldEnd, newEnd := advance(edits, oldLine, newLine)
	fmt.Fprintf(out, "@@ -%s +%s @@\n", hunkRange(oldLine, oldEnd-oldLine), hunkRange(newLine, newEnd-newLine))
	for _, e := range edits {
		out.WriteByte(e.op)
		out.WriteString(e.line)
		if !strings.HasSuffix(e.line, "\n") {
			out.WriteString("\n" + noFinalNewline)
		}
	}
}

// hunkRange uses unified diff numbering: an empty range names the line before it.
func hunkRange(start, count int) string {
	if count > 0 {
		start++
	}
	return fmt.Sprintf("%d,%d", start, count)
}

// lineDiff is Myers' shortest edit script; suggestions add a few lines, so
// the number of rounds stays small.
func lineDiff(a, b []string) []lineEdit {
	n, m := len(a), len(b)
	offset := n + m
	v := make([]int, 2*offset+2)
	var trace [][]int
	for d := 0; d <= offset; d++ {
		trace = append(trace, slices.Clone(v))
		for k := -d; k <= d; k += 2 {
			x := v[offset+k+1]
			if k != -d && (k == d || v[offset+k-1] >= v[offset+k+1]) {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x, y = x+1, y+1
			}
			v[offset+k] = x
			if x >= n && y >= m {
				return backtrack(trace, a, b, offset)
			}
		}
	}
	return nil
}

func backtrack(trace [][]int, a, b []string, offset int) []lineEdit {
	var edits []lineEdit
	x, y := len(a), len(b)
	for d := len(trace) - 1; d >= 0; d-- {
		v, k := trace[d], x-y
		previous := k + 1
		if k != -d && (k == d || v[offset+k-1] >= v[offset+k+1]) {
			previous = k - 1
		}
		previousX := v[offset+previous]
		previousY := previousX - previous
		for x > previousX && y > previousY {
			x, y = x-1, y-1
			edits = append(edits, lineEdit{' ', a[x]})
		}
		if d == 0 {
			break
		}
		if x == previousX {
			edits = append(edits, lineEdit{'+', b[y-1]})
		} else {
			edits = append(edits, lineEdit{'-', a[x-1]})
		}
		x, y = previousX, previousY
	}
	slices.Reverse(edits)
	return edits
}
