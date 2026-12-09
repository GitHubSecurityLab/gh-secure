package ui

import (
	"fmt"
	"strings"
	"text/tabwriter"
)

func writeTable(output *strings.Builder, rows [][]string) error {
	writer := tabwriter.NewWriter(output, 0, 0, 2, ' ', tabwriter.StripEscape)
	for _, row := range rows {
		for index, field := range row {
			if index > 0 {
				if _, err := fmt.Fprint(writer, "\t"); err != nil {
					return err
				}
			}
			field = strings.NewReplacer("\t", " ", "\n", " ", "\r", " ").Replace(field)
			if _, err := fmt.Fprint(writer, field); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(writer); err != nil {
			return err
		}
	}
	return writer.Flush()
}

func stateColor(value string) string {
	switch strings.ToLower(value) {
	case "enabled":
		return ansiColor("32", value)
	case "disabled":
		return ansiColor("33", value)
	case "unknown":
		return ansiColor("35", value)
	case "unsupported", "not applicable":
		return ansiColor("36", value)
	default:
		return value
	}
}

func actionColor(value string) string {
	if strings.HasPrefix(strings.ToLower(value), "cannot enable") {
		return ansiColor("31", value)
	}
	return value
}

func ansiColor(code, value string) string {
	escape := string([]byte{tabwriter.Escape})
	return escape + "\x1b[" + code + "m" + value + "\x1b[0m" + escape
}
