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
