// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"encoding/csv"
	"fmt"
	"io"
	"strings"
)

// MaxExport bounds one downloaded file. A longer trail is taken in parts, with
// since and before; the response says when a file is not the whole answer.
const MaxExport = 10000

// WriteCSV writes a header and rows that a spreadsheet shows and never runs: a
// cell that would start a formula gets a leading apostrophe. Names, paths and
// browser strings in the trail are other people's text (§3).
func WriteCSV(w io.Writer, header []string, rows [][]string) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}
	for _, row := range rows {
		safe := make([]string, len(row))
		for i, cell := range row {
			safe[i] = csvText(cell)
		}
		if err := cw.Write(safe); err != nil {
			return fmt.Errorf("write row: %w", err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	return nil
}

func csvText(s string) string {
	if t := strings.TrimLeft(s, " "); t != "" && strings.ContainsRune("=+-@\t\r\n", rune(t[0])) {
		return "'" + s
	}
	return s
}
