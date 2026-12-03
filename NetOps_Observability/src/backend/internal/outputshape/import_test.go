// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// untouchedDB fails the test if the importer reaches the database: every case
// here must be refused before a row is written.
type untouchedDB struct{ t *testing.T }

func (u untouchedDB) WithTenant(context.Context, string, bool, func(pgx.Tx) error) error {
	u.t.Fatal("the importer reached the database for a file it should have refused")
	return nil
}

func TestImportRefusesWhatTheFileStoreWouldDrop(t *testing.T) {
	good := func(id, cmd string) map[string]any {
		return map[string]any{"id": id, "name": "n", "command": cmd, "redact": []map[string]any{{"pattern": "SN[0-9A-Z]{8}"}}, "version": 2}
	}
	many := []map[string]any{}
	for i := 0; i <= MaxViewsPerTenant; i++ {
		many = append(many, good("ov-"+strings.Repeat("0", 21)+pad3(i), "show x "+itoa(i)))
	}
	cases := map[string]any{
		"non-concrete tenant": map[string]any{"*": []any{good("ov-000000000000000000000001", "show a")}},
		"invalid id":          map[string]any{"t-a": []any{good("bad", "show a")}},
		"invalid view":        map[string]any{"t-a": []any{map[string]any{"id": "ov-000000000000000000000001", "name": "n", "redact": []map[string]any{{"pattern": "a*"}}}}},
		"duplicate command":   map[string]any{"t-a": []any{good("ov-000000000000000000000001", "show a"), good("ov-000000000000000000000002", "SHOW a")}},
		"over the cap":        map[string]any{"t-a": many},
	}
	for name, file := range cases {
		raw, err := json.Marshal(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ImportFile(context.Background(), untouchedDB{t}, raw); err == nil {
			t.Errorf("%s: imported, want a refusal", name)
		}
	}
	if _, err := ImportFile(context.Background(), untouchedDB{t}, []byte("{not json")); err == nil {
		t.Error("a malformed file was imported")
	}
	if n, err := ImportFile(context.Background(), untouchedDB{t}, []byte("{}")); err != nil || n != 0 {
		t.Errorf("an empty file: %d, %v", n, err)
	}
}

func pad3(i int) string {
	s := itoa(i)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}
