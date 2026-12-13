// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func loginMetrics(s *LoginStore) string {
	var b bytes.Buffer
	WriteLoginMetrics(&b, s)
	return b.String()
}

func TestLoginMetricsCountWhatCannotBeOpened(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, true)
	if got := loginMetrics(st); !strings.Contains(got, "netops_device_login_store_up 1\n") ||
		!strings.Contains(got, "netops_device_logins_saved 0\n") {
		t.Fatalf("an empty store is usable and holds nothing:\n%s", got)
	}
	for _, scope := range []string{"acme", "globex"} {
		if _, err := st.Set(scope, LoginInput{Username: scope + "-ro", Password: canaryPassword}, "ops"); err != nil {
			t.Fatal(err)
		}
	}
	if got := loginMetrics(st); !strings.Contains(got, "netops_device_logins_saved 2\n") ||
		!strings.Contains(got, "netops_device_logins_unreadable 0\n") {
		t.Fatalf("both logins open:\n%s", got)
	}
	doc, err := st.read()
	if err != nil {
		t.Fatal(err)
	}
	rec := doc.Logins["acme"]
	rec.Password = "not-sealed-by-us"
	doc.Logins["acme"] = rec
	if err := st.write(doc); err != nil {
		t.Fatal(err)
	}
	got := loginMetrics(st)
	if !strings.Contains(got, "netops_device_logins_saved 2\n") || !strings.Contains(got, "netops_device_logins_unreadable 1\n") {
		t.Fatalf("one of the two cannot be opened:\n%s", got)
	}
	// §3a and §8: numbers only, no tenant, account or secret.
	for _, leak := range []string{"acme", "globex", canaryPassword, "not-sealed-by-us"} {
		if strings.Contains(got, leak) {
			t.Errorf("the metrics carry %q", leak)
		}
	}
}

func TestLoginMetricsSayWhenTheStoreIsUnusable(t *testing.T) {
	kv := newMemKV()
	st := newLoginStore(t, kv, true)
	kv.err = errors.New("database is away")
	for name, s := range map[string]*LoginStore{"never built": nil, "cannot be read": st} {
		got := loginMetrics(s)
		if !strings.Contains(got, "netops_device_login_store_up 0\n") {
			t.Errorf("%s: must read as down:\n%s", name, got)
		}
		if strings.Contains(got, "netops_device_logins_") {
			t.Errorf("%s: the counts are unknown and must be left out:\n%s", name, got)
		}
	}
}
