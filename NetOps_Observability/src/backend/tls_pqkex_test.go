// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"bytes"
	"strings"
	"testing"

	"netops/backend/tlsconfig"
)

// tls_pqkex_test.go — PQC PR A: the api measures its post-quantum key-exchange
// posture at startup, WARNs when it is classical-only (or the TAC knob is
// mistyped) and exports netops_tls_pq_kex_hybrid, so a deferred box is visible.
// The wire behaviour itself is proven in tlsconfig/pqkex_test.go.

func envOnly(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestKexPostureReportAndMetric(t *testing.T) {
	cases := []struct {
		name      string
		knob      string
		wantLine  string
		wantLevel string // level of the posture line ("" = no warn expected)
		wantMsg   string
	}{
		{"default", "", `netops_tls_pq_kex_hybrid{mode="hybrid"} 1`, "", "post-quantum hybrid key exchange enabled"},
		{"deferred", "deferred", `netops_tls_pq_kex_hybrid{mode="deferred"} 0`, `"level":"warn"`, "post-quantum key exchange DEFERRED"},
		{"invalid", "defered", `netops_tls_pq_kex_hybrid{mode="invalid"} 1`, `"level":"warn"`, "unrecognised TLS_PQ_KEX value ignored"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureAppLog(t)
			p := reportKexPosture(envOnly(map[string]string{tlsconfig.PQKexEnv: tc.knob}))
			if p.ProbeErr != nil {
				t.Fatalf("probe: %v", p.ProbeErr)
			}
			out := logs.String()
			if !strings.Contains(out, tc.wantMsg) {
				t.Errorf("startup log missing %q:\n%s", tc.wantMsg, out)
			}
			if tc.wantLevel != "" && !strings.Contains(out, tc.wantLevel) {
				t.Errorf("startup log not at %s:\n%s", tc.wantLevel, out)
			}
			if tc.wantLevel == "" && strings.Contains(out, `"level":"warn"`) {
				t.Errorf("healthy default must not warn:\n%s", out)
			}
			var buf bytes.Buffer
			writeKexPostureMetrics(&buf, &p)
			if !strings.Contains(buf.String(), tc.wantLine) {
				t.Errorf("metrics = %q, want line %q", buf.String(), tc.wantLine)
			}
			if !strings.Contains(buf.String(), "# TYPE netops_tls_pq_kex_hybrid gauge") {
				t.Errorf("metrics missing TYPE line: %q", buf.String())
			}
		})
	}
}

// GODEBUG=tlsmlkem=0 strips the hybrids beneath the knob: the gauge must read 0
// with mode="hybrid" and the log must WARN — it can never hide.
func TestKexPostureGODEBUGIsVisible(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	logs := captureAppLog(t)
	p := reportKexPosture(envOnly(nil))
	if !strings.Contains(logs.String(), "post-quantum key exchange unavailable") {
		t.Errorf("GODEBUG-stripped hybrids must WARN:\n%s", logs.String())
	}
	var buf bytes.Buffer
	writeKexPostureMetrics(&buf, &p)
	if !strings.Contains(buf.String(), `netops_tls_pq_kex_hybrid{mode="hybrid"} 0`) {
		t.Errorf("metrics = %q, want mode=hybrid value 0", buf.String())
	}
}

func TestKexPostureMetricNilSafe(t *testing.T) {
	var buf bytes.Buffer
	writeKexPostureMetrics(&buf, nil)
	if buf.Len() != 0 {
		t.Errorf("nil posture emitted %q", buf.String())
	}
}
