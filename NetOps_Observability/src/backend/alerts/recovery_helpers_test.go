// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import (
	"strings"
	"sync"
	"testing"

	"netops/backend/internal/alertrecovery"
)

// recoveryProbe is a fake probe: the subjects (values of label) it reports
// as present.
type recoveryProbe struct {
	mu      sync.Mutex
	label   string
	devices []string
	err     error
	calls   int
}

func (p *recoveryProbe) set(devices ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.devices, p.err = devices, nil
}

func (p *recoveryProbe) fn(Rule) ([]Sample, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return nil, p.err
	}
	out := make([]Sample, 0, len(p.devices))
	for _, d := range p.devices {
		out = append(out, Sample{Labels: map[string]string{p.label: d}, Value: 1})
	}
	return out, nil
}

// validatedRecovery declares each rule as presence-validated on the device
// label and wires a probe that reports the given devices present. Since
// governance policy 1 an alert resolves only on a validated recovery, over
// alertrecovery.RequiredClearTicks ticks; tests that pin the resolution leg
// use this to provide one.
func validatedRecovery(t *testing.T, e *Engine, rules []string, devices ...string) *recoveryProbe {
	t.Helper()
	return validatedRecoveryOn(t, e, rules, "device", devices...)
}

// validatedRecoveryOn is validatedRecovery joined on another label.
func validatedRecoveryOn(t *testing.T, e *Engine, rules []string, label string, values ...string) *recoveryProbe {
	t.Helper()
	var b strings.Builder
	b.WriteString(`{"version":1,"rules":[`)
	for i, r := range rules {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"rule":"` + r + `","mode":"presence","selector":"up","match":["` + label + `"]}`)
	}
	b.WriteString(`]}`)
	cat, err := alertrecovery.Load(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	e.SetRecoveryCatalogue(cat, nil)
	p := &recoveryProbe{label: label, devices: values}
	e.probeFn = p.fn
	return p
}
