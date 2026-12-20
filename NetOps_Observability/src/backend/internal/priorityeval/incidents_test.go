// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritystore"
)

func incidentFixture(t *testing.T, rows []AlertIncident, answering map[string]bool, ansErr error) *Incidents {
	t.Helper()
	in, err := NewIncidents(IncidentReads{
		Active: func(_ context.Context, rules []string, limit int) ([]AlertIncident, error) {
			if strings.Join(rules, ",") != "DeviceUnreachable,SiteCollectionLost" || limit != 500 {
				t.Errorf("listing asked for %v (limit %d)", rules, limit)
			}
			return rows, nil
		},
		Answering: func(context.Context, string) (map[string]bool, error) { return answering, ansErr },
		Roles: func(_ context.Context, tenant string) (map[string]DeviceRole, error) {
			if tenant != "acme" {
				return nil, nil
			}
			return map[string]DeviceRole{"dev-core": {Role: "core_router", Confidence: "strong"}}, nil
		},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestAnUnreachableCoreRouterIsAssessedAsADeviceDown(t *testing.T) {
	at := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	in := incidentFixture(t, []AlertIncident{
		{Tenant: "acme", ID: "inc-1", Rule: "DeviceUnreachable", Device: "DEV-CORE", Updated: at},
		{Tenant: "acme", ID: "inc-2", Rule: "SiteCollectionLost", Title: "Collection lost for site dfw", Updated: at},
		{Tenant: "acme", ID: "inc-3", Rule: "NotAKind", Updated: at},
	}, map[string]bool{}, nil)
	subs, truncated, err := in.Open(t.Context())
	if err != nil || truncated || len(subs) != 2 {
		t.Fatalf("subjects %+v %v %v (an unknown rule must be skipped)", subs, truncated, err)
	}
	if subs[0].Ref.Kind != prioritystore.KindIncident || subs[0].Version != at.Format(time.RFC3339Nano) {
		t.Fatalf("subject %+v", subs[0])
	}
	f, err := in.Faults(t.Context(), subs[0])
	if err != nil || len(f) != 1 || f[0].Role != "core_router" || f[0].Answers[casepriority.CoreOrHub] != true || f[0].Recovered {
		t.Fatalf("device fault %+v %v", f, err)
	}
	if r := casepriority.Assess(f); r.Class != casepriority.DeviceDown {
		t.Fatalf("class %v", r.Class)
	}
	site, err := in.Faults(t.Context(), subs[1])
	if err != nil || site[0].Where != "Collection lost for site dfw" || len(site[0].Answers) != 0 {
		t.Fatalf("site fault %+v %v", site, err)
	}
	if _, err := in.Faults(t.Context(), Subject{Tenant: "globex", Ref: prioritystore.Subject{Kind: prioritystore.KindIncident, ID: "inc-1"}}); err == nil {
		t.Error("another tenant's subject id read acme's incident")
	}
}

func TestRecoveryIsTheCollectorReadingTheDeviceNeverTheAlertGone(t *testing.T) {
	rows := []AlertIncident{{Tenant: "acme", ID: "inc-1", Rule: "DeviceUnreachable", Device: "dev-core"}}
	for name, tc := range map[string]struct {
		ans  map[string]bool
		err  error
		want bool
	}{
		"answering":     {map[string]bool{"dev-core": true}, nil, true},
		"still silent":  {map[string]bool{"dev-core": false}, nil, false},
		"not listed":    {map[string]bool{}, nil, false},
		"read failed":   {map[string]bool{"dev-core": true}, errors.New("vm down"), false},
		"no reader map": {nil, nil, false},
	} {
		in := incidentFixture(t, rows, tc.ans, tc.err)
		subs, _, _ := in.Open(t.Context())
		f, err := in.Faults(t.Context(), subs[0])
		if err != nil || f[0].Recovered != tc.want {
			t.Errorf("%s: recovered=%v, want %v (%v)", name, f[0].Recovered, tc.want, err)
		}
	}
}

type fakeSource struct {
	subs  []Subject
	err   error
	asked []string
}

func (f *fakeSource) Open(context.Context) ([]Subject, bool, error) { return f.subs, false, f.err }
func (f *fakeSource) Faults(_ context.Context, s Subject) ([]casepriority.Fault, error) {
	f.asked = append(f.asked, s.Ref.ID)
	return nil, nil
}

func TestSourcesRouteByKindAndSurviveOneFailing(t *testing.T) {
	cases := &fakeSource{subs: []Subject{{Tenant: "acme", Ref: prioritystore.Subject{Kind: prioritystore.KindCase, ID: "c1"}}}}
	incs := &fakeSource{subs: []Subject{{Tenant: "acme", Ref: prioritystore.Subject{Kind: prioritystore.KindIncident, ID: "i1"}}}}
	src, err := NewSources(map[string]Source{prioritystore.KindCase: cases, prioritystore.KindIncident: incs})
	if err != nil {
		t.Fatal(err)
	}
	subs, _, err := src.Open(t.Context())
	if err != nil || len(subs) != 2 {
		t.Fatalf("%v %v", subs, err)
	}
	for _, s := range subs {
		if _, err := src.Faults(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(cases.asked, ",") != "c1" || strings.Join(incs.asked, ",") != "i1" {
		t.Fatalf("routing: cases %v incidents %v", cases.asked, incs.asked)
	}
	incs.err = errors.New("pg down")
	if subs, _, err := src.Open(t.Context()); err != nil || len(subs) != 1 {
		t.Fatalf("one source failing stopped the other: %v %v", subs, err)
	}
	cases.err = errors.New("ch down")
	if _, _, err := src.Open(t.Context()); err == nil {
		t.Fatal("every source failing was not an error")
	}
	var b bytes.Buffer
	if err := src.WriteMetrics(&b); err != nil || !strings.Contains(b.String(), `source_failures_total{source="incident"} 2`) ||
		!strings.Contains(b.String(), `source_failures_total{source="case"} 1`) {
		t.Fatalf("metrics: %s %v", b.String(), err)
	}
	if _, err := NewSources(map[string]Source{"other": cases}); err == nil {
		t.Error("an unknown kind was accepted")
	}
}
