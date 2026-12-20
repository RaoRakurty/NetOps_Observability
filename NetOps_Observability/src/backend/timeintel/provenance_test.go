// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"encoding/json"
	"os"
	"testing"
)

func TestClassOf(t *testing.T) {
	cases := []struct {
		name string
		ev   EventType
		src  TimestampSource
		ref  MeasurementRef
		want ProvenanceClass
	}{
		// Positive.
		{"engine-measured detection", EvDetected, SrcObserved, MeasurementRef{}, ProvTelemetryVerified},
		{"engine-measured correlation", EvCorrelationCompleted, SrcObserved, MeasurementRef{}, ProvTelemetryVerified},
		{"qualified onset", EvImpactStarted, SrcObserved, MeasurementRef{Kind: KindOnsetQualified}, ProvTelemetryVerified},
		{"reconciled recovery", EvRecovered, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvTelemetryVerified},
		{"operator entry with actor", EvRecovered, SrcUserEntered, MeasurementRef{Actor: "user:lee"}, ProvOperatorConfirmed},
		{"SNOW restoration field", EvRecovered, SrcITSM, MeasurementRef{Kind: KindRestorationField}, ProvOperatorConfirmed},
		{"external monitor", EvRecovered, SrcITSM, MeasurementRef{Kind: KindMonitor}, ProvExternallyMeasured},
		{"PD acknowledgement", EvAcknowledged, SrcITSM, MeasurementRef{}, ProvExternallyMeasured},
		{"import with origin", EvRecovered, SrcImported, MeasurementRef{OriginalClass: ProvTelemetryVerified, OriginRef: "other-nms:inc-42"}, ProvTelemetryVerified},
		// Negative: never a restoration.
		{"ticket resolution as recovery", EvRecovered, SrcITSM, MeasurementRef{}, ProvAdministrative},
		{"ticket resolution kind", EvRecovered, SrcObserved, MeasurementRef{Kind: KindTicketResolution}, ProvAdministrative},
		{"case closure", EvRecovered, SrcObserved, MeasurementRef{Kind: KindCaseClosure}, ProvAdministrative},
		{"last anomaly", EvRecovered, SrcObserved, MeasurementRef{Kind: KindLastAnomaly}, ProvInferred},
		{"quiet window end", EvRecovered, SrcObserved, MeasurementRef{Kind: KindQuietWindowEnd}, ProvInferred},
		{"resolved event", EvResolved, SrcObserved, MeasurementRef{}, ProvAdministrative},
		{"closed by an operator is still paperwork", EvClosed, SrcUserEntered, MeasurementRef{Actor: "user:lee"}, ProvAdministrative},
		{"synthetic", EvRecovered, SrcSynthetic, MeasurementRef{Kind: KindRecoveryReconciled}, ProvEstimated},
		// Contradictory: a claimed kind that does not fit the event.
		{"onset kind on a recovery", EvRecovered, SrcObserved, MeasurementRef{Kind: KindOnsetQualified}, ProvInferred},
		{"recovery kind on an onset", EvImpactStarted, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvInferred},
		// P5-2 telemetry boundaries.
		{"first observed, qualified", EvFirstObserved, SrcObserved, MeasurementRef{Kind: KindOnsetQualified}, ProvTelemetryVerified},
		{"first observed, unqualified", EvFirstObserved, SrcObserved, MeasurementRef{}, ProvInferred},
		{"service restored, reconciled", EvServiceRestored, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvTelemetryVerified},
		{"component recovered, reconciled", EvComponentRecovered, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvTelemetryVerified},
		{"service restored, onset kind", EvServiceRestored, SrcObserved, MeasurementRef{Kind: KindOnsetQualified}, ProvInferred},
		{"component recovered, quiet window", EvComponentRecovered, SrcObserved, MeasurementRef{Kind: KindQuietWindowEnd}, ProvInferred},
		{"last observed, quiet window", EvLastObserved, SrcInferred, MeasurementRef{Kind: KindQuietWindowEnd}, ProvInferred},
		{"last observed claimed observed", EvLastObserved, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvInferred},
		{"observed mitigation is not proof", EvMitigated, SrcObserved, MeasurementRef{Kind: KindRecoveryReconciled}, ProvInferred},
		{"last anomaly beats an actor", EvRecovered, SrcUserEntered, MeasurementRef{Kind: KindLastAnomaly, Actor: "user:lee"}, ProvInferred},
		{"quiet window end beats an actor", EvRecovered, SrcUserEntered, MeasurementRef{Kind: KindQuietWindowEnd, Actor: "user:lee"}, ProvInferred},
		{"restoration field on a mitigation", EvMitigated, SrcITSM, MeasurementRef{Kind: KindRestorationField}, ProvAdministrative},
		// Missing evidence.
		{"observed recovery without reconciliation", EvRecovered, SrcObserved, MeasurementRef{}, ProvInferred},
		{"observed onset without qualification", EvImpactStarted, SrcObserved, MeasurementRef{}, ProvInferred},
		{"operator entry without actor", EvRecovered, SrcUserEntered, MeasurementRef{}, ProvUnknown},
		{"import without origin ref", EvRecovered, SrcImported, MeasurementRef{OriginalClass: ProvTelemetryVerified}, ProvUnknown},
		{"import with a made-up class", EvRecovered, SrcImported, MeasurementRef{OriginalClass: "gold", OriginRef: "x"}, ProvUnknown},
		{"unknown source", EvRecovered, "", MeasurementRef{}, ProvUnknown},
		{"inferred source", EvRecovered, SrcInferred, MeasurementRef{Kind: KindRecoveryReconciled}, ProvInferred},
	}
	for _, tc := range cases {
		if got := ClassOf(tc.ev, tc.src, tc.ref); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestFamiliesNeverMix(t *testing.T) {
	seen := map[string]ProvenanceClass{}
	for _, c := range AllProvenanceClasses {
		if !c.Valid() {
			t.Fatalf("%s not valid", c)
		}
		f := c.Family()
		if f == "" {
			if c.Measured() {
				t.Fatalf("%s measured without a family", c)
			}
			continue
		}
		if prev, dup := seen[f]; dup {
			t.Fatalf("family %s fed by %s and %s", f, prev, c)
		}
		seen[f] = c
		if !c.Measured() {
			t.Fatalf("%s has a family but is not measured", c)
		}
	}
	if ProvenanceClass("gold").Valid() || ProvenanceClass("gold").Measured() {
		t.Fatal("an unknown class is neither valid nor measured")
	}
}

// The frontend mirror is checked against the same file
// (src/frontend/src/lib/provenance.test.ts).
func TestProvenanceContractFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/provenance-classes.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Classes []struct {
			Class  string `json:"class"`
			Family string `json:"family"`
		} `json:"classes"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Classes) != len(AllProvenanceClasses) {
		t.Fatalf("fixture has %d classes, Go has %d", len(f.Classes), len(AllProvenanceClasses))
	}
	for i, c := range AllProvenanceClasses {
		if f.Classes[i].Class != string(c) || f.Classes[i].Family != c.Family() {
			t.Errorf("position %d: fixture %+v, Go %s/%s", i, f.Classes[i], c, c.Family())
		}
	}
}
