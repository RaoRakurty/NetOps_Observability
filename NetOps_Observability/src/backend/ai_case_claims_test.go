// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ai_case_claims_test.go — RCA claims C4-4a: Iris carries the case's canonical
// claims. Pinned: the ai vocabulary IS the claim model's; the converter gives
// the same Fault claim as the claim model over the shared parity fixture (so
// Iris, the report, the list and the engine agree); GetProblem states the
// claims of the row it read, fail closed; the RCA projection carries the
// report's own claims; and the claims obey §3a (own row only, a foreign id is
// ErrNotFound with no claims, the principal argument and as_tenant cannot
// widen the read, the replay export carries only the caller's own).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"netops/backend/ai"
	"netops/backend/internal/rca"
)

func TestAICaseClaimsVocabularyMatchesRCA(t *testing.T) {
	pairs := map[string][2]string{
		"version":               {ai.CaseClaimsVersion, rca.ClaimsVersion},
		"fault observed":        {ai.ClaimFaultObserved, rca.FaultObserved},
		"fault suspected":       {ai.ClaimFaultSuspected, rca.FaultSuspected},
		"fault confirmed":       {ai.ClaimFaultConfirmed, rca.FaultConfirmed},
		"not localized":         {ai.ClaimNotLocalized, rca.LocalizationNone},
		"localization suspect":  {ai.ClaimLocalizedSuspected, rca.LocalizationSuspected},
		"localized":             {ai.ClaimLocalized, rca.LocalizationLocalized},
		"cause not determined":  {ai.ClaimCauseNotDetermined, rca.CauseNotDetermined},
		"cause possible":        {ai.ClaimCausePossible, rca.CausePossible},
		"cause likely":          {ai.ClaimCauseLikely, rca.CauseLikely},
		"cause confirmed":       {ai.ClaimCauseConfirmed, rca.CauseConfirmed},
		"head confirmed cause":  {ai.ClaimHeadlineConfirmedCause, rca.HeadlineConfirmedCause},
		"head likely cause":     {ai.ClaimHeadlineLikelyCause, rca.HeadlineLikelyCause},
		"head confirmed fault":  {ai.ClaimHeadlineConfirmedFault, rca.HeadlineConfirmedFault},
		"head possible cause":   {ai.ClaimHeadlinePossibleCause, rca.HeadlinePossibleCause},
		"head not determined":   {ai.ClaimHeadlineNotDetermined, rca.HeadlineNotDetermined},
		"confirmed-fault words": {"Confirmed fault — cause not determined.", rca.PhraseConfirmedFault},
	}
	for name, p := range pairs {
		if p[0] != p[1] {
			t.Errorf("%s: ai %q, claim model %q — the reader would drop every set", name, p[0], p[1])
		}
	}
}

type aiClaimParityCase struct {
	Name          string          `json:"name"`
	VerdictTier   string          `json:"verdict_tier"`
	Hypotheses    json.RawMessage `json:"hypotheses"`
	HypothesesRaw *string         `json:"hypotheses_raw"`
	Want          string          `json:"want"`
}

// The converter over the shared fixture: every set the claim model produces
// is READ by Iris (never silently dropped), with the fixture's Fault claim, and
// a cause is never established on it.
func TestAICaseClaimsParityFixture(t *testing.T) {
	raw, err := os.ReadFile("internal/rca/testdata/fault_claim_parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string              `json:"version"`
		Cases   []aiClaimParityCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != ai.CaseClaimsVersion || len(doc.Cases) < 15 {
		t.Fatalf("fixture %q with %d cases", doc.Version, len(doc.Cases))
	}
	for _, c := range doc.Cases {
		meta := map[string]any{"verdict_tier": c.VerdictTier, "state": "open"}
		switch {
		case c.HypothesesRaw != nil:
			meta["hypotheses"] = *c.HypothesesRaw
		case len(c.Hypotheses) > 0:
			meta["hypotheses"] = string(c.Hypotheses)
		}
		model := rca.ClaimsFromMeta(meta)
		got, ok := aiCaseClaimsOf(model).Read()
		if !ok {
			t.Errorf("%s: Iris dropped a set the claim model produced: %+v", c.Name, aiCaseClaimsOf(model))
			continue
		}
		if got.Fault != c.Want {
			t.Errorf("%s: Iris Fault %q, fixture %q", c.Name, got.Fault, c.Want)
		}
		if got.FaultConfirmed() != (c.Want == rca.FaultConfirmed) {
			t.Errorf("%s: FaultConfirmed %v", c.Name, got.FaultConfirmed())
		}
		if got.CauseEstablished() {
			t.Errorf("%s: no fixture case establishes a cause", c.Name)
		}
		if got.HeadlineKey != model.Headline.Key || !strings.HasPrefix(got.Line(), model.Headline.Phrase) {
			t.Errorf("%s: line %q does not carry the model's headline %q", c.Name, got.Line(), model.Headline.Phrase)
		}
	}
}

// The RCA projection carries the report's own claims, not a recomputation.
func TestProjectRCAReportCarriesTheClaims(t *testing.T) {
	meta := map[string]any{"verdict_tier": "confirmed", "state": "open", "hypotheses": claimPairBlob(t, "WAN circuit flap", true)}
	rep := rca.Report{Claims: rca.ClaimsFromMeta(meta)}
	out := projectRCAReport(rep)
	if out.Claims != aiCaseClaimsOf(rep.Claims) {
		t.Fatalf("projection changed the claims: %+v", out.Claims)
	}
	if !out.Claims.FaultConfirmed() || out.Claims.CauseEstablished() {
		t.Fatalf("confirmed fault, cause not established: %+v", out.Claims)
	}
}

func claimPairBlob(t *testing.T, title string, pair bool) string {
	t.Helper()
	v := map[string]any{"verdict_tier": "confirmed"}
	if pair {
		v["independent_pair"] = []string{"snmp:edge-1", "probe:vantage-2"}
	}
	b, err := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": []map[string]any{
		{"id": "sig.wan.flap", "title": title, "confidence": 0.8, "satisfied": []string{"clause.a"}, "verdict": v},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const (
	claimsOwnID     = "11111111-2222-4333-8444-555555555555"
	claimsForeignID = "99999999-2222-4333-8444-555555555555"
)

// claimsCH is a hostile store: it answers every read with the row the SQL
// names, whatever scope it carries.
func claimsCH(t *testing.T, rows map[string]string) (*[]string, *[]string) {
	t.Helper()
	var sqls, scopes []string
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sqls, scopes = append(sqls, string(b)), append(scopes, r.URL.Query().Get("tenant_scope"))
		for id, row := range rows {
			if strings.Contains(string(b), id) {
				_, _ = w.Write([]byte(`{"data":[` + row + `]}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	t.Cleanup(ch.Close)
	t.Setenv("CLICKHOUSE_URL", ch.URL)
	return &sqls, &scopes
}

func claimsRow(t *testing.T, id, tenant, tier, state, blob string) string {
	t.Helper()
	q, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	return `{"correlation_id":"` + id + `","tenant_id":"` + tenant + `","top_hypothesis":"sig.wan.flap","top_confidence":0.8,` +
		`"verdict_tier":"` + tier + `","state":"` + state + `","evidence_missing":"[]","affected":"[]","hypotheses":` + string(q) +
		`,"signal_count":3,"node_count":2,"created_at":"2026-12-22T00:00:00Z"}`
}

// GetProblem states the claims of the row it read: a confirmed tier with an
// independent pair is a confirmed fault (cause not established); the same tier
// with no pair, a malformed blob or no blob is NOT a confirmed fault.
func TestAIGetProblemCarriesTheClaims(t *testing.T) {
	cases := []struct {
		name, tier, blob string
		wantFault        string
	}{
		{"positive: pair recorded", "confirmed", claimPairBlob(t, "WAN circuit flap", true), ai.ClaimFaultConfirmed},
		{"contradictory: confirmed tier, no pair", "confirmed", claimPairBlob(t, "WAN circuit flap", false), ai.ClaimFaultSuspected},
		{"missing: no blob (fixture: observed)", "confirmed", "", ai.ClaimFaultObserved},
		{"negative: malformed blob (fixture: observed)", "confirmed", "{not json", ai.ClaimFaultObserved},
		{"negative: undetermined", "undetermined", "", ai.ClaimFaultObserved},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sqls, _ := claimsCH(t, map[string]string{claimsOwnID: claimsRow(t, claimsOwnID, "t-own", c.tier, "closed", c.blob)})
			d := aiDataSource{srv: aiCfgTestServer(t), ctx: context.Background(), scope: "t-own",
				claims: jwtClaims{Role: "viewer", Tenant: "t-own", Sub: "u"}}
			pr, err := d.GetProblem(context.Background(), ai.Principal{Tenant: "t-own"}, claimsOwnID)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := pr.Claims.Read()
			if !ok {
				t.Fatalf("claims not readable: %+v", pr.Claims)
			}
			if got.Fault != c.wantFault {
				t.Fatalf("Fault %q, want %q", got.Fault, c.wantFault)
			}
			if pr.Claims.CauseEstablished() {
				t.Fatal("no stored row establishes a cause")
			}
			if pr.Verdict != c.tier {
				t.Fatalf("Verdict must stay the engine's tier %q, got %q", c.tier, pr.Verdict)
			}
			if c.wantFault == ai.ClaimFaultConfirmed && !strings.HasPrefix(pr.Claims.Line(), rca.PhraseConfirmedFault) {
				t.Fatalf("line %q", pr.Claims.Line())
			}
			if len(*sqls) == 0 || !strings.Contains((*sqls)[0], "verdict_tier, state,") {
				t.Fatalf("the read must select the case state the claims need:\n%v", *sqls)
			}
		})
	}
}

// §3a: the claims come only from the caller's own row. A foreign id is
// ErrNotFound with no claims, whatever the principal argument says; the
// caller's own row carries its own claims, never the other tenant's cause.
func TestAIGetProblemClaimsIsolation(t *testing.T) {
	_, scopes := claimsCH(t, map[string]string{
		claimsOwnID:     claimsRow(t, claimsOwnID, "t-own", "suspected", "open", claimPairBlob(t, "own WAN flap", false)),
		claimsForeignID: claimsRow(t, claimsForeignID, "t-foreign", "confirmed", "open", claimPairBlob(t, "FOREIGN-PRIVATE-CAUSE", true)),
	})
	d := aiDataSource{srv: aiCfgTestServer(t), ctx: context.Background(), scope: "t-own",
		claims: jwtClaims{Role: "viewer", Tenant: "t-own", Sub: "u"}}
	// The principal argument names the foreign tenant (an as_tenant walk): ignored.
	for _, p := range []ai.Principal{{Tenant: "t-own"}, {Tenant: "t-foreign"}, {Cross: true}} {
		pr, err := d.GetProblem(context.Background(), p, claimsForeignID)
		if !errors.Is(err, ai.ErrNotFound) || pr != nil {
			t.Fatalf("CROSS-TENANT: principal %+v read the foreign row: %+v %v", p, pr, err)
		}
	}
	pr, err := d.GetProblem(context.Background(), ai.Principal{Tenant: "t-foreign"}, claimsOwnID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pr.Claims.Line()+pr.Claims.CauseBasis+pr.Claims.Cause, "FOREIGN") || pr.Claims.FaultConfirmed() {
		t.Fatalf("LEAK: own claims carry the foreign case: %+v", pr.Claims)
	}
	if !strings.Contains(pr.Claims.Cause, "own WAN flap") {
		t.Fatalf("own claims must name the own cause: %+v", pr.Claims)
	}
	for _, s := range *scopes {
		if s != "t-own" {
			t.Fatalf("a read rode scope %q, want the caller's own", s)
		}
	}
	// The platform owner reads the foreign case, with its own claims.
	cross := aiDataSource{srv: aiCfgTestServer(t), ctx: context.Background(), scope: "__all__",
		claims: jwtClaims{Role: RoleSuperAdmin, Tenant: TenantGlobal, Sub: "root"}}
	fp, err := cross.GetProblem(context.Background(), ai.Principal{Cross: true}, claimsForeignID)
	if err != nil || !fp.Claims.FaultConfirmed() {
		t.Fatalf("cross-tenant owner: %+v %v", fp, err)
	}
}

// The replay export carries the caller's own claims and nothing of another
// tenant's (the export body leak checks live in iris_replay_export_isolation_test.go).
func TestReplayExportCarriesOwnClaims(t *testing.T) {
	s, a, _ := replayFixture(t)
	c := exportedCase(t, replayExport(t, s, a, replayIDA, ""))
	tn := c.Tenants[a.Tenant]
	if len(tn.Problems) != 1 {
		t.Fatalf("problems: %+v", tn.Problems)
	}
	got, ok := tn.Problems[0].Claims.Read()
	if !ok || got.Fault != ai.ClaimFaultSuspected || !strings.Contains(got.Cause, "WAN flap on edge-a") {
		t.Fatalf("exported claims: %+v (read %v)", tn.Problems[0].Claims, ok)
	}
	if strings.Contains(got.Line()+got.CauseBasis, replayForeign) || strings.Contains(got.CauseBasis, replaySecret) {
		t.Fatalf("LEAK in exported claims: %+v", got)
	}
}

// C4-4b-2: the ChatOps reply states the case's claims line — never the tier
// with a percentage, never an unestablished cause labelled "Likely cause".
func TestChatopsAnswerStatesTheClaimsHeadline(t *testing.T) {
	head := "Confirmed fault — cause not determined. Possibly because of a WAN circuit flap (unconfirmed)."
	out := chatopsAnswerOf(ai.Answer{Problem: &ai.ProblemExplanation{
		Title: "Optical loss on edge-1", Verdict: "confirmed", Confidence: "82%", Headline: head,
		RootCauseHypothesis: "a WAN circuit flap",
	}})
	joined := strings.Join(out.Bullets, " | ")
	if !strings.Contains(joined, "Status: "+head) {
		t.Fatalf("the reply must state the claims headline: %q", joined)
	}
	for _, banned := range []string{"82%", "Likely cause", "Verdict:"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("the reply carries %q: %q", banned, joined)
		}
	}
	// No headline (an answer without a case): no status line, nothing invented.
	if out := chatopsAnswerOf(ai.Answer{Problem: &ai.ProblemExplanation{Title: "x", Verdict: "suspected"}}); len(out.Bullets) != 0 {
		t.Fatalf("no headline must add no status line: %+v", out.Bullets)
	}
}
