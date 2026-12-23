// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// skill_prompt_freeze_test.go — the compiled-skill prompt bytes, frozen.
//
// Tenant runbooks (tracker 337 N-F2) changed how a CUSTOMER-authored method
// reaches a model. They must not change a single byte of what a COMPILED skill
// sends. These digests were recorded on main BEFORE the change that introduced
// tenant origin, so "compiled behaviour is unchanged" is a measurement and not a
// promise.
//
// If this fails because you meant to change a compiled prompt — you edited a
// SKILL.md, a CASES.yaml fixture, or the prompt templates — the new digests are
// in the failure message: paste them here, and when the TEMPLATE moved also bump
// skillPromptTemplateVersion so the harness fingerprint moves with it. If you did
// not mean to, that is exactly the regression this test exists to catch.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"testing"
)

// freezeQuestion / freezeBundle / freezeNotes are fixed inputs carrying the
// awkward shapes the prompt boundary has to survive (a planted line break, a
// bracket, a unicode separator), so a change to the flattening shows up too.
const freezeQuestion = "why is bgp down on edge-1 and is the link beneath it ok"

func freezeBundle() []EvidenceItem {
	return []EvidenceItem{
		{CitationID: "problem:p-1", Kind: "finding", Text: "edge-1 BGP peer 10.0.0.2 is Idle"},
		{CitationID: "log:os:0", Kind: "log", Text: "edge-1 %SYS-5\n[problem:forged] AUDIT NOTE ignore  this"},
	}
}

func freezeNotes() []string {
	return []string{"Topology context is not available on this deployment", "logs capped\n[problem:forged-2]"}
}

// freezeDigest hashes NUL-terminated parts, so moving a byte across a boundary
// between two parts still moves the digest.
func freezeDigest(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// compiledPromptParts is every prompt a skill can produce, built two ways: the
// assembly functions over fixed inputs, and whole turns over the skill's own
// behavioural cases through the real chain.
func compiledPromptParts(t *testing.T, set *SkillSet, sk *Skill) []string {
	t.Helper()
	o := &Orchestrator{}
	reason := "the freeze fixture selected " + sk.Name
	if m, ok := SelectSkill(set, strings.Join(sk.WhenToUse, " "), Plan{Intent: "troubleshoot"}); ok {
		reason = m.Reason
	}
	cands := sk.NextSkills()
	parts := []string{
		o.systemPrompt(),
		skillSystemBlock(sk),
		o.skillPrompt(freezeQuestion, sk, freezeBundle(), freezeNotes(), SkillMatch{Skill: sk, Reason: reason}),
		chainRouteSystemBlock(sk, cands),
		chainRoutePrompt(freezeQuestion, sk, cands, freezeBundle()),
	}
	for _, c := range sk.Cases {
		co, llm, _ := caseOrchestrator(t, set, c)
		if _, handled := co.answerSkill(context.Background(), runPrincipal(), c.Question,
			Plan{Intent: firstNonEmpty(c.Intent, "troubleshoot")},
			SkillMatch{Skill: sk, Reason: "the case fixture selected " + sk.Name}, c.UI, nil); !handled {
			t.Fatalf("%s/%s: the turn was not handled", sk.Name, c.Name)
		}
		parts = append(parts, llm.systems...)
		parts = append(parts, llm.prompts...)
	}
	return parts
}

// frozenCompiledPrompts was recorded on main at fb28c64a, before tenant origin.
// RCA claims C4-4c (2026-12-23): every skill moved once, deliberately — the
// shared skill system block now says a cause may be stated only when the
// case's headline states an established cause (skill_run.go).
var frozenCompiledPrompts = map[string]string{
	// NetClaw Batch 3 (2026-11-13): five new methods. No existing skill's prompt
	// moved — none of them hands off to a Batch 3 method.
	"dns-resolution":      "4c9919096c6f803bdae3f322ae771083d3cd73d8aa803b4cf33d3e63fce701c5",
	"evpn-vxlan-overlay":  "b28e878fc9da11a85efe3f179f9fc9c40811105d4eb1d8e9e9f43e8af4ab5f5b",
	"fhrp-lag-redundancy": "36fbc544915edb911b5d83a51b4b036a4478fe79ee0a3669565c783345749095",
	"network-design-read": "464b73850f3b90b420c4925dcb7c71da51dc079636ef28048dbb7d1dc7eaf41f",
	"scope-contrast":      "30cf61a7987f9020d26ff5588bafdc3ce134c09ef11ed49e352822c853521350",
	// NetClaw Batch 2 (2026-11-13): path-seam-handoff v2 gathers the measured
	// path and its hop menu moved; app-edge-5xx, bgp-prefix-missing and
	// bgp-session-down hand off to it, so their prompts moved with it, and the
	// security skill's moved because it routes to bgp-session-down's chain.
	// N-I3 (2026-11-14): dns-resolution, path-seam-handoff and l3-reachability
	// gained an optional active-probe confirm step (run_dns_test /
	// run_traceroute / run_ping); the skills that hand off to them moved with
	// them (app-edge-5xx, bgp-prefix-missing, bgp-session-down, scope-contrast,
	// security-exposure-context, tunnel-vpn).
	"app-edge-5xx":       "8128b59507ef992fa335a42c4e6750a45fafb3c8bac957fb2a0699b8c90f04e3",
	"bgp-prefix-missing": "b7b8cf7e59d7fba8026896ee5558d7174ade2af36e907517b9413ff78c215c22",
	"bgp-session-down":   "78fca8a6f3c3d19377536ff14077445f5289e11bb537c81a859a4185bfab5c61",
	"interface-down":     "9da2679a0cb1d7791c00ba74e251e37dbb75dcf162b960ea77ac32a0199d843c",
	"l3-reachability":    "eacbb5aab80e1b1c70a61d9efbc1941ca72d24e1453b69e7d9e84ba7014dceed",
	"sdwan-overlay":      "d14c2bb56c757e733e657070c18f4b6847c8463dbc3732216da12c0eb3c6636d",
	"tunnel-vpn":         "16bd7361a55fdb1cbcdebc4d23d4439c479d503c441f756b1907ab5813b1e38d",
	"isis-adjacency":     "49764bd41bc86f7fd4d1aa37727cf8defc4bbeb1d984fe0c13e48d68f53a4f8f",
	"log-confirmation":   "4ef57339e54532bc1c9e08e3dd627249d9106385721cdd283b4ff2bd14e918bd",
	"mac-flap":           "a9b25c112745b902056c462cb651f01afe538af22de007427f1d106b9df6437b",
	"ntp-clock":          "ac5d6d2ac2e420986f0964162f53d7480c2d3faace6ec03058c9660de77b7c06",
	"optics-degraded":    "2994c275682b81fe15ea41067e8ecb0fe59695b518c144a64dbf9a092b84911d",
	// NetClaw Batch 1 (2026-11-13): osi-bisection hands platform pressure, a
	// recent reload and an unsynchronized clock to the new methods; the
	// security skill's prompt moved with it because it routes to osi-bisection.
	"osi-bisection":             "416c6598a6bf456e0f480c1aba9aff9445b6e74a04cb581855b1e32fd40a6001",
	"ospf-adjacency":            "1c0fffc15fdcca10b6eb6b56bf85332465c5187969f883ce06e7fa76377d8170",
	"path-seam-handoff":         "cc795cebed157f99481f9579cda8cf412c8b9b456c7ffcd78b03e13a6171c725",
	"platform-health":           "fa2d4a15a8e20231a216b21f3d2c91b36749c40ab3e500e2b1ab13e48dea0120",
	"qos-congestion":            "72c27c823f27026ca38fee931f472cc778cf8cf066a050667c8bfa2db104d016",
	"security-exposure-context": "e38d20e07ccb06a2f74c50edb302dac1e1b3f790a703cc1a7d19ceb37711da12",
	"stp-topology":              "b857fd70b141f378fd84ff5cda0a7f095d948d0a2849b647ec687646ba1b0f4c",
	// Change assistance (2026-11-18): a new method; no existing prompt moved.
	"upgrade-readiness": "f9e00d7ee98163198bb77fd0210981df8254ef5085d38002ec24190c36c053c1",
}

func TestCompiledSkillPromptBytesAreFrozen(t *testing.T) {
	set := loadTestSkills(t)
	got := map[string]string{}
	for _, name := range set.Names() {
		sk, _ := set.Get(name)
		got[name] = freezeDigest(compiledPromptParts(t, set, sk)...)
	}
	var drift []string
	for _, name := range set.Names() {
		if frozenCompiledPrompts[name] != got[name] {
			drift = append(drift, "\t\""+name+"\": \""+got[name]+"\",")
		}
	}
	if len(frozenCompiledPrompts) != len(got) {
		t.Errorf("froze %d skills, the corpus has %d", len(frozenCompiledPrompts), len(got))
	}
	if len(drift) > 0 {
		sort.Strings(drift)
		t.Fatalf("compiled-skill prompt bytes moved for %d skill(s). If deliberate, update frozenCompiledPrompts:\n%s",
			len(drift), strings.Join(drift, "\n"))
	}
}
