// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ai

// troubleshoot.go — the IRIS Phase-A read-only tool set: the evidence the
// grounded loop was blind to (protocol diagnostics, security findings, topology
// context, case timeline, RCA verdict).
//
// Contract (roadmap Phase A, CLAUDE.md §3a/§4/§15):
//   - READ-ONLY. Every tool here is CapRead; none has a side effect, and
//     TestTroubleshootToolsAreReadOnly asserts it. The gated action subsystem
//     (HLD P6) stays a separate subsystem the model cannot reach.
//   - TENANT-SCOPED THROUGH THE SAME GATES the HTTP handlers use. The ai package
//     owns no store: each tool calls an injected TroubleshootDeps function that
//     the server implements with principalTenant + canSeeDevice + the same
//     row-policy/index scoping its handlers use. A foreign or unknown id returns
//     ErrNotFound — never "forbidden", never a leaked existence signal.
//   - BOUNDED. Every result is capped here as well as at the source, so a large
//     upstream answer can never become a large prompt.
//   - HONEST. A capability that is not wired on this deployment says so; it never
//     fabricates a capture, a finding, or a path.
//
// The seam shape (function fields on a Deps struct, filled at one wiring site)
// mirrors secapi/seclane: this package holds no ambient authority of its own.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Output caps. Each is applied here even when the source also caps, because the
// prompt budget is ours to defend, not the store's.
const (
	MaxDiagCommands       = 20
	MaxDiagFindings       = 10
	MaxSecurityFindings   = 50
	MaxTopologyNeighbors  = 25
	MaxTopologyPaths      = 10
	MaxTopologySeams      = 10
	MaxTimelineEvents     = 40
	maxToolTextChars      = 400 // per rendered evidence line
	maxDiagEvidenceChars  = 240 // per quoted device output line
	defaultFindingsLimit  = 25
	protocolDiagRouteHref = "#/infrastructure/protocol-diagnostics"
	// maxVerdictPhraseTokens bounds how many words of the ENGINE's own verdict
	// phrase become `verdict:phrase=` signals. The phrase is short by
	// construction; the cap is there so a pathological one cannot inflate the
	// signal list the chain evaluator walks (§9 bounded).
	maxVerdictPhraseTokens = 24
)

// ---- injected seams --------------------------------------------------------

// DeviceRef is one device the CALLER may see, already resolved by the server
// against the tenant-scoped inventory.
type DeviceRef struct {
	ID       string
	Name     string
	Platform string
	Vendor   string
}

// DiagnosticRequest is a validated protocol-diagnostic ask. Protocol is one of
// the closed vocabulary (bgp/ospf/isis); IssueID, when set, is a catalog issue id.
type DiagnosticRequest struct {
	DeviceID string
	Protocol string
	IssueID  string
}

// DiagnosticCommand is one curated READ-ONLY probe from the issue's bundle.
// Error carries the per-command transport/device failure when a LIVE collection
// was attempted and this command did not produce output — the HTTP collect
// response has always returned it, and dropping it on the assistant's bridge is
// what let "7 of 7 commands were rejected" be narrated as "nothing matched"
// (QA 2026-09-03, D-4). It is empty for a catalog-only bundle.
type DiagnosticCommand struct {
	SpecID  string
	Purpose string
	Command string
	Error   string
}

// DiagnosticFinding is one fired signature: the catalog's own verdict wording,
// never the model's.
type DiagnosticFinding struct {
	SignatureID  string
	Verdict      string
	Cause        string
	Remediation  string
	Confidence   string
	Command      string
	EvidenceLine string
}

// DiagnosticReport is the protocoldiag answer projected for the assistant.
//
// Three mutually exclusive outcomes, and the reason they are three rather than
// two (D-4). A capture that produced ZERO bytes is NOT the same fact as a
// capture the signatures could not explain, and the operator must never be told
// the second when the first is true:
//
//	Attempted=false                 → no capture was run at all. NotWired says
//	                                  why; the catalog bundle is returned so a
//	                                  human can run the commands and paste them.
//	Attempted=true, Collected=false → the capture RAN and captured nothing.
//	                                  CollectFailed says so and every command
//	                                  carries its own Error. This is UNKNOWN
//	                                  state, never a clean bill of health.
//	Attempted=true, Collected=true  → output was captured and scored. Findings
//	                                  (or Unmatched) are meaningful. Failed>0
//	                                  means the capture was PARTIAL — the
//	                                  findings rest on less than the full bundle.
type DiagnosticReport struct {
	DeviceID       string
	DeviceName     string
	Protocol       string
	IssueID        string
	IssueTitle     string
	IssueSummary   string
	RulesetVersion string
	Commands       []DiagnosticCommand
	Findings       []DiagnosticFinding
	Unmatched      string
	// Collected is true only when at least one command produced output that the
	// signatures were actually scored against.
	Collected bool
	// Attempted is true when a live collection was RUN (whatever its outcome).
	Attempted bool
	// Total / Failed are the per-command outcome counts of that collection.
	Total  int
	Failed int
	// CollectFailed is the honest sentence for Attempted && !Collected.
	CollectFailed string
	NotWired      string
}

// FindingsQuery is a validated security-findings ask.
type FindingsQuery struct {
	Device   string
	Seam     string
	Severity string
	Current  bool
	Limit    int
}

// SecurityFinding is one projected finding row (no raw evidence payload — §5c /
// LLM06: narrative and raw evidence stay off this path).
type SecurityFinding struct {
	ID       string
	Title    string
	Severity string
	Status   string
	SeamType string
	SeamID   string
	Entity   string
	Control  string
}

// TopologyNeighbor is one adjacency of the subject device.
type TopologyNeighbor struct {
	LocalPort string
	PeerName  string
	PeerPort  string
	Source    string // how the adjacency was observed (lldp, config, …)
}

// TopologySeam is one ownership handoff the device sits on.
type TopologySeam struct {
	ID    string
	Type  string
	Owner string
}

// TopologyPathRef is one measured path the device participates in.
type TopologyPathRef struct {
	ID     string
	Label  string
	Health string
	Hops   int
}

// TopologyContext is the read-only topology answer for one device.
type TopologyContext struct {
	DeviceID   string
	DeviceName string
	Site       string
	Role       string
	Neighbors  []TopologyNeighbor
	Seams      []TopologySeam
	Paths      []TopologyPathRef
	Notes      []string

	// NeighborsCapped / PathsCapped say the PROVIDER already cut the list before
	// handing it over.
	//
	// They exist because a truncation that only ever travelled as prose in Notes
	// was invisible to everything that reads the structured flag —
	// RenderToolReply's "results truncated" line and the skill runner's
	// "<tool> results were capped" note both key off ToolResult.Truncated, and
	// for paths that flag could never be set: the provider caps at exactly
	// MaxTopologyPaths and the tool's own bound tests for MORE than
	// MaxTopologyPaths, so the condition was unreachable by construction
	// (tracker 294). A boolean the provider sets is the fact; a sentence a
	// reader has to parse is not.
	NeighborsCapped bool
	PathsCapped     bool
}

// TimelineEvent is one entry of a correlation case's timeline.
type TimelineEvent struct {
	At     string
	Kind   string
	Entity string
	Text   string
}

// TroubleshootDeps are the injected, tenant-scoped reads behind the Phase-A
// tools. Every field is OPTIONAL: a nil field means that capability is not wired
// on this deployment, and the corresponding tool is simply NOT REGISTERED — the
// model never sees a tool that would answer with nothing.
//
// Implementations MUST scope by the principal exactly as the HTTP handlers do
// and MUST return ErrNotFound for an id the caller may not see.
type TroubleshootDeps struct {
	// ResolveDevice maps an operator-facing device reference (name or id) to one
	// of the CALLER'S OWN devices. ErrNotFound covers both "no such device" and
	// "another tenant's device" — the two must be indistinguishable (§3a rule 1).
	ResolveDevice func(ctx context.Context, p Principal, ref string) (DeviceRef, error)
	// DeviceFacts derives what Correlix has DISCOVERED about one of the
	// caller's devices — role, WAN flavor, show-command dialect, the protocols
	// it is seen to run and how it is collected (skill_facts.go) — so a method
	// is applied only where it fits. Resolved ONCE per turn, after
	// ResolveDevice. ErrNotFound for another tenant's device. nil = facts are
	// not wired, and every applies_when is then unknown (methods run, nothing
	// is rerouted).
	DeviceFacts func(ctx context.Context, p Principal, deviceID string) (DeviceFacts, error)
	// ProtocolDiagnostic runs the protocoldiag catalog+analyze contract for one
	// device. It collects only when a CommandRunner is wired AND the caller holds
	// infrastructure:write; otherwise it returns the bundle with NotWired set.
	ProtocolDiagnostic func(ctx context.Context, p Principal, req DiagnosticRequest) (DiagnosticReport, error)
	// SecurityFindings lists the caller's own findings (secapi read path).
	SecurityFindings func(ctx context.Context, p Principal, q FindingsQuery) ([]SecurityFinding, error)
	// TopologyContext returns neighbours, seams and measured paths for a device.
	TopologyContext func(ctx context.Context, p Principal, deviceID string) (TopologyContext, error)
	// NetworkTopology returns the caller's WHOLE-NETWORK topology read in
	// network terms (roles, sites, adjacencies, the overlay's shape and
	// transports). It takes no device argument, so it registers without the
	// inventory-resolution seam; it reads only the caller's own devices.
	NetworkTopology func(ctx context.Context, p Principal) (NetworkTopology, error)
	// OverlayState, TunnelState and PathEvidence are the WAN reads of one
	// device (NetClaw ingestion Batch 2): its SD-WAN overlay (control and data
	// plane), its tunnels, and the measured paths it takes part in. Each reads
	// only what Correlix already collected for a device the caller can see;
	// another tenant's device is ErrNotFound. nil = the read is not wired here.
	OverlayState func(ctx context.Context, p Principal, deviceID string) (OverlayState, error)
	TunnelState  func(ctx context.Context, p Principal, deviceID string) (TunnelState, error)
	PathEvidence func(ctx context.Context, p Principal, deviceID string) (PathEvidence, error)
	// ProbeResults reads the caller's own synthetic probes (NetClaw ingestion
	// Batch 3): the DNS / HTTP / TCP / ICMP checks the operator declared and the
	// runs Correlix's prober recorded for them. One concrete workspace only; the
	// platform scope reads nothing. nil = the read is not wired here.
	ProbeResults func(ctx context.Context, p Principal, q ProbeQuery) (ProbeResults, error)
	// ActiveProbe takes one small, fixed measurement NOW from Correlix's own
	// collector toward a target the caller's workspace owns (N-I3): an
	// inventory device or a declared probe. The implementation resolves the
	// target inside the caller's tenant (another tenant's device is not
	// found), refuses addresses Correlix never probes, pins the address it
	// dials and caps how often one target is probed. The Policy Engine gates
	// the tools on the probe switch, investigations and the workspace opt-in
	// before this is ever called. nil = active probes are not wired here.
	ActiveProbe func(ctx context.Context, p Principal, req ActiveProbeRequest) (ActiveProbeReport, error)
	// WorkspaceKnowledge reads the caller's own retrievable knowledge for the
	// requested layers (tracker 337 N-F3): approved runbooks and closed
	// incidents with their recorded fixes. One concrete workspace only; the
	// platform scope reads nothing. nil = search_workspace_knowledge is not
	// registered.
	WorkspaceKnowledge func(ctx context.Context, p Principal, layers []KnowledgeLayer) (KnowledgeCorpus, error)
	// CaseTimeline returns one correlation case's ordered timeline.
	CaseTimeline func(ctx context.Context, p Principal, correlationID string) ([]TimelineEvent, error)

	// ── IRIS Phase A4 ──────────────────────────────────────────────────────

	// DeviceState runs the SHOW-FIRST state battery for one device and one area
	// and returns TYPED evidence rows (never raw CLI text the model must parse).
	// Like ProtocolDiagnostic it collects only when a battery runner is wired
	// AND the caller holds infrastructure:write; otherwise it returns the
	// read-only command list with NotWired set. Cross-tenant → ErrNotFound.
	DeviceState func(ctx context.Context, p Principal, req DeviceStateRequest) (DeviceStateReport, error)
	// BGPWatchlist lists the CALLER'S OWN watched prefixes and ASNs.
	BGPWatchlist func(ctx context.Context, p Principal) (BGPWatchlistReport, error)
	// BGPRPKI returns the RPKI validation state of the caller's own watched
	// prefixes (public routing facts, tenant-selected inputs).
	BGPRPKI func(ctx context.Context, p Principal) (BGPRPKIReport, error)
	// BGPFeedRecent returns recent BGP updates from the caller's OWN per-tenant
	// ring, optionally narrowed to one prefix.
	BGPFeedRecent func(ctx context.Context, p Principal, prefix string, limit int) (BGPFeedReport, error)

	// ── IRIS Phase B ───────────────────────────────────────────────────────

	// RecallInvestigations returns the CALLER'S OWN prior concluded
	// investigations for the entity in q (device / peer / prefix / case),
	// newest conclusion first. READ-ONLY memory: it never returns another
	// tenant's row, and an unkeyed query returns nothing (the store has no
	// unscoped list). nil = investigation memory is not wired on this
	// deployment, and `recall_investigations` is then not registered at all.
	RecallInvestigations func(ctx context.Context, p Principal, q InvestigationQuery) ([]InvestigationRow, error)
	// SimilarIncidents answers "have we seen this before?" for one of the
	// caller's cases (N-F4): earlier CLOSED incidents of the same tenant above
	// the documented threshold. ErrNotFound for a case the caller cannot see.
	// nil = find_similar_incidents is not registered.
	SimilarIncidents func(ctx context.Context, p Principal, correlationID, window string) (SimilarIncidents, error)
	// DeviceBaseline takes or compares a before/after change baseline of ONE
	// device the caller can see (baseline_answer.go). It reads the device with
	// the read-only state battery only — it never changes a device — and stores
	// a baseline in the device's own tenant. ErrNotFound for a device the
	// caller cannot see. nil = change baselines are not wired here.
	DeviceBaseline func(ctx context.Context, p Principal, req BaselineRequest) (BaselineReport, error)

	// ── the Iris RCA contract (tracker 337 N-B1) ───────────────────────────

	// RCAResult projects the correlation engine's own report for ONE incident
	// the caller may see (the same tenant-scoped read the RCA page takes).
	// Unknown or another tenant's incident is ErrNotFound. nil = not wired, and
	// the four N-B2 tools are then not registered.
	RCAResult func(ctx context.Context, p Principal, correlationID string) (RCAResult, error)

	// ── configuration change (review item 10) ──────────────────────────────

	// RecentChanges lists the configuration changes the CALLER may see — one
	// device's history when q.DeviceID is set (already resolved through the
	// caller's own inventory), otherwise their whole estate. Metadata only:
	// fingerprints, counts and timestamps, never configuration text. nil =
	// config backup is not enabled here, and `get_recent_changes` is then not
	// registered at all.
	RecentChanges func(ctx context.Context, p Principal, q ChangeQuery) (ChangeReport, error)
	// ConfigDiff renders the REDACTED unified diff between two of ONE device's
	// stored configuration versions. A foreign or unknown device is ErrNotFound.
	// nil = config backup is not enabled here, and `get_config_diff` is then not
	// registered at all.
	ConfigDiff func(ctx context.Context, p Principal, req ConfigDiffRequest) (ConfigDiffReport, error)

	// ── read-only change assistance (owner decision 2026-11-18) ────────────

	// ChangeTicket reads ONE change record the operator names by its reference,
	// from the CALLER's workspace's own ITSM connection, read-only (one GET).
	// ErrNotFound: no such record, or the connection's account cannot see it;
	// ErrChangeTicketUnavailable: no connection holds that system. Every text
	// field is customer-written data. nil = not wired (a review asks for the
	// plan to be pasted instead).
	ChangeTicket func(ctx context.Context, p Principal, ref string) (ChangeTicket, error)
	// DeviceBaselineAt reports when the newest pre-change baseline of ONE device
	// (already resolved through the caller's inventory) was taken; ok=false when
	// there is none. nil = no baseline store here, and a review says to take one.
	DeviceBaselineAt func(ctx context.Context, p Principal, deviceID string) (at time.Time, ok bool, err error)

	// ── the NL query compiler (tracker 337 N-C5) ───────────────────────────

	// CompileQuery interprets one question as the caller's validated
	// CorrelixQueryAST — grammar first, guarded model fallback second — and
	// NEVER runs it. nil = the query catalog is absent or the caller may not
	// read infrastructure, and `compile_query` is then not registered.
	CompileQuery func(ctx context.Context, p Principal, question string) (QueryInterpretation, error)
}

// ---- shared validation -----------------------------------------------------

// diagProtocols is the closed protocol vocabulary. A protocol outside it is
// rejected before any seam is touched (never passed through).
var diagProtocols = map[string]bool{"bgp": true, "ospf": true, "isis": true}

// severityTokens is the closed severity vocabulary for get_security_findings.
var severityTokens = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// reIDSafe bounds every id-ish argument that reaches a seam: printable,
// no whitespace, no wildcards, bounded length. Defence in depth — the seam
// re-validates, and the store scopes by tenant regardless.
func validIDArg(name, v string, max int) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	if len(v) > max {
		return "", fmt.Errorf("%s is too long (max %d characters)", name, max)
	}
	for _, r := range v {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == ':' || r == '/':
		default:
			return "", fmt.Errorf("%s contains an unsupported character", name)
		}
	}
	return v, nil
}

func clampText(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > n {
		return s[:n] + " …"
	}
	return s
}

// ---- run_protocol_diagnostic ----------------------------------------------

type protocolDiagnosticTool struct{ deps TroubleshootDeps }

func (t protocolDiagnosticTool) Name() string            { return "run_protocol_diagnostic" }
func (t protocolDiagnosticTool) Module() string          { return "protocol_diagnostics" }
func (t protocolDiagnosticTool) Capability() Capability  { return CapProbe }
func (t protocolDiagnosticTool) RequiredPerms() []string { return []string{"infrastructure:read"} }
func (t protocolDiagnosticTool) Freshness() Freshness    { return FreshnessLive }

func (t protocolDiagnosticTool) Run(ctx context.Context, p Principal, args ToolArgs) (ToolResult, error) {
	dev, err := validIDArg("device_id", args["device_id"], 128)
	if err != nil {
		return ToolResult{}, err
	}
	proto := strings.ToLower(strings.TrimSpace(args["protocol"]))
	if !diagProtocols[proto] {
		return ToolResult{}, fmt.Errorf("protocol must be one of bgp, ospf, isis")
	}
	issue := strings.TrimSpace(args["issue_id"])
	if issue != "" {
		if issue, err = validIDArg("issue_id", issue, 64); err != nil {
			return ToolResult{}, err
		}
	}
	ref, err := t.deps.ResolveDevice(ctx, p, dev)
	if err != nil {
		return ToolResult{}, err // ErrNotFound for unknown OR another tenant's device
	}
	rep, err := t.deps.ProtocolDiagnostic(ctx, p, DiagnosticRequest{
		DeviceID: ref.ID, Protocol: proto, IssueID: issue,
	})
	if err != nil {
		return ToolResult{}, err
	}
	label := firstNonEmpty(rep.DeviceName, ref.Name, ref.ID)
	href := protocolDiagRouteHref
	tr := ToolResult{}
	head := fmt.Sprintf("%s — %s diagnostic %q (%s)", label, strings.ToUpper(rep.Protocol),
		firstNonEmpty(rep.IssueTitle, rep.IssueID), firstNonEmpty(rep.RulesetVersion, "catalog"))
	if rep.IssueSummary != "" {
		head += ": " + clampText(rep.IssueSummary, maxToolTextChars)
	}
	tr.Items = append(tr.Items, EvidenceItem{
		CitationID: "diag:" + rep.IssueID + ":" + ref.ID, Kind: "finding", Text: head, Href: href,
	})

	// A PARTIAL capture is disclosed on every branch that scored one: findings
	// drawn from 2 of 7 commands are not findings drawn from the bundle.
	if rep.Collected && rep.Failed > 0 {
		tr.Notes = append(tr.Notes, fmt.Sprintf(
			"the capture was PARTIAL — %d of %d read-only commands were rejected by the device, so this verdict rests on less than the full bundle",
			rep.Failed, rep.Total))
	}

	switch {
	case rep.Collected && len(rep.Findings) > 0:
		findings := rep.Findings
		if len(findings) > MaxDiagFindings {
			findings = findings[:MaxDiagFindings]
			tr.Truncated = true
			tr.Notes = append(tr.Notes, fmt.Sprintf("showing the top %d of %d matched signatures", MaxDiagFindings, len(rep.Findings)))
		}
		for _, f := range findings {
			// Machine fact for the investigation loop: THIS signature fired. The
			// id is the catalog's own (server-owned), and is shape-validated
			// before it can steer an authored next= rule.
			if reCondSignature.MatchString(f.SignatureID) {
				tr.Signals = append(tr.Signals, CondSignature+"="+f.SignatureID)
			}
			text := fmt.Sprintf("%s (%s confidence) — cause: %s; remediation: %s",
				f.Verdict, firstNonEmpty(f.Confidence, "unstated"), f.Cause, f.Remediation)
			if f.EvidenceLine != "" {
				text += fmt.Sprintf("; evidence from %q: %q", f.Command, clampText(f.EvidenceLine, maxDiagEvidenceChars))
			}
			tr.Items = append(tr.Items, EvidenceItem{
				CitationID: "diagsig:" + f.SignatureID, Kind: "finding",
				Text: clampText(text, maxToolTextChars+maxDiagEvidenceChars), Href: href,
			})
		}
	case rep.Collected:
		// Fail-closed: signatures ran and none fired. Say so; never invent a cause.
		// The reserved signature=none is ASSERTED here as the positive marker
		// that output was captured and scored (N-B3 hypotheses read it). The
		// chain still derives its own routing fact from the outcome and ignores
		// the assertion (chainFacts.addSignals), so routing is unchanged.
		tr.Signals = append(tr.Signals, CondSignature+"="+CondSignatureNone)
		tr.Notes = append(tr.Notes, firstNonEmpty(rep.Unmatched,
			"no known signature matched the captured output — report that plainly and show the raw output rather than naming a cause"))
	case rep.Attempted:
		// D-4: the capture RAN and produced nothing. This is the outcome that
		// used to be reported as "no known signature matched" — i.e. as if the
		// platform had looked and found the protocol healthy. It did not look.
		// Say what was rejected, per command, and mark the state UNKNOWN.
		tr.Signals = append(tr.Signals, CondSignature+"="+CondSignatureUncollected)
		tr.Notes = append(tr.Notes, firstNonEmpty(rep.CollectFailed, pdUncollectedNote(rep.Failed, rep.Total)))
		tr.Notes = append(tr.Notes,
			"NOTHING was captured, so no signature could be scored: treat this protocol's state as UNKNOWN, "+
				"not healthy, and do NOT say that no problem was found")
		for _, c := range diagCommandsHead(rep.Commands) {
			if strings.TrimSpace(c.Error) == "" {
				continue
			}
			tr.Items = append(tr.Items, EvidenceItem{
				CitationID: "diagerr:" + rep.IssueID + ":" + c.SpecID, Kind: "device",
				Text: clampText(fmt.Sprintf("the device rejected %q (%s): %s", c.Command, c.Purpose, c.Error),
					maxToolTextChars),
				Href: href,
			})
		}
	default:
		// Collection is not available on this deployment (or the caller lacks the
		// write level a device operation needs). Be honest and useful: hand back
		// the curated read-only bundle so a human can capture and paste it.
		tr.Notes = append(tr.Notes, firstNonEmpty(rep.NotWired,
			"live collection is not wired on this deployment — no output was captured"))
		tr.Notes = append(tr.Notes, "ask the operator to run the commands below and paste the output into Protocol Diagnostics; do NOT state a cause without output")
		cmds := diagCommandsHead(rep.Commands)
		if len(cmds) < len(rep.Commands) {
			tr.Truncated = true
		}
		for _, c := range cmds {
			tr.Items = append(tr.Items, EvidenceItem{
				CitationID: "diagcmd:" + rep.IssueID + ":" + c.SpecID, Kind: "device",
				Text: clampText(fmt.Sprintf("suggested read-only check (%s): `%s`", c.Purpose, c.Command), maxToolTextChars),
				Href: href,
			})
		}
	}
	return tr, nil
}

// diagCommandsHead bounds a report's command list to what one tool result may
// carry (§9: every list is bounded).
func diagCommandsHead(cmds []DiagnosticCommand) []DiagnosticCommand {
	if len(cmds) > MaxDiagCommands {
		return cmds[:MaxDiagCommands]
	}
	return cmds
}

// pdUncollectedNote is the fallback wording for a live capture that produced no
// output at all, used when the bridge supplied no reason of its own.
func pdUncollectedNote(failed, total int) string {
	if total > 0 {
		return fmt.Sprintf("the read-only commands were rejected by the device (%d of %d failed); no output was captured",
			failed, total)
	}
	return "the live capture returned no output at all; nothing could be analysed"
}

// ---- get_security_findings -------------------------------------------------

type securityFindingsTool struct{ deps TroubleshootDeps }

func (t securityFindingsTool) Name() string            { return "get_security_findings" }
func (t securityFindingsTool) Module() string          { return "security_posture" }
func (t securityFindingsTool) Capability() Capability  { return CapRead }
func (t securityFindingsTool) RequiredPerms() []string { return []string{"infrastructure:read"} }
func (t securityFindingsTool) Freshness() Freshness    { return FreshnessRecent }

func (t securityFindingsTool) Run(ctx context.Context, p Principal, args ToolArgs) (ToolResult, error) {
	q := FindingsQuery{Current: true, Limit: defaultFindingsLimit}
	if raw := strings.TrimSpace(args["current"]); raw != "" {
		v, err := strconv.ParseBool(strings.ToLower(raw))
		if err != nil {
			return ToolResult{}, fmt.Errorf("current must be true or false")
		}
		q.Current = v
	}
	if raw := strings.TrimSpace(args["severity"]); raw != "" {
		sev := strings.ToLower(raw)
		if !severityTokens[sev] {
			return ToolResult{}, fmt.Errorf("severity must be one of critical, high, medium, low, info")
		}
		q.Severity = sev
	}
	if raw := strings.TrimSpace(args["seam"]); raw != "" {
		v, err := validIDArg("seam", raw, 128)
		if err != nil {
			return ToolResult{}, err
		}
		q.Seam = v
	}
	if raw := strings.TrimSpace(args["device"]); raw != "" {
		v, err := validIDArg("device", raw, 128)
		if err != nil {
			return ToolResult{}, err
		}
		// Resolve through the caller's OWN inventory first: a device the caller
		// cannot see must read as not-found, not as "no findings" (which would
		// silently confirm the device exists elsewhere).
		ref, rerr := t.deps.ResolveDevice(ctx, p, v)
		if rerr != nil {
			return ToolResult{}, rerr
		}
		q.Device = firstNonEmpty(ref.Name, ref.ID)
	}
	rows, err := t.deps.SecurityFindings(ctx, p, q)
	if err != nil {
		return ToolResult{}, err
	}
	tr := ToolResult{}
	if len(rows) > MaxSecurityFindings {
		rows = rows[:MaxSecurityFindings]
		tr.Truncated = true
		tr.Notes = append(tr.Notes, fmt.Sprintf("capped at %d findings", MaxSecurityFindings))
	}
	if len(rows) == 0 {
		// "No findings" and "not assessed" are different facts; say which we know.
		tr.Notes = append(tr.Notes, "no security findings matched this scope — say that no MATCHING finding was returned, not that the scope is clean (a device that was never assessed also returns nothing)")
		return tr, nil
	}
	for _, f := range rows {
		seam := f.SeamType
		if f.SeamID != "" {
			seam = strings.TrimSpace(seam + " " + f.SeamID)
		}
		text := fmt.Sprintf("%s — severity %s, status %s",
			firstNonEmpty(f.Title, f.Control, f.ID), firstNonEmpty(f.Severity, "unrated"), firstNonEmpty(f.Status, "unknown"))
		if f.Entity != "" {
			text += "; on " + f.Entity
		}
		if seam != "" {
			text += "; seam " + seam
		}
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: "secfinding:" + f.ID, Kind: "finding",
			Text: clampText(text, maxToolTextChars), Href: "#/security/findings",
		})
	}
	scope := "current state (latest verdict per finding)"
	if !q.Current {
		scope = "full retained verdict history"
	}
	tr.Notes = append(tr.Notes, "scope: "+scope)
	return tr, nil
}

// ---- get_topology_context --------------------------------------------------

type topologyContextTool struct{ deps TroubleshootDeps }

func (t topologyContextTool) Name() string            { return "get_topology_context" }
func (t topologyContextTool) Module() string          { return "topology" }
func (t topologyContextTool) Capability() Capability  { return CapRead }
func (t topologyContextTool) RequiredPerms() []string { return []string{"infrastructure:read"} }
func (t topologyContextTool) Freshness() Freshness    { return FreshnessLive }

func (t topologyContextTool) Run(ctx context.Context, p Principal, args ToolArgs) (ToolResult, error) {
	ref, err := validIDArg("device_id", args["device_id"], 128)
	if err != nil {
		return ToolResult{}, err
	}
	dev, err := t.deps.ResolveDevice(ctx, p, ref)
	if err != nil {
		return ToolResult{}, err
	}
	tc, err := t.deps.TopologyContext(ctx, p, dev.ID)
	if err != nil {
		return ToolResult{}, err
	}
	label := firstNonEmpty(tc.DeviceName, dev.Name, dev.ID)
	href := "#/infrastructure/topology-canvas"
	tr := ToolResult{}
	head := label
	if tc.Site != "" {
		head += ", site " + tc.Site
	}
	if tc.Role != "" {
		head += ", role " + tc.Role
	}
	head += fmt.Sprintf(" — %s, %s, %s",
		plural(len(tc.Neighbors), "neighbour"), plural(len(tc.Seams), "seam"), plural(len(tc.Paths), "measured path"))
	tr.Items = append(tr.Items, EvidenceItem{
		CitationID: "topo:" + dev.ID, Kind: "topology", Text: clampText(head, maxToolTextChars), Href: href,
	})

	// THE TWO BOUNDS ARE NOT THE SAME BOUND, and conflating them is what made
	// the paths flag dead code (tracker 294).
	//
	//   * the PROVIDER's bound is how much it was willing to gather. Only it
	//     knows a cut happened, and it reports it in *Capped.
	//   * the bound below is THIS TOOL's contract with the model — how much one
	//     turn can carry — and it must hold for ANY injected TopologyContext
	//     implementation, not just the one we ship. Against the shipped provider
	//     the neighbour bound (25 vs the provider's 200) can fire and the path
	//     bound (10 vs the provider's 10) cannot; both stay, because a bound
	//     that happens not to bind today is still the contract.
	//
	// What was wrong was never the bound. It was that a cut made upstream left
	// Truncated false, so the model was handed a partial fleet with the
	// structured "this was capped" signal saying nothing had been cut.
	if tc.NeighborsCapped || tc.PathsCapped {
		tr.Truncated = true
	}
	ns := tc.Neighbors
	if len(ns) > MaxTopologyNeighbors {
		ns = ns[:MaxTopologyNeighbors]
		tr.Truncated = true
		tr.Notes = append(tr.Notes, fmt.Sprintf("showing %d of %d neighbours", MaxTopologyNeighbors, len(tc.Neighbors)))
	}
	for i, n := range ns {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: fmt.Sprintf("topo-nbr:%s:%d", dev.ID, i+1), Kind: "topology",
			Text: clampText(fmt.Sprintf("%s %s ↔ %s %s (%s)", label, n.LocalPort, n.PeerName, n.PeerPort,
				firstNonEmpty(n.Source, "observed")), maxToolTextChars),
			Href: href,
		})
	}
	seams := tc.Seams
	if len(seams) > MaxTopologySeams {
		// This one DOES fire — the seam register is not bounded upstream — and
		// it used to cut the list in silence. A seam that is not listed is an
		// ownership handoff the answer does not mention, which reads as "this
		// device sits on no seam". Say the count, as the neighbour bound does.
		tr.Notes = append(tr.Notes, fmt.Sprintf("showing %d of %d seams", MaxTopologySeams, len(seams)))
		seams = seams[:MaxTopologySeams]
		tr.Truncated = true
	}
	for i, s := range seams {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: fmt.Sprintf("topo-seam:%s:%d", dev.ID, i+1), Kind: "topology",
			Text: clampText(fmt.Sprintf("seam %s (%s) — owner %s", firstNonEmpty(s.ID, s.Type), s.Type,
				firstNonEmpty(s.Owner, "unassigned")), maxToolTextChars),
			Href: href,
		})
	}
	paths := tc.Paths
	if len(paths) > MaxTopologyPaths {
		tr.Notes = append(tr.Notes, fmt.Sprintf("showing %d of %d measured paths", MaxTopologyPaths, len(paths)))
		paths = paths[:MaxTopologyPaths]
		tr.Truncated = true
	}
	for i, pth := range paths {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: fmt.Sprintf("topo-path:%s:%d", dev.ID, i+1), Kind: "topology",
			Text: clampText(fmt.Sprintf("path %s — %s, %s", firstNonEmpty(pth.Label, pth.ID),
				firstNonEmpty(pth.Health, "health unknown"), plural(pth.Hops, "hop")), maxToolTextChars),
			Href: "#/infrastructure/paths",
		})
	}
	if len(tc.Neighbors) == 0 && len(tc.Paths) == 0 {
		tr.Notes = append(tr.Notes, "no adjacency or measured path is recorded for this device — say the topology context is UNKNOWN here, not that the device is isolated")
	}
	tr.Notes = append(tr.Notes, tc.Notes...)
	return tr, nil
}

// ---- get_case_timeline -----------------------------------------------------

type caseTimelineTool struct{ deps TroubleshootDeps }

func (t caseTimelineTool) Name() string            { return "get_case_timeline" }
func (t caseTimelineTool) Module() string          { return "correlations_rca" }
func (t caseTimelineTool) Capability() Capability  { return CapRead }
func (t caseTimelineTool) RequiredPerms() []string { return []string{"correlations:read"} }
func (t caseTimelineTool) Freshness() Freshness    { return FreshnessLive }

func (t caseTimelineTool) Run(ctx context.Context, p Principal, args ToolArgs) (ToolResult, error) {
	id, err := validIDArg("correlation_id", args["correlation_id"], 64)
	if err != nil {
		return ToolResult{}, err
	}
	events, err := t.deps.CaseTimeline(ctx, p, id)
	if err != nil {
		return ToolResult{}, err
	}
	href := "#/monitoring/correlations?id=" + id
	tr := ToolResult{}
	if len(events) > MaxTimelineEvents {
		events = events[:MaxTimelineEvents]
		tr.Truncated = true
		tr.Notes = append(tr.Notes, fmt.Sprintf("showing the first %d timeline events", MaxTimelineEvents))
	}
	if len(events) == 0 {
		tr.Notes = append(tr.Notes, "this case has no timeline events in the retained window")
		return tr, nil
	}
	for i, e := range events {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: fmt.Sprintf("timeline:%s:%d", shortToken(id), i+1), Kind: "log",
			Text: clampText(strings.TrimSpace(fmt.Sprintf("%s %s %s — %s", e.At, e.Kind, e.Entity, e.Text)), maxToolTextChars),
			Href: href,
		})
	}
	return tr, nil
}

// ---- get_rca_verdict -------------------------------------------------------

// rcaVerdictTool answers the six-question RCA header from the SAME tenant-scoped
// DataSource the RCA page reads: what broke, the verdict tier + confidence, what
// is affected, what evidence is missing, and the recommended owner. It reads no
// new store — it is the engine's conclusion, projected for the assistant so a
// skill can start from the verdict instead of re-deriving it.
type rcaVerdictTool struct{ ds DataSource }

func (t rcaVerdictTool) Name() string            { return "get_rca_verdict" }
func (t rcaVerdictTool) Module() string          { return "correlations_rca" }
func (t rcaVerdictTool) Capability() Capability  { return CapRead }
func (t rcaVerdictTool) RequiredPerms() []string { return []string{"correlations:read"} }
func (t rcaVerdictTool) Freshness() Freshness    { return FreshnessLive }

func (t rcaVerdictTool) Run(ctx context.Context, p Principal, args ToolArgs) (ToolResult, error) {
	id, err := validIDArg("correlation_id", args["correlation_id"], 64)
	if err != nil {
		return ToolResult{}, err
	}
	pr, err := t.ds.GetProblem(ctx, p, id)
	if err != nil {
		return ToolResult{}, err // ErrNotFound for unknown OR another tenant's case
	}
	href := "#/monitoring/correlations?id=" + pr.ID
	tr := ToolResult{}
	// 1. What broke + 2. how sure we are.
	what := firstNonEmpty(pr.OperatorPhrase, pr.Title)
	// Machine facts for the investigation loop (skill_chain.go): the ENGINE's
	// verdict tier and the routing words of its signature. Both come from the
	// correlation engine, never from a model, and both are validated against the
	// closed condition vocabulary before they can steer an authored next= rule.
	if tier := strings.ToLower(strings.TrimSpace(pr.Verdict)); skillVerdictTiers[tier] {
		tr.Signals = append(tr.Signals, CondVerdictTier+"="+tier)
	}
	tr.Signals = append(tr.Signals, verdictPhraseSignals(routeWords(pr.Signature, pr.Title), maxVerdictPhraseTokens)...)
	// Owner D4 (2026-11-11): never a percentage — the ranking number is a
	// heuristic rank, not a probability. RCA claims C4-4b-2: the phrase is the
	// case's claims line (a confirmed tier is a confirmed FAULT, never a cause).
	phrase := pr.Claims.LineOrUnread()
	tr.Items = append(tr.Items, EvidenceItem{
		CitationID: "verdict:" + pr.ID, Kind: "finding",
		Text: clampText(fmt.Sprintf("%s — %s; %s; %s across %s",
			pr.Display(), what, phrase,
			plural(pr.SignalCount, "signal"), plural(pr.NodeCount, "node")), maxToolTextChars),
		Href: href,
		// The engine's own conclusion (N-B4 grounding fact).
		CauseRole: CauseRoleEngine,
		Verdict:   pr.Verdict,
		Claims:    pr.Claims,
	})
	// Background on the device (owner D1): narrated as background, never as the
	// cause, never as confirmed — no cause role, no verdict.
	for i, b := range pr.Background {
		if i >= 3 {
			break
		}
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: fmt.Sprintf("verdict-background:%s:%d", pr.ID, i), Kind: "finding",
			Text: clampText(b, maxToolTextChars), Href: href,
		})
	}
	// 3. What is affected.
	if len(pr.Devices) > 0 {
		devs := pr.Devices
		if len(devs) > MaxTopologyNeighbors {
			devs = devs[:MaxTopologyNeighbors]
			tr.Truncated = true
		}
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: "verdict-affected:" + pr.ID, Kind: "topology",
			Text: clampText("affected: "+strings.Join(devs, ", "), maxToolTextChars), Href: href,
		})
	}
	// 4. What evidence is missing (the honesty half of the header).
	if len(pr.MissingEvidence) > 0 {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: "verdict-missing:" + pr.ID, Kind: "finding",
			Text: clampText("missing evidence: "+strings.Join(pr.MissingEvidence, "; "), maxToolTextChars), Href: href,
		})
	}
	// 5. Owner. 6. When it started.
	if pr.Owner != "" {
		tr.Items = append(tr.Items, EvidenceItem{
			CitationID: "verdict-owner:" + pr.ID, Kind: "finding",
			Text: "recommended owner: " + clampText(pr.Owner, 120), Href: href,
		})
	}
	if pr.CreatedAt != "" {
		tr.Notes = append(tr.Notes, "case opened "+clampText(pr.CreatedAt, 64))
	}
	tr.Notes = append(tr.Notes, "this is the ENGINE's conclusion — narrate it, do not re-derive a different cause")
	return tr, nil
}

// ---- registration ----------------------------------------------------------

// AddTroubleshootTools registers the Phase-A read-only tools for the seams that
// are actually wired. A nil Deps field means that capability is absent on this
// deployment: the tool is not registered, so it never appears in the model's
// manifest and never answers with fabricated data.
func (r *ToolRegistry) AddTroubleshootTools(ds DataSource, d TroubleshootDeps) {
	if r == nil {
		return
	}
	if ds != nil {
		r.add(rcaVerdictTool{ds: ds})
	}
	if d.CaseTimeline != nil {
		r.add(caseTimelineTool{deps: d})
	}
	// The RCA contract tools are incident-scoped, not device-scoped.
	r.AddRCATools(d)
	// The NL query compiler interprets; it never reads data itself.
	r.AddCompileQueryTool(d)
	// The BGP operations reads are RESOURCE-scoped, not device-scoped: they need
	// no inventory resolution, so they register independently of ResolveDevice.
	if d.BGPWatchlist != nil {
		r.add(bgpWatchlistTool{deps: d})
	}
	if d.BGPRPKI != nil {
		r.add(bgpRPKITool{deps: d})
	}
	if d.BGPFeedRecent != nil {
		r.add(bgpFeedTool{deps: d})
	}
	// Investigation memory is entity-keyed, not device-keyed: it answers for a
	// case, a peer or a prefix too, so it registers independently of the
	// inventory seam (a device ARGUMENT is still resolved through ResolveDevice
	// when one is wired).
	if d.RecallInvestigations != nil {
		r.add(recallInvestigationsTool{deps: d})
	}
	if d.SimilarIncidents != nil {
		r.add(similarIncidentsTool{deps: d})
	}
	// The whole-network read is estate-scoped, not device-scoped.
	if d.NetworkTopology != nil {
		r.add(networkTopologyTool{deps: d})
	}
	// The caller's synthetic probes (NetClaw ingestion Batch 3) are workspace-
	// scoped, not device-scoped: no device argument to resolve.
	if d.ProbeResults != nil {
		r.add(probeResultsTool{deps: d})
	}
	// Active probes (N-I3) resolve their own target — a device OR a declared
	// probe — inside the caller's tenant, so they register on their seam alone.
	if d.ActiveProbe != nil {
		for _, k := range []ActiveProbeKind{ProbePing, ProbeTraceroute, ProbeDNS, ProbeHTTP} {
			r.add(activeProbeTool{kind: k, deps: d})
		}
	}
	// The workspace's recorded knowledge (N-F3) is workspace-scoped: no device
	// argument to resolve.
	if d.WorkspaceKnowledge != nil {
		r.add(workspaceKnowledgeTool{deps: d})
	}
	if d.ResolveDevice == nil {
		return // every remaining tool resolves a device under the caller's tenant first
	}
	if d.ProtocolDiagnostic != nil {
		r.add(protocolDiagnosticTool{deps: d})
	}
	if d.SecurityFindings != nil {
		r.add(securityFindingsTool{deps: d})
	}
	if d.TopologyContext != nil {
		r.add(topologyContextTool{deps: d})
	}
	if d.DeviceState != nil {
		r.add(deviceStateTool{deps: d})
	}
	// The WAN reads of one device (NetClaw ingestion Batch 2). Device-scoped,
	// so they sit below the ResolveDevice guard.
	if d.OverlayState != nil {
		r.add(overlayStateTool{deps: d})
	}
	if d.TunnelState != nil {
		r.add(tunnelStateTool{deps: d})
	}
	if d.PathEvidence != nil {
		r.add(pathEvidenceTool{deps: d})
	}
	// Configuration change (review item 10). Both resolve a device through the
	// caller's own inventory, so they sit below the ResolveDevice guard even
	// though get_recent_changes can also answer estate-wide: without an
	// inventory seam a device ARGUMENT could not be scoped, and an unscopable
	// argument is not a tool we ship.
	if d.RecentChanges != nil {
		r.add(recentChangesTool{deps: d})
	}
	if d.ConfigDiff != nil {
		r.add(configDiffTool{deps: d})
	}
}

// verdictPhraseSignals turns the signature's routing words into bounded,
// deduplicated `verdict:phrase=<word>` signals. Only words that satisfy the
// condition-token shape become signals, so nothing outside the closed grammar
// can reach the chain evaluator.
func verdictPhraseSignals(phrase string, max int) []string {
	var out []string
	for _, w := range conditionTokens(phrase) {
		if len(out) >= max {
			break
		}
		out = append(out, CondVerdictPhrase+"="+w)
	}
	return out
}

// shortToken is a stable short form of an id for citation ids (no secret
// material — correlation ids are already operator-visible).
func shortToken(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

// TroubleshootToolNames lists the Phase-A tool names in a stable order (tests +
// documentation).
func TroubleshootToolNames() []string {
	out := []string{
		"run_protocol_diagnostic", "get_security_findings",
		"get_topology_context", "get_case_timeline", "get_rca_verdict",
		// Phase A4.
		"get_device_state", "get_bgp_watchlist", "get_bgp_rpki", "get_bgp_feed_recent",
		// Phase B.
		"recall_investigations",
		// N-F4.
		"find_similar_incidents",
		// Whole-network topology.
		"get_network_topology",
		// NetClaw ingestion Batch 2: the WAN reads of one device.
		"get_overlay_state", "get_tunnel_state", "get_path_evidence",
		// NetClaw ingestion Batch 3: the caller's synthetic probes.
		"get_probe_results",
		// N-I3: active probes from Correlix's own collector.
		"run_ping", "run_traceroute", "run_dns_test", "run_http_test",
		// N-F3: the workspace's runbooks and incident history.
		"search_workspace_knowledge",
	}
	sort.Strings(out)
	return out
}
