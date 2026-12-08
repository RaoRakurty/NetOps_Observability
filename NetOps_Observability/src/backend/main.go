// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package main is the entry point for the NetOps Observability backend API.
//
// The binary serves a RESTful JSON API over HTTP plus a WebSocket endpoint
// for real-time event streaming. It is intentionally kept dependency-free
// (stdlib only) so the scaffold compiles in a clean Go environment without
// pulling modules from the network.
package backend

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"netops/backend/internal/logredact"
	"path/filepath"

	"netops/backend/ai"
	"netops/backend/appid"
	"netops/backend/cloud"
	"netops/backend/cloudconn"
	// SECURITY-LANE-BEGIN
	// ENTERPRISE-ASSEMBLY-BEGIN (security_dialects)
	// The commercial hardening dialects. package main is the assembly layer and
	// the ONLY layer permitted to name both licences (licensing-gate.py check E).
	"netops/backend/enterprise/dialects"
	// ENTERPRISE-ASSEMBLY-END
	// SECURITY-LANE-END
	// ENTERPRISE-ASSEMBLY-BEGIN (security_dialects)
	// The commercial compliance-framework crosswalks. Deliberately OUTSIDE the
	// SECURITY-LANE markers: the compliance READ surface survives the producer's
	// removal, so this line goes with enterprise/, not with the lane.
	"netops/backend/enterprise/frameworks"
	// ENTERPRISE-ASSEMBLY-END
	"netops/backend/internal/apikey"
	"netops/backend/internal/devicessh"
	// VMALERT-WEBHOOK-BEGIN
	"netops/backend/internal/alertwebhook"
	// VMALERT-WEBHOOK-END
	"netops/backend/internal/applog"
	"netops/backend/internal/audit"
	"netops/backend/internal/changeledger"
	"netops/backend/internal/changesignals"
	"netops/backend/internal/chatops"
	"netops/backend/internal/corsallow"
	"netops/backend/internal/credfp"
	"netops/backend/internal/credscrub"
	"netops/backend/internal/egress"
	"netops/backend/internal/flownames"
	"netops/backend/internal/ifbridge"
	"netops/backend/internal/invfacts"
	"netops/backend/internal/logroutine"
	// BMP-BEGIN
	"netops/backend/internal/bmp"
	// BMP-END
	// CONFIG-BACKUP-BEGIN
	"netops/backend/internal/bgpdepth"
	// CONFIG-BACKUP-END
	// BGP-WATCH-BEGIN
	"netops/backend/internal/bgpwatch"
	// BGP-WATCH-END
	// SECURITY-LANE-BEGIN — used only by securityComplianceInputs, which goes
	// with internal/hardening.
	"netops/backend/internal/compliancemodel"
	// SECURITY-LANE-END
	// CONFIG-BACKUP-BEGIN
	// SECURITY-LANE-BEGIN — vendor advisory sync + match register: part of the
	// removable security producer set (internal/advisory, see
	// security_lane_removability_test.go).
	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/advmatch"
	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/advisory/exposure"
	"netops/backend/internal/advisory/predicates"
	"netops/backend/internal/vendorprofile"
	// SECURITY-LANE-END
	"netops/backend/internal/configdrift"
	"netops/backend/internal/configstore"
	// CONFIG-BACKUP-END
	// DATA-PROTECTION-BEGIN
	"netops/backend/internal/dataprotect"
	"netops/backend/internal/dem"
	"netops/backend/internal/dem/expbus"
	"netops/backend/internal/dem/experience"
	// DATA-PROTECTION-END
	"netops/backend/internal/devbaseline"
	"netops/backend/internal/devidentity"
	"netops/backend/internal/devmon"
	"netops/backend/internal/discovery"
	"netops/backend/internal/discoveryscope"
	"netops/backend/internal/gnmitargets"
	// CONFIG-BACKUP-BEGIN
	"netops/backend/internal/hardening"
	// CONFIG-BACKUP-END
	"netops/backend/internal/igpmon"
	"netops/backend/internal/keycloak"
	// LICENCE-BEGIN — the central entitlement service (internal/entitlement,
	// the semantic vocabulary business code gates on) and its licence-file
	// implementation (internal/licence). Deleting this marker block, the
	// others in this file and the two packages removes the licence mechanism
	// and leaves every gate answering Community — which is the fail-closed
	// direction, not an outage.
	"netops/backend/internal/entitlement"
	"netops/backend/internal/licence"
	// LICENCE-END
	"netops/backend/internal/chschema"
	"netops/backend/internal/flowquery"
	"netops/backend/internal/flowsampling"
	"netops/backend/internal/loginguard"
	"netops/backend/internal/seriesroll"
	"netops/backend/internal/sitecollect"
	// METERING-BEGIN — usage metering (tracker 258). A SEPARATE data contract
	// from the licence: entitlement answers "what may this customer do", this
	// answers "what did they use". Deleting this import, the METERING marker
	// blocks in this file and the package removes metering entirely — a
	// supported state in which the two Usage routes 404 and nothing else
	// changes, because nothing gates on a meter.
	"netops/backend/internal/metering"
	// METERING-END
	"netops/backend/internal/metricval"
	// PACKET-CAPTURE-BEGIN
	"netops/backend/internal/pcap"
	// PACKET-CAPTURE-END
	// DEBUG-ROUTES-BEGIN
	"netops/backend/internal/oslog"
	"netops/backend/internal/parsetrace"
	"netops/backend/internal/pipedebug"
	// DEBUG-ROUTES-END
	"netops/backend/internal/featureflags"
	"netops/backend/internal/irisaction"
	"netops/backend/internal/iriscache"
	"netops/backend/internal/irisglossary"
	"netops/backend/internal/irislearning"
	"netops/backend/internal/irismcp"
	"netops/backend/internal/irisstream"
	"netops/backend/internal/iristrigger"
	"netops/backend/internal/nlquery/modelc"
	"netops/backend/internal/orgcontext"
	"netops/backend/internal/outputshape"
	"netops/backend/internal/owner"
	"netops/backend/internal/platformalert"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/probercontrol"
	"netops/backend/internal/protocoldiag"
	"netops/backend/internal/quarantine"
	"netops/backend/internal/ratelimit"
	"netops/backend/internal/registrystatus"
	"netops/backend/internal/routinerollup"
	"netops/backend/internal/saved"
	"netops/backend/internal/sealedfields"
	"netops/backend/internal/seam"
	"netops/backend/internal/srcauthority"
	"netops/backend/internal/tac"
	"netops/backend/internal/tenantrunbook"
	// SECURITY-LANE-BEGIN
	"netops/backend/internal/seclane"
	// SECURITY-LANE-END
	"math"
	"netops/backend/internal/aidecision"
	"netops/backend/internal/aientitlement"
	"netops/backend/internal/aiprovider"
	"netops/backend/internal/aiscore"
	"netops/backend/internal/alertcontacts"
	"netops/backend/internal/entityalias"
	"netops/backend/internal/evalconsent"
	"netops/backend/internal/irisconvo"
	"netops/backend/internal/irishypo"
	"netops/backend/internal/irisinvest"
	"netops/backend/internal/irisquerylog"
	"netops/backend/internal/nlquery/catalog"
	"netops/backend/internal/secfindings"
	"netops/backend/internal/secnotify"
	"netops/backend/internal/secobs"
	"netops/backend/internal/secoverview"
	"netops/backend/internal/secprofile"
	"netops/backend/internal/selfheal"
	"netops/backend/internal/session"
	"netops/backend/internal/snmpcred"
	"netops/backend/internal/ssoidp"
	"netops/backend/internal/storagemeter"
	"netops/backend/internal/tenant"
	"netops/backend/internal/tenantlocator"
	"netops/backend/internal/ticketing"
	"netops/backend/internal/tlsprobe"
	"netops/backend/internal/vault"
	"netops/backend/internal/verify"
	"netops/backend/internal/vuln"
	"netops/backend/internal/workloadid"
	"netops/backend/internal/wsticket"
	"netops/backend/pathgraph"
	"netops/backend/policy"
	"netops/backend/portintel"
	"netops/backend/timeintel"
	"netops/backend/topology"
	"netops/backend/wireless"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"netops/backend/alerts"
	"netops/backend/chhttp"
	"netops/backend/collectors"
	"netops/backend/integration"
	"netops/backend/internal/rcaresolution"
	"netops/backend/maintenance"
	"netops/backend/models"
	"netops/backend/nms"
	"netops/backend/notify"
	"netops/backend/parsercov"
	"netops/backend/processors"
	"netops/backend/rcafeedback"
	"netops/backend/reports"
	"netops/backend/safego"
	"netops/backend/safehttp"
	"netops/backend/sealing"
	"netops/backend/secapi"

	"netops/backend/internal/httppage"
	"netops/backend/internal/incidentfp"

	"netops/backend/internal/oidc"
)

const version = "0.1.0-scaffold"

// server bundles the HTTP server with the long-running subsystems
// (discovery aggregator, collector pool, alert engine, notifier, user
// store for auth, and the live-events WebSocket hub).
type server struct {
	startedAt     time.Time
	discovery     *discovery.DiscoveryAggregator
	devStore      *discovery.DevStore   // manual-device + tombstone store; Close() flushes hit recency at shutdown (ultra 9)
	snmpScan      *discovery.SNMPSource // the SNMP subnet scanner; its scan memory persists (tracker 366)
	collectors    *collectors.Pool
	alerts        *alerts.Engine
	alertEpisodes *alertEpisodeStore
	maintWindows  maintenance.Store // declared planned-work windows (item 121): pause notifications + stamp timeintel
	processors    processors.Store  // per-tenant pipeline processor rules (item 121): compiled into the router config
	userRules     *userRulesStore
	notifier      *notify.Dispatcher
	// tenantWatch delivers a tenant's OWN watch alerts (BGP-watch prefix
	// classes, cloud monitors) to that tenant's own RCA lanes, once per
	// episode, through notifier's delivery pool (tracker 359,
	// cloud_notify.go). nil-safe.
	tenantWatch *notify.TenantWatchRouter
	// secNotify is the ONE place security observations become administrator
	// notifications (N1, internal/secnotify); secNotifyAPI serves its policy
	// view and episodes. Both nil-safe (a nil API answers 404).
	secNotify    *secnotify.Notifier
	secNotifyAPI *secnotify.API
	// alertContacts is each tenant's own email / SMS notification contacts
	// (A5, internal/alertcontacts; migration 0087 under PG); tenantContacts
	// sends to them over the platform owner's SMTP / Twilio / SNS provider.
	// alertContactsAPI serves Settings → Notifications. All nil-safe.
	alertContacts    alertcontacts.Store
	alertContactsAPI *alertcontacts.API
	tenantContacts   *notify.TenantContactSenders
	// pushBudgets is the process-wide, per-PUSH-SERVER outbound token-bucket
	// registry (notify/pushbudget.go). Both ntfy senders — the product
	// notification channel and the platform host-monitoring route — draw from
	// it, because ntfy.sh rate-limits per source IP and they share one.
	pushBudgets *notify.PushBudgets
	selfHeal    *selfheal.Healer
	users       usersRepo
	roles       *roleStore
	// bgpWatch is the BGP ops watchlist (item 10). It is an INTERFACE with two
	// durable backends — Postgres FORCE-RLS (migration 0035) and the tenant-keyed
	// bgpwatch.WatchFileStore — and is never nil: the watchlist, the
	// RPKI-over-watchlist view, the live-feed view and the whole alerting
	// evaluator all read a tenant's watched prefixes through it.
	bgpWatch bgpWatchStore
	bgpFetch *bgpFetcher // outbound RIPEstat/RDAP fetcher with TTL cache
	// BGP-DEPTH-BEGIN — item 10 depth (internal/bgpdepth). bgpFeed holds the
	// per-tenant bounded ring buffers + pollers and is nil unless
	// FEATURE_BGP_LIVE_FEED=true, so a flag-off deployment allocates nothing and
	// /api/bgp/feed answers an honest "not enabled". bgpASPA is the pluggable
	// ASPA source: NoASPAProvider unless BGP_ASPA_PROVIDER_URL names one, because
	// no public per-ASN ASPA API exists (see internal/bgpdepth/aspa.go).
	bgpFeed *bgpdepth.Runtime
	bgpASPA bgpdepth.ASPAProvider
	// BGP-DEPTH-END
	// BGP-WATCH-BEGIN — the watchlist EVALUATOR (internal/bgpwatch): incident
	// classes per watched prefix (#5), alerting through the notify channels and
	// the evidence bus (#10), and the bogon set (#1). bgpWatchAPI is ALWAYS
	// built — the embedded RFC/IANA bogon set is a real answer with or without
	// the evaluator — while bgpWatchEval is nil unless FEATURE_BGP_ALERTS=true,
	// so a flag-off deployment starts no worker and makes no outbound call.
	bgpWatchAPI      *bgpwatch.API
	bgpWatchEval     *bgpwatch.Evaluator
	bgpWatchPolicy   bgpwatch.PolicyStore
	bgpWatchBaseline bgpwatch.BaselineStore
	// BGP-WATCH-END
	// DEM-BEGIN — Digital Experience Monitoring (S17). The catalogue and the
	// HTTP surface are ALWAYS built: an operator must be able to declare targets
	// before enabling collection, and with the feature off every score says so
	// rather than rendering an empty table that reads as "all well". The
	// projector — which hands the prober its work queue — runs only under
	// FEATURE_DEM, so a flag-off deployment publishes nothing and measures
	// nothing. See docs/design/DEM_PLUMBING_2026-09-05.md.
	demTargets   dem.Catalogue
	demAPI       *dem.API
	demMetrics   *dem.Metrics
	demProjector *dem.Projector
	// demRuns holds the prober's immutable per-RUN records (tracker 253) and
	// demRunIntake drains them. Bounded, in-memory, tenant-keyed: reliability
	// is graded over a short recent window, and a restarted api grades
	// `unknown` until the rings refill rather than grading from stale history.
	demRuns      *dem.RunStore
	demRunIntake *dem.RunIntake
	// The causality layer above the catalogue (internal/dem/experience):
	// journeys, changes, evidence, hypotheses, derived experience incidents and
	// the published score. Built unconditionally for the same reason the
	// catalogue is — with collection off, every view must SAY so.
	experienceStore      experience.Store
	experienceAPI        *experience.API
	demExperienceMetrics *experience.Counters
	// changeLedger feeds experienceStore's change ledger from the config
	// capture and the audit middleware (internal/changeledger, Iris N-D2).
	// nil when it could not be built; both feeds then say so in the log.
	changeLedger *changeledger.Producer
	// changeLedgerBridge feeds the same ledger from the engine's durable
	// change signals: device traps/syslog and cloud audit (Iris N-D2). nil when
	// it could not be built, which the log says.
	changeLedgerBridge *changeledger.Bridge
	// experienceEvents is the bounded producer behind POST /api/dem/events and
	// /business-events (tracker 254). nil when it could not be built, and the
	// routes then answer 503 with the reason rather than 202 for events with
	// no lane behind them.
	experienceEvents *expbus.Queue
	// DEM-END
	// Routing-protocol diagnostics (Troubleshooting item 7). Catalog + analyzer
	// are pure/immutable and always built; the collector is wired to the live
	// read-only SSH command source ONLY when FEATURE_PROTOCOL_DIAG_COLLECT=true
	// (protocol_diag_gateway.go) and stays nil otherwise — the collect endpoint
	// 503s while it is nil, and never fabricates a capture.
	protocolCatalog   *protocoldiag.Catalog
	protocolAnalyzer  *protocoldiag.Analyzer
	protocolCollector *protocoldiag.Collector
	// TAC-ROUTES-BEGIN — the TAC escalation pack (internal/tac). The service is
	// always built (its taxonomy and plans are embedded data); its live
	// COLLECTOR is wired only under the same FEATURE_PROTOCOL_DIAG_COLLECT flag
	// and the same read-only SSH custody the diagnostics collector uses, so the
	// collect route 503s honestly while it is nil.
	tacService *tac.Service
	// tacBundles is the on-disk bundle store; tacConnectors holds each tenant's
	// BYO case-connector credentials (write-only, sealed by the store).
	tacBundles    *tac.Store
	tacConnectors *ticketing.TACConnectorStore
	// tacConnectorAPI is the settings surface over that store (PUT/DELETE/test).
	// Nil when its wiring was refused; the module's handlers nil-check their
	// receiver, so the routes answer 404 rather than reading unscoped.
	tacConnectorAPI *ticketing.TACConnectorAPI
	// tacTemplates is the per-tenant COMMAND TEMPLATE surface (tracker 250) and
	// tacTemplateStore its backing store. Both are built unconditionally: an
	// operator must be able to review and edit the command list on any
	// deployment, including one with no live SSH runner where the collection
	// itself falls back to paste.
	tacTemplates     *tac.TemplateAPI
	tacTemplateStore tac.TemplateStore
	// tacLearning is the LEARNING BACKLOG surface (tracker 243) and
	// tacLearningStore its backing store: what a collection produced that the
	// parsers could not read, and the signature CANDIDATES an operator writes
	// from a TAC answer. Built unconditionally for the same reason the templates
	// are — the backlog is read on every deployment, including one that cannot
	// collect at all.
	tacLearning      *tac.LearningAPI
	tacLearningStore tac.LearningStore
	// tacOutputViews is the per-tenant OUTPUT VIEW surface (Iris AI design
	// §5.3, internal/outputshape) and tacOutputViewStore its backing store: how
	// a captured show command's output READS — picked-out fields, an extra
	// hiding overlay, the team's own column names. Applied at read time only;
	// never written into a capture or a bundle.
	tacOutputViews     *outputshape.API
	tacOutputViewStore outputshape.Store

	// tacRouting is the tenant's TAC ROUTING record: the named human on a case,
	// which connector carries which vendor, which capture runs on which
	// platform, and the support-contract data a vendor checks. It is what makes
	// the one-click escalation's confirmation screen arrive already complete.
	tacRouting *ticketing.TACRoutingStore
	// tacCases tracks OPEN cases and their severity-tiered refresh schedule;
	// tacPoller is the loop that re-reads them. Both are always built — a
	// deployment with no case connector simply never records a case.
	tacCases  *tac.CaseTracker
	tacPoller *tac.CasePoller
	// tacEscalate is the ONE-ACTION surface (escalate → prepare → dry run →
	// confirm → refresh) and tacRoutingAPI the routing-settings surface. Both
	// are injectable modules in their own packages, in the shape the template
	// and connector surfaces already use, so this file holds one line per route
	// and no decision.
	tacEscalate   *tac.EscalateAPI
	tacRoutingAPI *ticketing.TACRoutingAPI
	// TAC-ROUTES-END
	tenants tenantRepo
	orgs    *tenant.OrgStore
	// provisionMu serialises the LICENSED provisioning path — org create and
	// tenant create. The fleet-management gate COUNTS what exists and then
	// CREATES; if those two steps do not share one hold of this mutex, every
	// concurrent caller reads the same free slot and they all create, which is
	// how a ceiling of one admits eight. It is held for the whole decision, and
	// /api/onboard holds it across BOTH creates so the pair is one decision
	// (check and create under one lock).
	provisionMu      sync.Mutex
	bindings         *bindingStore
	securitySettings *securitySettingsStore
	loginThrottle    *loginguard.Throttle // in-memory failed-login lockout (best-effort)
	// identityLegacyBinds counts §2.6 legacy lazy binds since boot
	// (netops_identity_legacy_bound_total). The exception is flagged for the
	// owner's veto, so it has to be MEASURABLE, not merely documented: on a
	// converged estate this stays at 0 forever.
	identityLegacyBinds atomic.Uint64
	// The other two outcomes of the constrained lazy path
	// (netops_identity_legacy_bind_total{result=…}, owner Decision 2): a
	// derivation that collided and was flagged rather than merged, and a bind a
	// condition refused. A refusal count that climbs is legacy rows an operator
	// still has to look at.
	identityLegacyBindAmbiguous atomic.Uint64
	identityLegacyBindRefused   atomic.Uint64
	// The MIGRATION CENSUS gauges (netops_identity_migration_accounts{state=…}).
	// Owner Decision 2 asks for exactly these three numbers —
	// deterministically migrated / unresolved / ambiguous — and splits the bound
	// population so a lazy repair is never counted as a deterministic migration.
	// Published after the boot backfill and re-measured after every lazy bind.
	identityBoundDeterministic atomic.Int64
	identityBoundLegacyLazy    atomic.Int64
	identityUnresolved         atomic.Int64
	identityAmbiguous          atomic.Int64
	sessions                   *session.Store // server-side session lifecycle (idle/absolute/revocation)
	apiKeys                    *apikey.Store
	refresh                    *session.RefreshStore
	snmpCreds                  *snmpcred.Store
	credScrub                  *credscrub.Scrubber // the configured SNMP communities, masked by value on every log read path
	credFP                     *credfp.Publisher   // their keyed fingerprints for the aggregator's at-rest drop (tracker 387 (a)); nil when unconfigured
	credOverrides              *credOverrideStore  // learned SNMP credential bindings (credential sentinel)
	credSentinel               *credSentinel       // self-healing credential resolution loop
	sshHosts                   *sshHostStore       // #20/device-ssh: TOFU host-key store for the SSH gateway
	snmpProfiles               *snmpProfileStore
	saved                      saved.Repo
	audit                      auditRepo
	notifyCfg                  *notifyConfigStore
	contactPoints              *contactPointStore
	deviceLocations            *deviceLocationStore
	sites                      *sitesStore // internal SoT sites (default provider)
	// IRIS-NLQUERY-BEGIN — the NL query path (tracker 337 Phase C): the
	// semantic catalog (nil = catalog failed to load; NL routes answer 503)
	// and the per-tenant entity aliases.
	nlqCatalog *catalog.Catalog
	nlqAliases *entityalias.Store
	nlqConvos  irisconvo.Store // server-held conversation state (N-C7)
	// Query capture + operator corrections (N-C8): one record per compiled
	// question, for offline evaluation only. nil = capture off.
	nlqQueryLog        irisquerylog.Store
	nlqQueryLogMetrics *irisquerylog.Metrics
	// Who opted in to sharing their questions with the workspace's eval set
	// (N-H3, migration 0077 / memory). nil = nobody's questions are pooled.
	evalConsent evalconsent.Store
	// IRIS-NLQUERY-END
	// The Iris AI decision ledger (tracker 337 N-A6): append-only, tenant-RLS,
	// hashes only. nil = the ledger is off (asks are not ledgered).
	aiDecisions       aidecision.Store
	aiDecisionMetrics *aidecision.Metrics
	// aiToolGateway applies the Iris tool contracts (tracker 337 N-A8). One
	// per process, so a tenant's per-tool rate budget spans requests.
	aiToolGateway *ai.ToolGateway
	// mcpLimiter is the per-API-key budget for MCP tools/call (N-I5), on top
	// of the key's own request limit and the gateway's per-tenant tool rates.
	mcpLimiter *irismcp.Limiter
	// aiProbe is the N-I3 active-probe executor: the per-target limiter, the
	// process-wide slot gate and the measurement itself (collectors.RunOneShot
	// in production; a fake in tests, so no test sends real traffic).
	aiProbe aiProbeExec
	// aiPlanCache is the model planner's exact-match route cache (ai/planner.go):
	// one per process, keyed by tenant and normalised question, route ids only.
	aiPlanCache *ai.PlannerCache
	// aiGlossaryCache keeps one rendered Iris vocabulary per caller scope
	// (internal/irisglossary), reused while the scope's inventory is unchanged.
	aiGlossaryCache *irisglossary.Cache
	// irisStreamMetrics counts streamed Iris answers (tracker 337 N-E2).
	irisStreamMetrics *irisstream.Metrics
	// orgContext is the Network context store (tracker 337 N-F1); nil on a
	// file-backend deployment (the routes answer 503).
	orgContext        orgcontext.Store
	orgContextMetrics *orgcontext.Metrics
	// tenantRunbooks is the customer runbook/MOP store (tracker 337 N-F2); nil
	// on a file-backend deployment (the routes answer 503, Iris runs only the
	// compiled methods). tenantRunbookSets is each tenant's compiled set plus
	// its approved, proven runbooks, cached per fingerprint.
	tenantRunbooks tenantrunbook.Store
	// chatops is Iris in Slack and Teams (N-I6): connections, links, the
	// signed inbound endpoints and the bounded answer queue (internal/chatops).
	chatops              *chatops.Service
	tenantRunbookMetrics *tenantrunbook.Metrics
	tenantRunbookSets    *tenantrunbook.OverlayCache
	tenantRunbookRecheck *runbookRecheck
	// irisLearning is the controlled learning loop's proposal queue (tracker
	// 337 N-F5); nil on a file-backend deployment (the routes answer 503).
	irisLearning irislearning.Store
	// irisTriggers holds a workspace's triggered Iris investigations (tracker
	// 337 N-I2): triggers, the workspace switch + daily caps, and every run.
	// irisTriggerJobs is the bounded run queue two workers drain;
	// irisTriggerModelCheck overrides the "is a model reachable" check in tests.
	irisTriggers          iristrigger.Store
	irisTriggerJobs       chan irisTriggerJob
	irisTriggerModelCheck func(context.Context, jwtClaims) bool
	// irisActions is Iris's approval gate for writes (tracker 337 N-I4): a
	// note on the incident's ITSM ticket and a finding saved to investigation
	// memory, each run only after a DIFFERENT person approves. nil on a
	// file-backend deployment (the routes answer 503, Iris proposes nothing).
	irisActions *irisaction.Service
	// srcAuthority is the per-tenant source-authority order (tracker 337
	// N-F6); nil on a file-backend deployment (Iris uses the platform
	// default; changes answer 503).
	srcAuthority        srcauthority.Store
	srcAuthorityMetrics *srcauthority.Metrics
	// Iris per-tenant caches (tracker 337 N-H4): the hot reads every answer
	// makes, keyed by tenant identity and invalidated by their writers.
	irisAliasCache   *iriscache.Cache[[]entityalias.Alias]
	irisContextCache *iriscache.Cache[orgContextRendered]
	// nlqExamples is the model fallback's example library, parsed once (N-H4)
	// instead of on every fallback call; nil = the fallback parses its own.
	nlqExamples []modelc.Example
	// Investigation hypotheses (tracker 337 N-B3): each investigation's set,
	// held per tenant (bounded, in memory) so the trace can be re-opened by id.
	// nil = not held (the answer still carries its own set).
	aiHypotheses irishypo.Store
	// Investigation traces (tracker 337 N-I1): each read-only investigation's
	// structured trace, held per tenant (bounded, in memory) so the Iris panel
	// can re-open it by id. nil = not held (the answer carries its own trace).
	aiInvestigations irisinvest.Store

	deviceSites *deviceSiteStore // operator device→site bindings (intent)
	wanPolicy   *wanPolicyStore  // WAN measurement policy (operator intent) #wan-path-metrics
	systemNet   *systemNetStore  // platform DNS + NTP system settings (clock sync + URL resolution)
	// DATA-PROTECTION-BEGIN — the whole Data Protection domain lives in
	// internal/dataprotect: the backup intent store + live DR status, the
	// netops-daily SM policy control plane, the snapshot inventory/management
	// surface, the restorability probe, the bounded operation ring and the
	// per-engine coverage table. main.go keeps only this field, the Deps
	// assembly below, the route registrations, the probe worker and the
	// /metrics delegation — no domain logic (§2).
	dataProtect *dataprotect.Service
	// DATA-PROTECTION-END
	// STORAGE-MEASUREMENT-BEGIN — MEASURED bytes on disk per store
	// (internal/storagemeter, tracker 204). Every storage and retention-pricing
	// number this platform published before it was DERIVED — a row rate times an
	// assumed bytes-per-row — and the owner directive was: measure it, or say you
	// did not. main.go keeps only this field, the Deps assembly, the route
	// registration, the sampler worker and the /metrics delegation (§2).
	storageMeter *storagemeter.Meter
	// STORAGE-MEASUREMENT-END
	// AI-SCORECARD-BEGIN — the production Iris scorecard (tracker 337 N-A3,
	// design item 19): live counters fed by the orchestrator's ScoreSink plus a
	// cached correlation-store sample. Platform aggregates only (no tenant
	// label — see internal/aiscore's package doc for why).
	aiScore        *aiscore.Metrics
	aiScoreSampler *aiscore.Sampler
	// AI-SCORECARD-END
	// LICENCE-BEGIN — the licence mechanism. `entitlements` is the CENTRAL
	// entitlement service every commercial gate asks (entitlement.Service);
	// `licenceStore` owns the signed document at /data/api/licence.json;
	// `licenceAPI` is the platform-admin route. No safety control reads any of
	// them — isolation, RLS, authorization and core authentication (OIDC
	// included) cannot consult the entitlement service at all, which is what
	// makes "a licence problem can never weaken a safety property" a structural
	// fact rather than a promise (internal/entitlement/safety_invariant_test.go).
	licenceStore licence.Store
	entitlements *licence.Service
	licenceAPI   *licence.API
	// LICENCE-END
	// MONITORING-BEGIN — read-only monitoring status. `devmonAPI` is
	// GET /api/devices/{id}/monitoring; the STATE it reports lives in the
	// device registry, which is also what counts it for the licence, so there
	// is one definition of "monitored" and one lock protecting it.
	devmonAPI *devmon.API
	// MONITORING-END
	// METERING-BEGIN — usage metering (tracker 258). `meteringStore` holds the
	// daily per-tenant rows, `meteringRecorder` samples hourly and owns the
	// module's metrics, `meteringKey` is this INSTALLATION's usage-report
	// signing identity (never Correlix's licence key, which does not exist on a
	// customer host), and `meteringAPI` serves the two Usage routes.
	//
	// NOTHING GATES ON ANY OF IT. No admission path reads a meter, so a
	// metering outage costs a usage report and can never refuse a device.
	meteringStore    metering.Store
	meteringRecorder *metering.Recorder
	meteringKey      *metering.ReportKey
	meteringAPI      *metering.API
	// METERING-END
	// wanIfAddr is the interface-IP registry source (deviceID → ip → ifName) for
	// the WAN endpoint projector. Defaults to fetchIfAddrMap (the merged interface bridge); a DI seam
	// so the projector's tenant-filter is unit-testable without Redis (§5).
	wanIfAddr func(context.Context) (map[string]map[string]string, error)
	// wanIfEvidence is the per-interface WAN evidence source (the merged bridge
	// with each device's controller rows: VPN, port role, interface kind).
	// Defaults to a ~30 s cache of the merged bridge; when only wanIfAddr is set
	// (older tests) it is built from that map alone, with no controller rows.
	wanIfEvidence func(context.Context) (ifbridge.Merged, error)
	// wanEvidenceCache memoizes the default evidence read: /api/wan/interfaces is
	// polled every few seconds and the bundle is the same for every principal
	// (visibility is applied after, per request).
	wanEvidenceCache wanEvidenceCache
	// wanBGP is the BGP4-MIB sessions source for the WAN rule's eBGP evidence
	// (tracker 436 (b)); nil = a ~30 s cache of collectors.FetchBGPSessions.
	wanBGP      func(context.Context) (map[string]collectors.BGPSessions, error)
	wanBGPCache wanBGPCache
	// wanMarks is the operator's per-interface WAN marks (tenantKV). nil: none.
	wanMarks *wanMarkStore
	// wanNeighbors is the directly-connected-neighbour source (LLDP/CDP/BGP-LS
	// topology links) for deriving each WAN interface's measurement target. Defaults
	// to collectors.FetchTopologyLinks; a DI seam so target derivation is testable.
	wanNeighbors func(context.Context) ([]collectors.LLDPNeighbor, error)
	// topoLinks is the ADJACENCY EVIDENCE source for every other read on the
	// topology path — the canvas, /api/topology/links, the persistent reconciler,
	// the assistant's topology context and the device-role index. Defaults to
	// collectors.FetchTopologyLinks.
	//
	// It is a seam because the interesting case is the read FAILING: an empty
	// adjacency set is indistinguishable from "nothing is next to anything", and
	// tracker 290 is the whole read path having presented the first as the second.
	// A test has to be able to break the channel to prove each surface says so.
	topoLinks func(context.Context) ([]collectors.LLDPNeighbor, error)
	// vmRangeRaw is an optional test seam for the WAN sparkline range query
	// (query → device+ifName → value series). nil in prod = real VM query_range.
	vmRangeRaw     func(ctx context.Context, query string, start, end, step int64) (map[string][]float64, error)
	reports        *reportScheduler
	reportPipeline *reportPipeline // async PG-backed pipeline (nil on file backend)
	incidents      incidentsRepo   // incident system of record (nil on file backend)
	incMetrics     *incidentMetrics
	// Sealed Fields (#129): nil unless FEATURE_SEALED_FIELDS + key custody are
	// both present, which is what makes the reveal endpoint 501 rather than
	// pretending to be available.
	sealProvider sealing.CryptoProvider
	sealMetrics  *sealMetrics
	// F-11 quarantine observability (D6): depth/age sampler over the
	// netops-quarantine-* index + re-attribution outcome counters. nil unless
	// sealing custody is on (no custody ⇒ no quarantine stage exists).
	quarMetrics *quarantine.Metrics
	ticketing   ticketing.Store // RCA auto-ticketing store #78 (in-memory or pg); worker+sweeper start in main() under FEATURE_RCA_TICKETING
	// ticketing invariant/contract counters (exposed on /metrics): enable attempts
	// rejected by the one-enabled-policy rule, fail-closed holds on a violated
	// invariant, and manual actions redirected off a merged object.
	tktPolicyConflicts    atomic.Int64
	tktPolicyMultiEnabled atomic.Int64
	tktMergedRedirects    atomic.Int64
	tktClose              ticketing.CloseCounters // the close sweep (owner O11)
	// ticketingRunning is set when the ticketing worker starts (FEATURE_RCA_TICKETING):
	// GET /api/incident-policies reports it, so a tenant can see that its policies
	// will not fire, instead of policies that silently never ticket.
	ticketingRunning    atomic.Bool
	seams               *seam.Store                       // canonical seam inventory, #67 build ⑤ (nil on file backend)
	services            *pgServiceStore                   // service catalog #69 §2 P2 (nil on file backend)
	cloudConn           cloudconn.Repo                    // multi-tenant cloud-connector framework (pg or in-memory)
	cloudBroker         *cloudconn.IdentityBroker         // cloud identity broker: scoped short-lived provider tokens + vault secret custody
	workloadIssuer      *workloadIssuer                   // platform OIDC issuer for minted workload assertions (Wave 4 #13); nil = dormant
	cloudIngestInv      *cloudIngestInventory             // per-connector inventory snapshots → per-tenant merged inventory (Wave 1 #2)
	cloudSourceStatus   *cloudSourceStatusStore           // poller-reported permission_denied/misconfigured per source (Wave 2 #4)
	topology            topology.GraphStore               // persistent topology graph #77 (in-memory or pg)
	incidentTimeline    timeintel.TimelineStore           // RCA Time Intelligence manual lifecycle events #84 (in-memory or pg)
	incidentTimeMetrics incidentTimeMetricsStore          // RCA Time Intelligence backfilled phase-metric snapshots #84 (in-memory or pg)
	incidentFP          incidentfp.Store                  // similar-incident fingerprints (tracker 337 N-F4; pg or in-memory)
	rcaResolutions      rcaresolution.Store               // how operators recorded a case was fixed (N-F4 residue; migration 0071 / file fallback)
	deviceBaselines     devbaseline.Store                 // before/after change baselines per device (Iris change assistance; migration 0079 / file fallback)
	flowRollup          atomic.Pointer[flowquery.Roller]  // per-interface flow rollup (tracker 401 (a)); nil until its worker starts
	seasonalRoll        atomic.Pointer[seriesroll.Roller] // hourly metric roll-up behind Iris's seasonal baselines (N-H6 PR 2); nil unless FEATURE_SEASONAL_ROLLUP
	flowSampling        flowsampling.Store                // operator-declared flow sampling per exporter (tracker 401 (c); migration 0078 / file fallback)
	aiFeedback          ai.FeedbackStore                  // Iris AI answer feedback (thumbs up/down), privacy-safe (in-memory or pg)
	// routineRollupMetrics: the routine-syslog roll-up's counters (tracker 410),
	// rendered on /metrics from cached state; nil-safe.
	routineRollupMetrics *routinerollup.Metrics
	// IRIS-MEMORY-BEGIN — IRIS Phase B investigation memory (design §3.5).
	// irisMemory is the tenant-scoped store of CONCLUDED investigations
	// (migration 0040 / file fallback); irisPending holds a conclusion in memory
	// until an operator judges it on /api/ai/feedback. Both always set.
	irisMemory  ai.InvestigationStore
	irisPending *ai.PendingInvestigations
	// IRIS-MEMORY-END
	applications appid.AppStore     // Application Identification registry #81 P0 (in-memory or pg)
	appCatalog   *appCatalogHolder  // Application Identification IP→app resolver #81 P1 (in-memory LPM catalog)
	ngfw         *ngfwAppResolver   // Application Identification NGFW app-id overlay #81 P-NGFW pt2 (OpenSearch-fed)
	fusion       *fusionWorker      // Application Identity Fusion Layer #81 P4 worker (opt-in via FUSION_WORKER_ENABLED)
	appOverrides appCatalogStore    // Application Identification operator-defined overrides #81 P1c (in-memory or pg)
	cloud        cloud.Store        // Cloud App Observability inventory #81 P3A (in-memory; pg over migration 0016 next)
	bizServices  *cloud.BizSvcStore // Business Service mapping + manual overrides #0024 (nil on file backend)
	cloudApp     *cloudAppResolver  // Cloud identity-map → appid bridge #81 P3F+1 (consumes the cloud inventory for app naming)
	// Service Path Graph (frozen contract v1, docs/design/service-path-graph-contract.md):
	// the ordered LAN→SD-WAN→carrier/cloud→application RCA spine. pathGraph is the
	// storage (PG registries + CH observation/hop streams, or in-memory on the file
	// backend); pathFacts and corrPath are the DI seams for the §3 fact base and the
	// correlation→path linkage (nil = the real inventories / ClickHouse).
	pathGraph       pathgraph.Store
	pathFacts       pathFactSource
	corrPath        corrPathRef
	remotePaths     *remotePathStore                     // remote-vantage traceroute pushes (POST /api/probe/paths)
	probePaths      *probercontrol.ResultVerifier        // tracker 475: verifies the prober's signed path sets (nil reads none)
	demRunVerifier  *probercontrol.ResultVerifier        // tracker 475: verifies the prober's signed DEM run batches (nil reads none)
	integrations    *integration.Store                   // integration-platform persistence (nil on file backend)
	providers       *integration.Registry                // inbound provider translators (registry)
	nms             *nmsRuntime                          // NMS vendor-controller framework #95 (nil unless FEATURE_NMS_INTEGRATIONS)
	wireless        wireless.Store                       // wireless canonical inventory #128 (always set: mem on file backend, PG on postgres)
	intMetrics      *integrationMetrics                  // integration-platform Prometheus counters
	vault           *vault.Vault                         // secret-custody envelope (dormant unless SEAL_PROVIDER set)
	tlsSrv          *tlsServer                           // opt-in HTTPS/mTLS listener config (nil = plaintext)
	tlsPeerProber   *tlsprobe.Prober                     // SEC-019.1 served-cert expiry watcher (nil = plaintext baseline)
	corrReconcile   corrReconcileStats                   // tracker 328: corr_current reconciler gauges/counters
	sdwanOverlay    atomic.Pointer[sdwanOverlaySnapshot] // tracker 349: last inferred SD-WAN overlay (reconcile cycle)
	flowDatasets    *flownames.DatasetWatch              // tracker 387 PR 13d: do ip_asn / geoip_country load
	ifaceNames      *flownames.Exporter                  // tracker 387 PR 13b: netops.iface_names export + the Logs flow names
	ifBridge        *ifbridge.Store                      // tracker 387 PR 13a: the interface bridge's NMS rows (if_bridge.go)
	ifBridgeMetrics *ifbridge.Metrics                    // tracker 387 PR 13a: netops_nms_iface_bridge_*
	invFacts        *invfacts.Store                      // tracker 387 PR 13a: NMS model/site/role votes for the registry
	// siteCollect publishes netops_device_site_info (device → tenant → site) so
	// SiteCollectionLost can name a site whose every polled device went quiet,
	// and answers that alert's owner (tracker 368, internal/sitecollect).
	siteCollect *sitecollect.Publisher
	// devIdentityMetrics: netops_tenant_registry_* — the controller-derived
	// registry rows of tracker 371 and the export ticks held back.
	devIdentityMetrics *devidentity.Metrics
	// gnmiTargets is the last gnmic target list published from the inventory
	// (tracker 526, internal/gnmitargets): netops_gnmi_targets_* and the ids
	// the gNMI collector checks.
	gnmiTargets *gnmitargets.Published
	// enrichIfAddr is the registry export's read of the merged interface map
	// (device → address → ifName); nil = fetchIfAddrMap. A seam for tests.
	enrichIfAddr   func(ctx context.Context) (map[string]map[string]string, error)
	nmsResolver    *nms.InventoryResolver      // controller device key → inventory id (nil when NMS is off)
	routineCtl     *logroutine.ControllerAddrs // Logs: the caller's SD-WAN controller node addresses (nil when NMS is off)
	secMetrics     *secobs.Metrics             // SEC-020.1 security-observability families (nil only if the profile itself was invalid, which aborts boot)
	transportInv   *secobs.Inventory           // SEC-001 declared-transport ledger (nil = inventory failed to load; logged at boot)
	exportPolicy   *exportPolicyStore          // runtime-tunable log-export limits
	exportLimiter  *ratelimit.Limiter          // per-tenant export rate limit
	copilotLimiter *ratelimit.Limiter          // per-principal copilot rate limit (SR-021)
	aiToolBudget   *ai.DailyBudget             // per-tenant daily token budget for the agent loop (P2, LLM04)
	aiBreaker      *aiprovider.Breaker         // per-(tenant, provider) model circuit breaker (Iris latency 2026-11-10)
	aiProvCalls    *aiprovider.Metrics         // netops_ai_provider_call_seconds + breaker gauges
	copilotCfg     *copilotConfigStore
	aiTenantCfg    *aiTenantConfigStore   // per-tenant AI entitlement + BYO provider key (P4a)
	displayPrefs   *tenantDisplayStore    // per-tenant display prefs (Wave 4 #11: time display)
	verifyCfg      *verifyConfigStore     // spec #8: per-tenant active-verification opt-in + SSH credential
	verifyRuns     *verifyRunStore        // spec #8: latest verification run per case (bounded)
	verifyLimiter  *ratelimit.Limiter     // spec #8: manual-verify per-tenant rate limit
	governance     *tenantGovernanceStore // per-tenant governance settings (Wave 4 #11: required tags, RCA window, precedence)
	cloudSLOs      *cloudSLOStore         // per-tenant SLO definitions (Wave 5 #14 slice 2)
	cloudMonitors  *cloudMonitorStore     // per-tenant cloud monitors (Wave 5 #14 slice 3)
	rcaPromotions  *rcaPromotionStore     // manual RCA-document promotions, tenant-keyed (#113 point 3)
	rcaActionItems *rcaActionItemStore    // postmortem action-item register, tenant-keyed (postmortem Phase 1 §3/§7)
	// Operator verdict feedback on RCA cases (Project 2 P7) — the
	// false-positive-rate instrument. PG (migration 0036, tenant_iso FORCE-RLS)
	// under the Postgres backend, tenant-keyed file store otherwise.
	rcaFeedback        rcafeedback.Store
	rcaFeedbackMetrics *rcafeedback.Metrics
	// Security (CTEM) read API + its control-plane state (Project 3 P3-API).
	// The findings themselves live in OpenSearch (netops-secfindings-<seg>-*,
	// SECURITY_FINDINGS_STORE_DECISION 2026-08-28); only rule enablement is
	// relational — PG (migration 0037, tenant_iso FORCE-RLS) under the Postgres
	// backend, tenant-keyed file store otherwise. (The saved-views register left
	// with the Saved Views page on 2026-12-02.)
	secAPI         *secapi.API
	secStore       secapi.Store
	secFindMetrics *secapi.Metrics
	// Security Overview (internal/secoverview): a read-side aggregate over the
	// security read APIs above, read in-process under the caller's own request.
	secOverview *secoverview.API
	// SEC-FRAMEWORKS-BEGIN
	// Which compliance frameworks a tenant has opted into (owner, 2026-09-03:
	// compliance is analyzed per customer requirement, not run for everybody).
	// PG under the Postgres backend (migration 0042, tenant_iso FORCE-RLS),
	// tenant-keyed file store otherwise.
	secFrameworks secapi.FrameworkStore
	// SEC-FRAMEWORKS-END
	// Parser coverage (programme A6, parsercov/): platform-admin engine parser
	// stats + the caller's own unrecognized log shapes. Handlers live in the
	// subpackage; only the wiring is here (§2, the secapi precedent).
	parserCov        *parsercov.API
	parserCovMetrics *parsercov.Metrics
	// DEBUG-ROUTES-BEGIN
	// Pipeline debugger (docs/design/PIPELINE_DEBUGGER_2026-09-04.md). The
	// handlers live in internal/pipedebug over injected seams; only the wiring
	// is here (§2, the secapi precedent), and it is deletable as a unit —
	// removing the five DEBUG-ROUTES marker blocks in this file (import, this
	// struct hunk, the newServer wiring, the four mux registrations and the
	// debugDeps builder), the three in logs.go / correlation/main.py, and the
	// internal/pipedebug package removes the whole feature and nothing else.
	debugAPI *pipedebug.API
	// debugRing is the bounded, per-marker in-memory log buffer that serves a
	// trace's `api` stage WITHOUT reading the applogs index — a debugger must
	// not depend on the pipeline it is debugging.
	debugRing *pipedebug.Ring
	// debugAPILevel owns this process's runtime log level with the auto-revert
	// armed HERE, so a module never stays at debug because a caller died.
	debugAPILevel *pipedebug.LevelSwitch
	// debugParseFilter is the runtime PARSER decision-trace switch
	// (internal/parsetrace). It is the collectors' process-wide default, joined
	// to the debug ring at boot: a record carrying a cx_debug marker is traced
	// unconditionally, and an operator arms it by needle for a REAL record.
	debugParseFilter *parsetrace.Filter
	// DEBUG-ROUTES-END
	// SECURITY-LANE-BEGIN — P3-EMIT removable module; see internal/seclane's
	// package doc, "REMOVAL RULE". nil unless FEATURE_SECURITY_LANE=true.
	securityLane *seclane.Lane
	// SECURITY-LANE-END
	// CONFIG-BACKUP-BEGIN — P3-CFG removable module (internal/configstore +
	// internal/configdrift). All nil unless FEATURE_CONFIG_BACKUP=true.
	configBackup *configstore.Manager   // capture runtime + scheduler
	configAPI    *configstore.API       // /api/devices/{id}/config/* subtree
	configDrift  *configdrift.Evaluator // sync badge + ConfigDrift bus signal
	// configLogins holds the backup login (read-only SSH account) per tenant plus
	// the platform default, set from the product; configLoginAPI serves it at
	// /api/config/backup-login. Both nil while FEATURE_CONFIG_BACKUP is off.
	configLogins   *configstore.LoginStore
	configLoginAPI *configstore.LoginAPI
	// configSync runs the read-only sync check (is the running config the
	// golden one?) on its own cadence, independent of the backup schedule (owner
	// 2026-12-02); configSyncSettingsAPI serves the cadence at
	// /api/config/sync-settings. Both nil while FEATURE_CONFIG_BACKUP is off;
	// the scheduler itself obeys the live FEATURE_CONFIG_SYNC switch.
	configSync            *configdrift.Syncer
	configSyncSettingsAPI *configdrift.SettingsAPI
	// configVersionHooks are told (tenant, device) after every capture that
	// stored a NEW configuration version — the fan-out seam a consumer that
	// re-reads the configuration subscribes to (the advisory exposure checker).
	// Appended to at start-up only, before any capture runs.
	configVersionHooks []func(tenant, deviceID string)
	// CONFIG-BACKUP-END
	// PACKET-CAPTURE-BEGIN — removable module (internal/pcap). Both nil unless
	// FEATURE_PACKET_CAPTURE=true. A PCAP is customer payload, so this module is
	// dormant by default and answers 404 when off (see internal/pcap's doc.go).
	packetCapture *pcap.Manager // bounded on-device capture runtime
	pcapAPI       *pcap.API     // /api/devices/{id}/pcap* subtree
	// PACKET-CAPTURE-END
	// BMP-BEGIN — the BGP Monitoring Protocol receiver (internal/bmp,
	// frontend-wave item 10). nil unless FEATURE_BMP=true: with the flag off
	// no TCP port is bound, no worker starts, and all three routes answer 404.
	// A router PUSHES its RIB-In to us; we configure nothing on any device.
	bmpAPI *bmp.API
	// BMP-END
	// VMALERT-WEBHOOK-BEGIN — the DELIVERY layer for the vmalert evaluator
	// (internal/alertwebhook). vmalert ran with -notifier.blackhole: rules
	// fired and nothing was ever delivered to a human (a 3h correlation outage
	// on 2026-09-02 went unnoticed with 13 alerts standing firing). This is the
	// Alertmanager-v2 receiver its notifier POSTs to, fanning alerts into the
	// existing notify.Dispatcher channels.
	//
	// vmalertWebhook is nil unless VMALERT_WEBHOOK_TOKEN is set — fail-closed:
	// an unauthenticated alert fan-out is never served, and the route is not
	// registered at all. vmalertWebhookMetrics is built UNCONDITIONALLY so
	// /metrics always carries netops_alert_webhook_enabled: "nothing was
	// delivered because nothing fired" and "nothing was delivered because the
	// receiver was never wired" must be distinguishable.
	vmalertWebhook        http.HandlerFunc
	vmalertWebhookMetrics *alertwebhook.Metrics
	// platformAlerts is the platform self-health route's configuration
	// (internal/platformalert, owner decision 2026-11-11: GUI, not env) and
	// platformAlertRouter resolves it per push for the receiver above.
	// platformAlertIgnoredEnv lists retired env names found set at boot.
	platformAlerts          *platformalert.Store
	platformAlertRouter     *platformalert.Router
	platformAlertIgnoredEnv []string
	// VMALERT-WEBHOOK-END
	// egress is the ONE outbound-network layer (internal/egress, 2026-12-03):
	// the Outbound network proxy + inspection CAs every outbound client rides;
	// egressStore is its platform-global record (Platform → Configuration →
	// Outbound network), applied live to egress on every change.
	egress      *egress.Manager
	egressStore *egress.Store
	// corsAllow is the cross-origin allowlist (internal/corsallow, tracker
	// 439): the platform admin's saved list, seeded by CORS_ALLOWED_ORIGINS,
	// read LIVE by withCORS and the WebSocket origin check.
	corsAllow *corsallow.Allowlist
	// igpAPI serves the read-only OSPF/IS-IS monitoring subtree
	// /api/protocols/{ospf|isis}/{adjacencies,summary,health} (internal/igpmon).
	// It is always on — it collects nothing and reads only telemetry the
	// platform already has. A nil value (construction refused an incomplete
	// Deps) answers 404 on every route rather than reading unscoped.
	igpAPI       *igpmon.API
	rcaRevisions *rcaRevisionStore     // report revision register, tenant-keyed (postmortem Phase 1 immutability)
	rcaClock     func() time.Time      // DI seam for the RCA generation clock (nil = wall clock) — deterministic re-render tests inject it
	portStore    portintel.Store       // Port Intelligence physical-layer store (#94)
	netboxCfg    *netboxConfigStore    // NetBox source-of-truth discovery config
	discoveryCfg *discoveryConfigStore // SNMP subnet-discovery scan config (platform-owner)
	// discoveryScopes are the tenant-owned discovery scans (internal/discoveryscope):
	// the scanner reads its snapshot every poll, /api/discovery/scopes writes it.
	discoveryScopes *discoveryscope.Registry
	netboxSync      *netboxSyncer // reconciles discovered devices INTO NetBox (write-through)
	vulns           *vuln.Feed    // #13: advisory feed for /api/vulns (lazy, mtime hot-reload)
	// SECURITY-LANE-BEGIN — vendor advisory sync + per-tenant match register
	// (buildAdvisoryExposure). All nil when construction failed (logged); the
	// routes then answer 503.
	advSync     *advsync.Syncer
	advSyncAPI  *advsync.API
	advCorpus   *advmatch.CorpusAssessor
	advMatch    *advmatch.Evaluator
	advMatchAPI *advmatch.API
	advMatchDB  advmatch.Store
	// advExposure answers the feature-presence question (PSIRT A4): curated
	// predicates over the latest config backup + allowlisted read-only show
	// commands. nil when it could not be built (rows stay "not checked").
	advExposure *exposure.Checker
	// SECURITY-LANE-END
	// oidc holds the live SSO provider. It is swapped atomically when an operator
	// saves config from the admin UI (oidc_config.go), and is read on the hot
	// auth path (withAuth RS256) and in the SSO handlers via oidcProvider().
	oidc    atomic.Pointer[oidcProvider]
	ssoTxns *ssoTxnStore // server-side single-use login transactions (state → nonce + PKCE verifier)
	// wsTickets: one-time, scope-bound WebSocket tickets. A browser cannot set
	// an Authorization header on a WebSocket, and putting the session JWT in the
	// URL wrote a reusable privileged credential into the nginx access log.
	wsTickets *wsticket.Store
	// sshGW: the transport-agnostic device SSH core (internal/devicessh) —
	// admission caps, dial, host-key policy, bounds, audit and metrics shared by
	// the WebSocket console and its HTTPS-streaming fallback.
	sshGW       *devicessh.Gateway
	oidcCfg     *oidcConfigStore
	ssoIdPCfg   *ssoidp.Store    // desired-state SSO identity providers (internal/ssoidp)
	kc          *keycloak.Client // admin client for the bundled Keycloak broker (env-derived)
	ldap        *ldapConfigStore
	tacacs      *tacacsConfigStore
	tokenPolicy *tokenPolicyStore
	// features is the platform-admin Features page registry (tracker 348).
	// Loaded before any reader of its flags runs. restart carries a
	// "restart to apply" request to Run.
	features  *featureflags.Registry
	restart   *featureflags.RestartGate
	secPolicy *policy.SecurityStore // #24 security-policy engine Source (catalog + per-scope overrides)
	// ITSM connectors (ServiceNow + Jira) are PER-TENANT and owned by itsmCfg
	// (itsm_config.go), which builds + hot-swaps them on save. Resolve a tenant's
	// connector via serviceNowFor()/jiraFor(); the incident-projection worker keys
	// on the incident's TenantID so a tenant's incidents only reach its own
	// ticketing. nil = not configured for that tenant.
	itsmCfg *itsmConfigStore
	hub     *Hub
	// timeIntelInvalidRows counts pick rows that failed validation (ultra #3).
	// They are PERMANENTLY unprocessable — the watermark advances past them so
	// they can never wedge the pass, and this series is the only trace they leave.
	timeIntelInvalidRows atomic.Int64
	// timeIntelRescanFailures / timeIntelRescanSkips (ultra #5): a failed
	// phase-1 re-scan no longer blocks the mark-advancing forward phase — it is
	// counted here, and a ClickHouse-refused re-scan additionally moves the
	// re-scan floor forward (a bounded skip past a deterministically failing
	// region — progress over completeness, loudly).
	timeIntelRescanFailures atomic.Int64
	timeIntelRescanSkips    atomic.Int64
	// timeIntelPassMu serializes backfill passes (ultra #6): the ticker pass and
	// the POST /time-metrics manual pass must never interleave. TryLock, never
	// Lock — a pass that finds another in flight yields instead of queueing.
	timeIntelPassMu sync.Mutex
	// timeIntelCursorMu guards the watermark WRITE path and its generation:
	// a ?reset bumps timeIntelCursorGen under this mutex, and every in-pass
	// cursor save re-checks its own generation under the same mutex — so a save
	// from a pass that predates the reset is discarded, never clobbering it.
	timeIntelCursorMu  sync.Mutex
	timeIntelCursorGen int64
	// timeIntelRescanFloor is the ultra-#5 bounded-skip floor (guarded by
	// timeIntelPassMu — only pass code touches it). Zero = no active skip.
	timeIntelRescanFloor time.Time
	// workers is the shutdown drain group (see workerGroup below). It hangs off
	// the server so ANY subsystem that starts a goroutine from a *server method
	// can register it in one line — `s.workers.start("name", func(){…})` instead
	// of a bare `go func(){…}()` — and shutdown will then WAIT for it instead of
	// abandoning it mid-write. Never nil for a server built by newServer().
	workers *workerGroup

	// aiEntitlementPolicy overrides the shipped tier → AI entitlement mapping
	// (N-A7, ai_tenant_config.go). nil in production: the embedded default applies.
	aiEntitlementPolicy *aientitlement.Policy
}

// serviceNowFor / jiraFor resolve a tenant's live ITSM connector (nil when
// unconfigured, or before the config store is built). serviceNow()/jiraConn()
// are the global ("" tenant) shorthands used by the platform status endpoints.
func (s *server) serviceNowFor(tenant string) *notify.ServiceNow {
	if s.itsmCfg == nil {
		return nil
	}
	return s.itsmCfg.ServiceNowFor(tenant)
}

func (s *server) jiraFor(tenant string) *notify.Jira {
	if s.itsmCfg == nil {
		return nil
	}
	return s.itsmCfg.JiraFor(tenant)
}

func newServer() *server {
	// Fail closed if no JWT_SECRET is configured (SR-017) — the dev fallback is
	// public and also keys report/export links. Dev runs opt in via
	// ALLOW_DEV_SECRETS=true.
	if err := ensureSigningSecret(); err != nil {
		log.Fatalf("auth: %v", err)
	}

	// PRODUCTION SECURITY VALIDATOR (Security v1). Evaluates the deployment's
	// security controls and, in the production profile, REFUSES TO START on any
	// fatal finding. Lower profiles report the same findings without blocking,
	// so an operator sees what production would refuse before they get there.
	// There is deliberately no global bypass — the profile IS the escape hatch.
	if err := runSecurityValidator(); err != nil {
		log.Fatal(err)
	}

	// Select where the identity/saved stores persist (file by default; Postgres
	// when STORE_BACKEND=postgres). Must run before any store is constructed.
	// Iris tool contracts (tracker 337 N-A8): every tool's timeout, rate,
	// risk tier and output bounds are a static table; an invalid table is a
	// build defect, so the api refuses to start rather than run tools unbounded.
	if err := ai.CheckToolContracts(); err != nil {
		log.Fatalf("iris tool contracts: %v", err)
	}
	if err := initStoreBackend(); err != nil {
		log.Fatalf("store backend: %v", err)
	}
	// One-time file→Postgres cutover for the collections whose Postgres target
	// is a DOMAIN table (dem targets, iris memory, config versions/drift, the
	// security control plane, the BGP watchlist, metering, …). The blob-shaped
	// collections are imported inside NewPGStore; these cannot be, because
	// internal/platformdb must not import the packages that import it — so the
	// composition root injects them. A failure ABORTS THE BOOT: a half-imported
	// control plane that comes up looks exactly like a complete one.
	if err := importDomainCollections(); err != nil {
		log.Fatalf("store backend: %v", err)
	}

	// Recover settings orphaned by the F-63 key rename (relative -> /data/...).
	// On the Postgres backend the old relative keys worked, so repointing the
	// code stranded live per-tenant config. Copies legacy -> current where the
	// current key is empty; no-op on a fresh install. See kv_legacy_migrate.go.
	if recovered := migrateLegacyKVKeys(); len(recovered) > 0 {
		logInfo("store", "recovered settings written under pre-2026-07-21 store keys",
			map[string]any{"keys": recovered, "count": len(recovered)})
	}

	// Features page (tracker 348): saved feature switches are applied to the
	// environment HERE — after the store is selected, before any collector,
	// worker or module reads them — so what starts is what was saved.
	features := featureflags.New(featureflags.PlatformSpecs(), featureflags.OSEnv{},
		featureflags.KVStore{Key: "/data/feature_flags.json", LoadFn: platformdb.Load, SaveFn: platformdb.Save})
	if err := features.Load(); err != nil {
		logError("features", "saved feature settings could not be read — install values are in force and risky features are OFF until they load", errf(err))
	}

	// Secret-custody Vault (#17). Dormant (plaintext passthrough) unless
	// SEAL_PROVIDER is set; fail closed if a configured provider can't unseal the
	// root KEK — never silently fall back to storing secrets in the clear.
	vaultStore, vaultWarn := vaultDeps()
	vault, err := vault.New(context.Background(), vaultStore, vaultWarn)
	if err != nil {
		log.Fatalf("secret custody: %v", err)
	}

	// Sealed Fields (#129): reversible masking. Dormant unless
	// FEATURE_SEALED_FIELDS=true; fail closed when it is on but key custody is
	// not, rather than accepting seal rules that would not encrypt.
	sealProvider, err := sealedfields.Init(vault, vaultWarn)
	if err != nil {
		log.Fatalf("sealed fields: %v", err)
	}

	// Hardened TLS for outbound calls to internal backends (#18 phase 3). Fail
	// closed: a configured-but-unloadable trust bundle aborts boot.
	if err := initBackendTransport(); err != nil {
		log.Fatalf("backend TLS: %v", err)
	}
	// Tracker 367 layer 1: file-backed, origin-scoped backend credentials
	// (VICTORIA_AUTH_* / OPENSEARCH_AUTH_*). Fail closed on a half or
	// ambiguous configuration; a not-yet-loadable file only refuses the
	// requests that need it (see initBackendCredentials).
	if err := initBackendCredentials(); err != nil {
		log.Fatalf("backend credentials: %v", err)
	}
	// The collectors' mesh egress (ClickHouse inserts, VictoriaMetrics pushes
	// and queries, the Vector ingest lanes) rides the same hardened client.
	// The factory defers to the transport at call time, so the post-CA
	// re-initialization below is picked up without re-wiring.
	collectors.SetMeshHTTPClient(backendHTTPClient)

	d := discovery.NewDiscoveryAggregator()
	// Operator-created devices persist here and are seeded into the cache before
	// any source polls or the API serves a request. Without this, POST
	// /api/devices returned 201 for a device that existed only until the process
	// exited (see device_persist.go).
	devStore := newDeviceStore(devicesPath())
	d.SetStore(devStore)
	d.Register(discovery.NewStaticSource(os.Getenv("STATIC_DEVICES_PATH")))
	// SNMP subnet discovery: registered always with a LIVE config getter
	// (console-set store, env bootstrap fallback) so operators can scope and
	// enable it at runtime without a restart. Poll is a no-op while disabled.
	discoveryCfg := newDiscoveryConfigStore(envOr("DISCOVERY_CONFIG_FILE", "/data/discovery_config.json"), vault)
	// SNMP credential store is created below; capture a pointer the subnet
	// sweep and the target builder resolve profiles against (set after init).
	var snmpCredsRef *snmpcred.Store
	// Tenant-owned discovery scopes: loaded before the scanner's first poll so
	// a customer's scan is a channel from boot (a load failure leaves them off
	// and is retried — see newDiscoveryScopeRegistry).
	discoveryScopes := newDiscoveryScopeRegistry()
	snmpScan := newSNMPSourceFromStore(discoveryCfg, discoveryScopes, func() *snmpcred.Store { return snmpCredsRef }, d.Devices)
	// Tracker 366: the scanner's memory of what it has found survives a
	// restart, so a device that is down at boot is still inventory (same id,
	// same tenant row, same topology node). Restored here — before
	// discovery.Start ingests it through the normal admission path and before
	// the tenant-enrichment and topology exports start. A read failure leaves
	// the source "not ready" with writes refused (Restore).
	if err := restoreSNMPScanMemory(snmpScan); err != nil {
		logError("discovery", "SNMP scan memory not restored — devices that are down stay out of the inventory until they answer, and the enrichment exports keep their previous files until a sweep completes",
			map[string]any{"error": err.Error()})
	}
	d.Register(snmpScan)
	// NetBox source-of-truth: registered always with a LIVE config getter (UI-set
	// store, env fallback). Poll is a no-op while unconfigured/disabled, so it
	// honors runtime changes from Automation → Source of Truth without a restart.
	netboxCfg := newNetboxConfigStore(envOr("NETBOX_CONFIG_FILE", "/data/netbox_config.json"), vault)
	d.Register(discovery.NewNetboxSource(netboxCfg.effective, func(msg string, fields map[string]any) { logWarn("discovery", msg, fields) }))

	// Learned credential overrides (credential sentinel): when a device's bound
	// profile stops answering, the sentinel adopts a stored profile that does;
	// the target builder honors that resolution so polling self-heals.
	var credOverridesRef *credOverrideStore

	// Feed collectors the live device inventory so they poll real targets,
	// resolving each device's SNMP credential profile to its v2c community.
	pool := collectors.NewPool(func() []collectors.Target {
		devs := d.Devices()
		out := make([]collectors.Target, 0, len(devs))
		for _, dev := range devs {
			if dev.Address == "" {
				continue
			}
			if !collectedDirectly(dev) {
				continue
			}
			// MONITORING-BEGIN — collect only from MONITORED devices: every
			// addressable inventory device, up to the licence ceiling in
			// first-seen order (owner decision 2026-10-03). A device past the
			// ceiling stays in the inventory, marked over the licence limit,
			// and is not polled.
			//
			// The flag is stamped by the device registry (internal/discovery),
			// which owns the one definition — nothing here re-derives it.
			if !dev.Monitored {
				continue
			}
			// MONITORING-END
			// SNMP credentials come only from UI-configured credential profiles
			// — resolved by snmpcred.TargetFor (internal/snmpcred/target.go), which
			// honours the sentinel's learned override whether or not a
			// credential_ref is bound. No profile → the poller's global
			// SNMP_COMMUNITY fallback.
			out = append(out, snmpcred.TargetFor(dev, snmpCredsRef, credOverridesRef))
		}
		return out
	})
	// ENABLE_SNMP_COLLECTION drives both SNMP version collectors; the v2c/v3
	// split is by per-device credential profile, not a separate toggle.
	snmpOn := os.Getenv("ENABLE_SNMP_COLLECTION") == "true"
	// Tracker 371 R2: the trap receiver's RECEIVE-ONLY identity targets for
	// controller-only devices — one per profile the device's owner may use
	// (owner-strict). Installed on the receiver only, never on the pool's
	// TargetFunc, so nothing polls them.
	pool.SetTrapReceiveOnlyTargets(func() []collectors.Target {
		return snmpcred.ReceiveOnlyTargets(d.Devices(), snmpCredsRef, func(dev models.Device) bool {
			return dev.Source == devmon.SourceController
		})
	})
	pool.Enable("snmpv2c", snmpOn)
	pool.Enable("snmpv3", snmpOn)
	pool.Enable("gnmi", os.Getenv("ENABLE_GNMI_COLLECTION") == "true")
	// Tracker 526: the gnmic target list is published from the inventory by the
	// enrichment export (publishGNMITargets); the gNMI collector checks each
	// published target is actually streaming.
	gnmiTargets := &gnmitargets.Published{}
	pool.SetGNMIExpectedTargets(gnmiTargets.IDs)
	pool.Enable("netconf", os.Getenv("ENABLE_NETCONF_COLLECTION") == "true")
	pool.Enable("tunnels", os.Getenv("ENABLE_TUNNEL_DISCOVERY") == "true")
	// SD-WAN overlay facts over SNMP (tracker 349): probes each device for the
	// Viptela / Cisco SD-WAN BFD + TLOC tables with its stored credential and
	// walks only the edges that answer. Read-only, UDP/161.
	pool.Enable("sdwan_overlay", os.Getenv("ENABLE_SDWAN_OVERLAY") == "true")
	// Routing instances (VRF / VPN / routing-instance / VPRN) and their member
	// interfaces over SNMP, from whichever vendor or standard MIB the device
	// answers (collectors/vrf_instances.go). Read-only, UDP/161.
	pool.Enable("vrf_instances", os.Getenv("ENABLE_VRF_COLLECTION") == "true")
	// BGP sessions inside those instances (collectors/bgp_vrf_peers.go) — the
	// same switch: one feature, "VRFs and routing instances".
	pool.Enable("bgp_vrf_peers", os.Getenv("ENABLE_VRF_COLLECTION") == "true")
	pool.Enable("snmpmetrics", os.Getenv("ENABLE_SNMP_METRICS") == "true")
	// Ubiquiti UniFi controller connector (device health via the controller API,
	// not device SNMP). Opt-in; needs UNIFI_URL + creds.
	pool.Enable("unifi", os.Getenv("FEATURE_UNIFI") == "true")
	// LLDP neighbour discovery (real Layer-1 topology links via SNMP LLDP-MIB) —
	// opt-in; without it the Device Topology keeps the labelled tier-inference
	// fallback. Reuses the per-device SNMP creds; UDP/161, no raw socket.
	pool.Enable("lldp", os.Getenv("ENABLE_LLDP_DISCOVERY") == "true")
	// CDP neighbour discovery (Cisco-native L2 topology) — merges with LLDP at the
	// API. Opt-in; reuses SNMP creds, UDP/161.
	pool.Enable("cdp", os.Getenv("ENABLE_CDP_DISCOVERY") == "true")
	// BGP-LS topology discovery — receive-only BGP speaker that peers with a
	// route-reflector/export speaker (BGPLS_PEERS) and ingests the IGP (IS-IS/OSPF)
	// link-state database via the Link-State AFI. Merges with LLDP/CDP at the API
	// as source_protocol=bgp_ls. Opt-in; needs a peer configured to
	// `distribute link-state`. TCP/179, no raw socket, no new dependency.
	pool.Enable("bgpls", os.Getenv("ENABLE_BGPLS_DISCOVERY") == "true")
	// SNMP trap receiver (UDP/162) — passive listener that decodes v1/v2c/v3
	// traps and forwards them onto the log bus (→ netops-snmptrap-*). Off by
	// default; opt in with FEATURE_SNMP_TRAPS=true (see deployment compose).
	pool.Enable("snmptrap", os.Getenv("FEATURE_SNMP_TRAPS") == "true")
	// Active path measurement. The STAMP sender (FEATURE_ACTIVE_PROBE) and path
	// discovery (FEATURE_TRACEROUTE) run in the PROBER only (ADR 0001: privileged
	// measurement isolated), switched from the Features page and delivered by
	// internal/probercontrol (Paths redesign P2, 2026-11-20). The api never runs
	// them: the page writes a saved switch into this process's environment, and
	// reading it here would start a second, unprivileged vantage in the api.
	pool.Enable("stamp-sender", false)
	pool.Enable("traceroute", false)
	// The reflector answers probes aimed at this host — opt-in, dormant by default.
	pool.Enable("stamp-reflector", os.Getenv("FEATURE_STAMP_REFLECTOR") == "true")
	// Service-level synthetic checks (HTTP/ICMP/TCP) — opt-in; probes the
	// SYNTHETIC_*_TARGETS lists. HTTP/TCP need no privileges; ICMP falls back
	// to raw only where CAP_NET_RAW exists (prober sidecar).
	pool.Enable("synthetics", os.Getenv("FEATURE_SYNTHETICS") == "true")
	// Digital Experience checks (S17) — the catalogue-driven ICMP/TCP/DNS/HTTP
	// runner. Targets arrive as the api-published work queue, so this collector
	// is inert (0 targets, honestly reported) until an operator declares one.
	pool.Enable("dem", envBool(dem.EnvFeatureFlag))
	// WAN circuit SLA — SD-WAN/BFD-style source-bound echo (ICMP, TCP-SYN
	// fallback) between WAN-interface endpoints. Targets are the circuits the
	// projector publishes to Redis. Opt-in; ICMP raw needs CAP_NET_RAW.
	pool.Enable("wan-echo", os.Getenv("FEATURE_WAN_ECHO") == "true")

	// The shared outbound-network layer goes in FIRST, before any outbound
	// client is constructed (the notifier below, the ticketing adapters, the
	// cloud exchangers): it starts on the installation settings and the saved
	// record is applied live once the store is readable (buildEgressStore).
	egressMgr := buildEgressManager()

	notifier := notify.NewDispatcher()
	// F-22: delivery failures used to be a bare log.Printf and nothing else.
	// Route them into the structured app log so a lost page is searchable next
	// to the alert that produced it (§10).
	notifier.SetLogger(func(level, msg string, fields map[string]any) {
		applog.Log(level, "notify", msg, fields)
	})
	// Slack, PagerDuty, Teams and SNS are now UI-configurable via the
	// notifyConfigStore (created after srv exists), which seeds from
	// FEATURE_SLACK_NOTIFICATIONS/SLACK_WEBHOOK_URL,
	// FEATURE_PAGERDUTY_NOTIFICATIONS/PAGERDUTY_KEY,
	// FEATURE_TEAMS_NOTIFICATIONS/TEAMS_WEBHOOK_URL and
	// FEATURE_SNS_NOTIFICATIONS/AWS_*+SNS_* on first run and is then editable
	// live from the admin UI — mirroring the ITSM connectors. See
	// notify_config.go. They are intentionally NOT registered from env here: a
	// second, env-only registration would shadow the stored channel config and
	// silently keep paging a webhook the operator had already removed in the UI.
	if os.Getenv("FEATURE_EMAIL_NOTIFICATIONS") == "true" {
		notifier.Register(
			notify.NewEmail(os.Getenv("SMTP_HOST"), os.Getenv("SMTP_FROM")).
				WithAuth(os.Getenv("SMTP_USER"), os.Getenv("SMTP_PASS")).
				WithRecipients(os.Getenv("SMTP_TO")).
				WithTLSOnConnect(os.Getenv("SMTP_TLS_ON_CONNECT") == "true"),
		)
	}
	if os.Getenv("FEATURE_TWILIO_NOTIFICATIONS") == "true" {
		notifier.Register(notify.NewTwilio(
			os.Getenv("TWILIO_ACCOUNT_SID"),
			os.Getenv("TWILIO_AUTH_TOKEN"),
			os.Getenv("TWILIO_FROM_NUMBER"),
			os.Getenv("TWILIO_TO_NUMBERS"),
		))
	}
	// ITSM connectors (ServiceNow + Jira) are built from the itsmConfigStore, which
	// seeds from the legacy FEATURE_*_NOTIFICATIONS + SERVICENOW_*/JIRA_* env on
	// first run and is then editable live from the admin UI. The store is created
	// after srv exists (it swaps connectors into srv + the notifier). See
	// itsm_config.go. Both connectors can run at once; either feeds alert
	// auto-ticketing (the notifier) and the incident-projection worker.

	// SEC-010: rule evaluation reaches VictoriaMetrics through the hardened
	// backend client (mesh-CA verify + URL-userinfo credentials). Lazy — the
	// transport is rebuilt after the internal CA bootstrap, and clientFn picks
	// that up on the next evaluation.
	alerts.SetHTTPClientFunc(func() *http.Client { return backendHTTPClient(8 * time.Second) })
	engine := alerts.NewEngine(os.Getenv("RULES_FILE"), notifier)
	userRules := newUserRulesStore(envOr("USER_RULES_FILE", "/data/user_rules.json"))

	// identityAuditSink is the §2.6 legacy-bind reporter. The store is built
	// FROM it and the server is built from the store, so the real reporter is
	// bound once `srv` exists (see the bind below); until then it is inert, and
	// no door can be reached before then.
	identitySink := &identityAuditSink{}
	// The LDAP/TACACS+ config stores are built HERE, before the user store, because
	// the DETERMINISTIC identity backfill below needs the issuer namespaces from the
	// very configuration the doors sign people in with (owner Decision 2,
	// 2026-09-13). They are handed to srv further down — the same objects, because
	// building a second overlay would be a second answer to "which directory is
	// this".
	ldapCfgStore := newLDAPConfigStore(envOr("LDAP_CONFIG_FILE", "/data/ldap_config.json"), vault)
	tacacsCfgStore := newTACACSConfigStore(envOr("TACACS_CONFIG_FILE", "/data/tacacs_config.json"), vault)
	users, err := newUsersStore(envOr("USERS_FILE", "/data/users.json"), identitySink)
	if err != nil {
		log.Fatalf("user store: %v", err)
	}
	if err := users.SeedAdmin(
		envOr("ADMIN_USERNAME", "admin"),
		os.Getenv("ADMIN_INITIAL_PASSWORD"),
	); err != nil {
		log.Printf("seed admin (non-fatal): %v", err)
	}
	// Owner Decision 2 (2026-09-13), tracker 300: the identity migration is
	// DETERMINISTIC and happens HERE — one pass, at boot, before anything serves
	// traffic. Every account whose provenance can be established offline (local,
	// ldap, tacacs) gets its canonical identity now; what genuinely cannot (an
	// oidc/saml broker `sub`) is recorded in an explicit `unresolved` state with a
	// reason, and a derivation that would collide becomes `ambiguous` and waits for
	// a human. The lazy bind is no longer the migration.
	//
	// FATAL on failure, and idempotent, so a retry is always safe: a migration that
	// half-ran must be visible at boot rather than discovered at a sign-in.
	identityBackfill, err := runIdentityBackfillAtBoot(users, identityBackfillPlan(ldapCfgStore, tacacsCfgStore))
	if err != nil {
		log.Fatalf("user store: %v", err)
	}
	// Tracker 300 §3 "Enforce": every LOCAL account holds its identity and no
	// account holds two — checked after the store's expand + backfill and after
	// SeedAdmin, and FATAL. A store that fails this can resolve a federated
	// assertion into the wrong record, which is the whole class of defect this
	// work closes; it refuses rather than repairing, so the estate is left
	// exactly as found for the operator to inspect.
	if err := verifyIdentityInvariantsAtBoot(users); err != nil {
		log.Fatalf("user store: %v", err)
	}
	// Break-glass admin recovery: when ADMIN_RESET_PASSWORD is set, force the
	// bootstrap admin's password on boot (SeedAdmin only ever seeds a *new* admin,
	// so a rotated/forgotten password otherwise locks everyone out). Unset it
	// again after recovering. Logged loudly on purpose.
	if pw := os.Getenv("ADMIN_RESET_PASSWORD"); pw != "" {
		adminUser := envOr("ADMIN_USERNAME", "admin")
		// Tracker 300: the store is keyed by the opaque principal id, so the
		// LOGIN NAME has to be resolved first. A fresh install's admin carries a
		// `u_…` id that is nothing like its username, and the old
		// ResetPassword(username) call would simply have missed it — a
		// break-glass path that silently does nothing is worse than one that
		// fails loudly. More than one tenant holding the name is refused rather
		// than guessed: an operator must say WHICH admin.
		switch matches, ok := users.LookupLocalAny(adminUser); {
		case !ok || len(matches) == 0:
			log.Printf("admin password reset (non-fatal): no local account named %q", adminUser)
		case len(matches) > 1:
			log.Printf("admin password reset (non-fatal): %d tenants hold a local account named %q — refusing to guess which one to reset", len(matches), adminUser)
		default:
			if err := users.ResetPassword(matches[0].ID, pw); err != nil {
				log.Printf("admin password reset (non-fatal): %v", err)
			} else {
				log.Printf("SECURITY: reset password for admin %q via ADMIN_RESET_PASSWORD — unset this env now", adminUser)
			}
		}
	}

	roles, err := newRoleStore(envOr("ROLES_FILE", "/data/roles.json"))
	if err != nil {
		log.Fatalf("role store: %v", err)
	}
	tenants, err := newTenantStore(envOr("TENANTS_FILE", "/data/tenants.json"))
	if err != nil {
		log.Fatalf("tenant store: %v", err)
	}
	orgs, err := newOrgStore(envOr("ORGS_FILE", "/data/orgs.json"))
	if err != nil {
		log.Fatalf("org store: %v", err)
	}
	bindings, err := newBindingStore(envOr("BINDINGS_FILE", "/data/role_bindings.json"))
	if err != nil {
		log.Fatalf("binding store: %v", err)
	}
	securitySettings, err := newSecuritySettingsStore(envOr("SECURITY_SETTINGS_FILE", "/data/security_settings.json"))
	if err != nil {
		log.Fatalf("security settings store: %v", err)
	}
	sessionKV, sessionErrf := sessionDeps()
	sessions, err := session.NewStore(envOr("SESSIONS_FILE", "/data/sessions.json"), sessionKV, sessionErrf)
	if err != nil {
		log.Fatalf("session store: %v", err)
	}
	keyLimit := apikey.DefaultRateLimit
	if v := os.Getenv("APIKEY_RATE_LIMIT_PER_MIN"); v != "" {
		if n, perr := parseIntStrict(v); perr == nil && n >= 0 {
			keyLimit = n
		}
	}
	apiKeys, err := apikey.NewStore(envOr("APIKEYS_FILE", "/data/apikeys.json"), keyLimit, TenantGlobal, platformKV{})
	if err != nil {
		log.Fatalf("api key store: %v", err)
	}
	refresh, err := session.NewRefreshStore(envOr("REFRESH_FILE", "/data/refresh_tokens.json"), refreshTokenTTL(), sessionKV)
	if err != nil {
		log.Fatalf("refresh store: %v", err)
	}
	snmpCreds, err := snmpcred.NewStore(envOr("SNMP_CREDS_FILE", "/data/snmp_credentials.json"), vault, platformKV{})
	if err != nil {
		log.Fatalf("snmp cred store: %v", err)
	}
	snmpCredsRef = snmpCreds // make profiles resolvable by the target builder
	// One-time move of a discovery community saved by an older build into an
	// SNMP profile (owner decision 2026-10-04: credentials live in ONE place).
	// Not fatal: on failure the community stays on disk and is retried next boot.
	if err := discoveryCfg.migrateLegacyCommunity(snmpCreds); err != nil {
		logError("discovery", "discovery community migration failed — subnet discovery has no credential until it succeeds or an SNMP profile is added", errf(err))
	}
	// Every configured community, masked by value on every log read path with
	// the CALLER's set (internal/credscrub): ConfD names an SNMP session by its
	// community, in a slot that holds a person on every other session.
	// Refreshed on every credential write and every minute (the
	// credscrub-refresh worker).
	credScrub := credscrub.New(snmpCommunityValues(snmpCreds, discoveryCfg))
	if err := credScrub.Refresh(context.Background()); err != nil {
		logError("credscrub", "configured SNMP communities could not be read; log reads mask none until the next refresh", errf(err))
	}
	// LLM06 last line: every provider payload, from a request or a background
	// job, is masked with every tenant's communities on its way out (union: the
	// pass returns nothing to any caller). Read at call time, so it follows
	// refreshes.
	ai.SetDefaultEgressScrub(func(body []byte) []byte { return credScrub.Union().MaskJSON(body) })
	// D1 at rest (tracker 387 (a)): the same values, as keyed fingerprints the
	// Vector aggregator matches ConfD's session lines against before storage.
	credFP := newCommunityFingerprintPublisher(credScrub, os.Getenv)
	credOverrides, err := newCredOverrideStore(envOr("CRED_OVERRIDES_FILE", "/data/credential_overrides.json"))
	if err != nil {
		log.Fatalf("credential overrides store: %v", err)
	}
	credOverridesRef = credOverrides

	saved, err := newSavedStore(envOr("SAVED_FILE", "/data/saved.json"))
	if err != nil {
		log.Fatalf("saved store: %v", err)
	}

	audit, err := newAuditStore(envOr("AUDIT_FILE", "/data/audit.json"))
	if err != nil {
		log.Fatalf("audit store: %v", err)
	}
	// Item 121: mirror allowed mutations onto the corr_signals spine so the
	// event feed's "what changed" includes operator/API actions. No-op without
	// ClickHouse; the trail above stays the durable record either way.
	audit = newAuditSignalBridge(audit)

	// Tracker 534: the UI profile library's own persistence. SNMP_PROFILES_FILE
	// is the collector's read-only overlay (collectors/profiles.go, a different
	// format); this store used to read AND rewrite that same variable, so an
	// operator who set it for the overlay had it overwritten in the library's
	// format on the next api start. One variable, one reader.
	snmpProfiles, err := newSNMPProfileStore(envOr("SNMP_PROFILE_LIBRARY_FILE", "/data/snmp_profiles.json"))
	if err != nil {
		log.Fatalf("snmp profile store: %v", err)
	}

	deviceLocations, err := newDeviceLocationStore(envOr("DEVICE_LOCATIONS_FILE", "/data/device_locations.json"))
	if err != nil {
		log.Fatalf("device locations store: %v", err)
	}
	sites, err := newSitesStore(envOr("SITES_FILE", "/data/sites.json"))
	if err != nil {
		log.Fatalf("sites store: %v", err)
	}
	deviceSites, err := newDeviceSiteStore(envOr("DEVICE_SITES_FILE", "/data/device_sites.json"))
	if err != nil {
		log.Fatalf("device sites store: %v", err)
	}
	// IRIS-NLQUERY-BEGIN — a catalog that fails to load disables the NL routes
	// LOUDLY (503 + an error log) instead of aborting boot: every other Iris
	// path works without it.
	nlqCat, nlqCatErr := catalog.Load()
	if nlqCatErr != nil {
		logError("iris.nlquery", "semantic catalog failed to load — NL query routes are disabled", errf(nlqCatErr))
		nlqCat = nil
	}
	aliasKV, err := newTenantKV[entityalias.Alias](envOr("IRIS_ALIASES_FILE", "/data/iris_aliases.json"),
		func(a entityalias.Alias) string { return a.TenantID },
		func(a entityalias.Alias) string { return a.Key() })
	if err != nil {
		log.Fatalf("iris alias store: %v", err)
	}
	// Typed names waiting for a second administrator (owner O12). Its own
	// default-closed per-tenant collection: Iris never reads it.
	aliasPendingKV, err := newTenantKV[entityalias.Alias](envOr("IRIS_ALIASES_PENDING_FILE", "/data/iris_aliases_pending.json"),
		func(a entityalias.Alias) string { return a.TenantID },
		func(a entityalias.Alias) string { return a.Key() })
	if err != nil {
		log.Fatalf("iris pending alias store: %v", err)
	}
	// IRIS-NLQUERY-END
	// MONITORING-BEGIN — the FIRST-SEEN LEDGER (owner decision 2026-10-03).
	// Every addressable inventory device is monitored up to the licence
	// ceiling, admitted in first-seen order; the ledger is what keeps that
	// order across a restart, so it is attached BEFORE any source polls.
	firstSeen, err := newDeviceFirstSeenStore(envOr("DEVICE_FIRST_SEEN_FILE", "/data/device_first_seen.json"))
	if err != nil {
		log.Fatalf("device first-seen ledger: %v", err)
	}
	d.SetFirstSeenStore(firstSeen)
	// The per-device on/off switch is gone; the decisions an older build
	// persisted are ignored and removed (retireDeviceMonitoringDecisions).
	retireDeviceMonitoringDecisions(envOr("DEVICE_MONITORING_FILE", "/data/device_monitoring.json"))
	// MONITORING-END
	wanPolicy, err := newWanPolicyStore(envOr("WAN_POLICY_FILE", "/data/wan_policy.json"))
	if err != nil {
		log.Fatalf("wan policy store: %v", err)
	}
	wanMarks, err := newWanMarkStore(envOr("WAN_MARKS_FILE", "/data/wan_marks.json"))
	if err != nil {
		log.Fatalf("wan mark store: %v", err)
	}
	contactPoints, err := newContactPointStore(envOr("CONTACT_POINTS_FILE", "/data/contact_points.json"))
	if err != nil {
		log.Fatalf("contact point store: %v", err)
	}
	systemNet, err := newSystemNetStore(envOr("SYSTEM_NETWORK_FILE", "/data/system_network.json"))
	if err != nil {
		log.Fatalf("system network store: %v", err)
	}
	backupCfg, err := dataprotect.NewFileConfigStore(envOr("SYSTEM_BACKUP_FILE", "/data/system_backup.json"))
	if err != nil {
		log.Fatalf("backup config store: %v", err)
	}

	srv := &server{
		egress:             egressMgr,
		features:           features,
		restart:            featureflags.NewRestartGate(5 * time.Minute),
		startedAt:          time.Now().UTC(),
		workers:            &workerGroup{},
		ifaceNames:         flownames.NewExporter(),
		ifBridge:           ifbridge.NewStore(),
		ifBridgeMetrics:    ifbridge.NewMetrics(),
		invFacts:           invfacts.NewStore(),
		devIdentityMetrics: devidentity.NewMetrics(),
		gnmiTargets:        gnmiTargets,
		probePaths:         newProbePathVerifier(features),
		demRunVerifier:     newDEMRunVerifier(features),
		flowDatasets:       flownames.NewDatasetWatch(),
		discovery:          d,
		devStore:           devStore,
		snmpScan:           snmpScan,
		collectors:         pool,
		alerts:             engine,
		userRules:          userRules,
		notifier:           notifier,
		selfHeal:           newSelfHealer(notifier),
		users:              users,
		roles:              roles,
		tenants:            tenants,
		orgs:               orgs,
		bindings:           bindings,
		securitySettings:   securitySettings,
		loginThrottle:      loginguard.NewThrottle(func(msg string, fields map[string]any) { logWarn("auth", msg, fields) }),
		sessions:           sessions,
		apiKeys:            apiKeys,
		refresh:            refresh,
		snmpCreds:          snmpCreds,
		credScrub:          credScrub,
		credFP:             credFP,
		credOverrides:      credOverrides,
		// MONITORING-BEGIN — the credential sentinel probes devices over SNMP to
		// learn which profile answers, so it must see only MONITORED devices:
		// probing one past the licence limit is collection the licence does
		// not cover.
		credSentinel: newCredSentinel(credOverrides, snmpCreds, monitoredOnly(d.Devices)),
		// MONITORING-END
		sshHosts:        newSSHHostStore(envOr("SSH_KNOWN_HOSTS_FILE", "/data/ssh_known_hosts.json")),
		snmpProfiles:    snmpProfiles,
		saved:           saved,
		audit:           audit,
		contactPoints:   contactPoints,
		deviceLocations: deviceLocations,
		sites:           sites,
		nlqCatalog:      nlqCat,
		nlqAliases:      &entityalias.Store{C: aliasKV, Pending: aliasPendingKV, Cat: nlqCat},
		nlqConvos:       newIrisConvoStore(),
		nlqQueryLog:     newIrisQueryLogStore(),
		evalConsent:     newEvalConsentStore(),
		// Counters for query capture (N-C8) — rendered on /metrics.
		nlqQueryLogMetrics: irisquerylog.NewMetrics(),
		// The AI decision ledger (N-A6) + its counters, rendered on /metrics.
		aiDecisions:          newAIDecisionStore(),
		aiDecisionMetrics:    aidecision.NewMetrics(),
		aiToolGateway:        ai.NewToolGateway(),
		mcpLimiter:           irismcp.NewLimiter(nil),
		aiProbe:              newAIProbeExec(),
		aiPlanCache:          ai.NewPlannerCache(aiPlanCacheSize, aiPlanCacheTTL),
		aiGlossaryCache:      irisglossary.NewCache(aiGlossaryCacheSize, aiGlossaryTTL),
		irisStreamMetrics:    &irisstream.Metrics{},
		orgContext:           newOrgContextStore(),
		orgContextMetrics:    &orgcontext.Metrics{},
		tenantRunbookMetrics: &tenantrunbook.Metrics{},
		tenantRunbookSets:    &tenantrunbook.OverlayCache{},
		tenantRunbookRecheck: &runbookRecheck{},
		irisLearning:         newIrisLearningStore(),
		irisTriggers:         newIrisTriggerStore(),
		irisTriggerJobs:      make(chan irisTriggerJob, irisTriggerQueue),
		srcAuthority:         newSrcAuthorityStore(),
		srcAuthorityMetrics:  &srcauthority.Metrics{},
		irisAliasCache:       newIrisAliasCache(),
		irisContextCache:     newIrisContextCache(),
		nlqExamples:          modelc.EmbeddedExamples(),
		aiHypotheses:         irishypo.NewMemStore(),
		aiInvestigations:     irisinvest.NewMemStore(),

		deviceSites: deviceSites,
		wanPolicy:   wanPolicy,
		wanMarks:    wanMarks,
		systemNet:   systemNet,
		hub:         NewHub(),
		// #13 Vulnerability Management: operator-prepared advisory feed
		// (scripts/vuln-feed-prepare.py → data/vuln/, mounted ro at /data/vuln).
		vulns: vuln.NewFeed(envOr("VULN_FEED_PATH", "/data/vuln/advisories.csv"),
			func(msg string, fields map[string]any) { logWarn("vulns", msg, fields) },
			func(msg string, fields map[string]any) { logInfo("vulns", msg, fields) }),
	}
	// The WebSocket broadcast cache key must carry the operator-visibility
	// restriction, not just the tenant scope: break-glass is per operator, so two
	// platform owners are not interchangeable. Wired here, after srv exists,
	// because resolving the restriction needs the tenant store and the bindings.
	srv.hub.SetScopeSalt(srv.broadcastRestrictionSalt)
	// Tracker 300 §2.6: bind the legacy-bind reporter now that srv (and its audit
	// sink) exists. Until this line the sink is inert — which is correct, because
	// no door is reachable before the listener starts.
	identitySink.bind(srv.onIdentityLegacyBind)
	// The boot backfill ran before srv existed (it has to: the enforce gate is
	// upstream of the server), so its census is published onto the gauges now.
	srv.setIdentityCensus(identityBackfill.Census)
	// DATA-PROTECTION-BEGIN — the Data Protection domain (internal/dataprotect).
	// Built here, after srv exists, because every seam it takes is a method on
	// *server (the platform-admin gate, the audit sink, the OpenSearch caller).
	srv.dataProtect = dataprotect.New(srv.dataProtectDeps(backupCfg))
	// DATA-PROTECTION-END
	// STORAGE-MEASUREMENT-BEGIN — built here for the same reason: every seam it
	// takes (the OpenSearch caller, the ClickHouse worker lane, the VM query, the
	// admin gate) is a method on *server, and every env switch it reads is
	// resolved ONCE below and travels in Deps as a value.
	srv.storageMeter = storagemeter.New(srv.storageMeterDeps())
	// STORAGE-MEASUREMENT-END
	// AI-SCORECARD-BEGIN — built unconditionally: the counters cost nothing when
	// Iris is idle, and an absent series would read as "never measured" to the
	// alerts that watch it. The sample rides the cross-tenant ClickHouse worker
	// lane and reads aggregate counts only.
	srv.aiScore = aiscore.NewMetrics(aiScorePrice())
	srv.aiScoreSampler = aiscore.NewSampler(srv.aiScore, aiscore.Deps{
		Query: func(ctx context.Context, sql string) ([]map[string]any, error) {
			return chWorkerQueryTuned(ctx, chWorkerRead{SQL: sql, Tag: "worker:ai-scorecard"})
		},
		Log: aiScoreLog,
	})
	// AI-SCORECARD-END
	// LICENCE-BEGIN — built here, after srv exists, because the gate, the audit
	// sink and the usage counters are all methods on *server.
	//
	// Construction NEVER fails and never touches the disk: a missing licence is
	// the supported Community state, and an unreadable one must not be able to
	// stop the api. The first State() call loads and, if the file is corrupt,
	// reports Community plus a loud reason.
	srv.licenceStore = licence.NewFileStore(envOr("LICENCE_FILE", licence.DefaultPath), licence.FileStoreOptions{})
	srv.entitlements = licence.NewService(srv.licenceStore)
	// The durable "since when are you over" register (owner decision,
	// 2026-09-05: "record overage_since and let the order form decide"). It
	// lives beside the licence, fails soft — a register that cannot be written
	// costs the start time and nothing else — and encodes no window, no
	// countdown and no consequence, because those are order-form terms.
	srv.entitlements.SetOverageTracker(licence.NewOverageTracker(
		licence.OveragePathFor(srv.licenceStore.Path()),
		func(msg string, err error) {
			if err != nil {
				logWarn("licence", msg, errf(err))
				return
			}
			logWarn("licence", msg, nil)
		}))
	srv.licenceAPI = licence.New(srv.licenceDeps())
	// The MONITORED-DEVICE ceiling. Injected rather than read by the aggregator,
	// so internal/discovery keeps knowing nothing about licensing: it is told
	// how many devices may be collected from and admits them in first-seen
	// order (owner decision 2026-10-03). Nothing is ever refused — a device
	// past the ceiling is in the inventory, marked over the licence limit.
	srv.discovery.SetMonitorLimit(srv.monitorCollectionLimit)
	srv.logLicenceState()
	// LICENCE-END
	// METERING-BEGIN — usage metering (tracker 258). Built here, after srv
	// exists, because every seam it takes is a method on *server: the sampler
	// reads the monitored set, the tenant register and the watchlist; the read
	// gate is the licence page's gate.
	//
	// Construction NEVER fails and never touches the disk. The Postgres backend
	// is used when it is active (migration 0046, FORCE-RLS), the file backend
	// otherwise — the same selection the DEM catalogue and the security control
	// plane make.
	srv.meteringStore = newMeteringStore()
	srv.meteringKey = metering.NewReportKey(
		metering.ReportKeyPathFor(srv.licenceStore.Path()),
		func(msg string, err error) {
			if err != nil {
				logWarn("metering", msg, errf(err))
				return
			}
			logWarn("metering", msg, nil)
		})
	srv.meteringRecorder = metering.NewRecorder(srv.meteringStore, srv.meteringSample,
		func(msg string, err error) {
			if err != nil {
				logWarn("metering", msg, errf(err))
				return
			}
			logWarn("metering", msg, nil)
		})
	srv.meteringAPI = metering.New(srv.meteringDeps())
	// METERING-END
	// MONITORING-BEGIN — the monitoring status route. Built here, after srv
	// exists, because its seams are methods on *server (the permission gate,
	// the device-visibility rule) and the collector pool — the same reason the
	// licence and data-protection modules are built here.
	srv.devmonAPI = devmon.New(srv.devmonDeps())
	// MONITORING-END
	// ITSM config store — seeds from env on first run, then admin-UI editable;
	// builds + swaps the ServiceNow/Jira connectors into srv + the notifier.
	srv.itsmCfg = newITSMConfigStore(vault, envOr("ITSM_CONFIG_FILE", "/data/itsm_config.json"))
	// Tenant watch-alert delivery (tracker 359) reads each tenant's RCA lanes
	// from the store just built and sends through the notifier's pool.
	srv.tenantWatch = newTenantWatchRouter(srv)
	// RCA auto-ticketing store (#78): RLS-scoped pg repo, else in-memory. Always
	// non-nil; the outbox worker + policy sweeper start in main() only under
	// FEATURE_RCA_TICKETING (ticketing is opt-in and never blocks correlation).
	srv.ticketing = newTicketingStore()
	// Incident system (Postgres only) + its alert-ingestion hook.
	srv.incidents = newIncidentStore()
	// seam.Seam inventory (#67 build ⑤): the correlation engine's grounding targets.
	// Postgres only, like incidents; the bootstrap loop starts in main().
	srv.seams = newSeamStore()
	srv.services = newServiceStore()
	// Cloud Connector framework: tenant-safe connector store (pg or in-memory) +
	// the Identity Broker (scoped short-lived provider tokens; the ONLY component
	// that decrypts connector secrets, via the existing envelope Vault).
	srv.cloudConn = newCloudConnStore()
	srv.cloudBroker = cloudconn.NewIdentityBroker(srv.cloudConn, vault, func(event, tenant, connectorID, provider, decision, detail string) {
		if srv.audit != nil {
			srv.audit.Record(AuditEvent{
				Actor: "broker", Tenant: tenant, Method: event, Path: "/cloudconn/broker/" + connectorID,
				Status: 200, Decision: decision,
				Detail: map[string]any{"event": event, "connector": connectorID, "provider": provider, "info": detail},
			})
		}
	})
	// Platform workload OIDC issuer (Wave 4 #13): minted federated assertions
	// when CLOUD_WORKLOAD_ISSUER_URL is set; dormant (env-token fallback) otherwise.
	srv.bootstrapWorkloadIssuer(vault, os.Getenv("CLOUD_WORKLOAD_ISSUER_URL"))
	srv.cloudIngestInv = newCloudIngestInventory()          // per-tenant ingestion (Wave 1 #2)
	srv.cloudSourceStatus = newCloudSourceStatusStore()     // poller-reported source errors (Wave 2 #4)
	srv.topology = newTopologyStore()                       // persistent topology graph (#77); reconciler starts in main()
	srv.incidentTimeline = newIncidentTimelineStore()       // RCA Time Intelligence manual lifecycle events (#84)
	srv.incidentTimeMetrics = newIncidentTimeMetricsStore() // RCA Time Intelligence backfilled snapshots (#84); ticker starts in main()
	srv.incidentFP = newIncidentFingerprintStore()          // similar-incident fingerprints (N-F4), written through on demand
	srv.rcaResolutions = newRcaResolutionStore()            // recorded fixes, read by similar-incident recall (N-F4 residue)
	srv.deviceBaselines = newDeviceBaselineStore()          // before/after change baselines (Iris change assistance)
	srv.flowSampling = newFlowSamplingStore()               // declared sampling per exporter (tracker 401 (c))
	srv.aiFeedback = newAIFeedbackStore()                   // Iris AI feedback loop (privacy-safe ratings)
	// IRIS-MEMORY-BEGIN
	srv.irisMemory = newIrisInvestigationStore()    // Iris investigation memory (migration 0040 / file fallback)
	srv.irisPending = ai.NewPendingInvestigations() // concluded-but-unjudged buffer (in memory, bounded, never persisted)
	// IRIS-MEMORY-END
	srv.irisActions = srv.newIrisActions(newIrisActionStore()) // Iris approval-gated writes (N-I4); nil without Postgres
	srv.applications = newApplicationStore()                   // Application Identification registry (#81 P0)
	srv.appCatalog = newAppCatalogHolder()                     // Application Identification IP→app resolver (#81 P1)
	srv.ngfw = newNgfwAppResolver()                            // Application Identification NGFW app-id overlay (#81 P-NGFW pt2)
	srv.appOverrides = newAppCatalogStore()                    // Application Identification operator-defined overrides (#81 P1c)
	srv.cloud = newCloudStore()                                // Cloud App Observability inventory (#81 P3A)
	srv.bizServices = newBusinessServiceStore()                // Business Service mapping + manual overrides (migration 0024)
	srv.cloudApp = newCloudAppResolver(srv.cloud)              // Cloud identity-map → appid bridge (#81 P3F+1)
	srv.pathGraph = newPathGraphStore()                        // Service Path Graph storage (contract v1); ingester starts in main()
	srv.remotePaths = newRemotePathStore()                     // remote-vantage path pushes (the LAN vantage's transport)
	if n, errs := srv.appCatalog.Reload(); srv.appCatalog.FeedsDir() != "" {
		log.Printf("appid: loaded %d catalog prefixes from %s (%d feed errors)", n, srv.appCatalog.FeedsDir(), len(errs))
	}
	srv.incMetrics = &incidentMetrics{}
	srv.sealMetrics = &sealMetrics{}
	// SEC-020.1: the security-observability families. The validator re-runs
	// here (pure env/file reads) so the finding counts ride /metrics for the
	// life of the process — a boot log line is not a queryable posture.
	// A missing inventory is loud but non-fatal: the api must still boot on
	// images built before the inventory was baked in.
	if rep, repErr := evaluateSecurityPosture(); repErr == nil {
		inv, invErr := secobs.LoadInventory(transportInventoryPath())
		if invErr != nil {
			logError("security", "transport inventory unavailable — declared-edge metrics and the transport-posture view degrade to probe-only", errf(invErr))
		}
		srv.transportInv = inv
		srv.secMetrics = secobs.NewMetrics(inv, rep.Fatal, rep.Warn, rep.Info, nil)
	}
	// nil unless FEATURE_SEALED_FIELDS + real key custody are BOTH present, which
	// is what makes the reveal endpoint answer 501 instead of pretending.
	srv.sealProvider = sealProvider
	if sealProvider != nil {
		// F-11 D6: the quarantine index only exists on deployments with sealing
		// custody, so the depth/age families follow the same boundary.
		srv.quarMetrics = quarantine.NewMetrics(openSearch, nil)
	}
	// Integration platform (#43): persistence is Postgres-only; the provider
	// registry (inbound translators) is always available.
	if ps, ok := platformdb.ActivePG(); ok {
		srv.integrations = integration.NewStore(ps.DB(), vault)
	}
	srv.providers = integration.DefaultRegistry()
	// Wireless canonical inventory (#128 Phase 1, migration 0030): PG-backed on
	// postgres (FORCE-RLS), in-memory on the file backend (dev/tests). Always
	// set — the read APIs render an empty inventory until a connector runs.
	// MUST init before the NMS runtime, which takes it as its inventory sink.
	if ps, ok := platformdb.ActivePG(); ok {
		srv.wireless = wireless.NewPGStore(ps.DB())
	} else {
		srv.wireless = wireless.NewMemStore()
	}
	// BGP Operations (item 10): the watchlist is DURABLE ON BOTH BACKENDS —
	// Postgres (migration 0035, tenant_iso FORCE-RLS) when it is active, the
	// tenant-keyed JSON register otherwise, exactly as the alert policy store
	// below picks its backend. Never nil: a nil store used to mean the whole
	// alerting evaluator saw no prefixes on every single-box install. A corrupt
	// file still SERVES (empty watchlist) but says so — a watchlist that failed
	// to load must never look like one a tenant never wrote. The fetcher is
	// store-independent and always available.
	if ps, ok := platformdb.ActivePG(); ok {
		srv.bgpWatch = newBGPWatchStore(ps.DB())
	} else {
		fs := bgpwatch.NewWatchFileStore(envOr(bgpwatch.EnvWatchlistFile, "/data/bgp_watchlist.json"))
		if err := fs.LoadErr(); err != nil {
			logError("bgp", "the BGP watchlist file could not be read — the watchlist starts EMPTY and NO watched prefix will be evaluated until it is re-added or the file is repaired",
				map[string]any{"err": err.Error()})
		}
		srv.bgpWatch = fs
	}
	srv.bgpFetch = newBGPFetcherWith(srv.egress)
	// BGP-DEPTH-BEGIN — depth wiring (item 10). The ASPA provider is always
	// present but is the honest no-op unless an operator configured a real one.
	// The live feed runtime is built only under its flag; Stop() is registered
	// with the server's shutdown hooks so pollers never outlive the process.
	srv.bgpASPA = bgpdepth.NewASPAProvider(os.Getenv(bgpdepth.EnvASPAProviderURL), srv.bgpFetch, time.Now)
	if envBool(bgpdepth.EnvFeatureFlag) {
		srv.bgpFeed = bgpdepth.NewRuntime(srv.bgpFetch, bgpdepth.Options{
			Enabled: true,
			// The first poll's window. The producer polls an ARCHIVE that has
			// been measured hours behind real time, so a window shorter than
			// that lag buffers nothing forever; the package clamps a bad value
			// rather than honouring one that would silence the feed.
			Lookback: durationOr(bgpdepth.EnvFeedLookback, bgpdepth.DefaultFeedLookback),
			Log: func(msg string, fields map[string]any) {
				logInfo("bgp-feed", msg, fields)
			},
			// Screen what a poll just appended for bogons immediately; the
			// evaluator's own tick still sweeps the ring, so this is a latency
			// improvement and never the only path (the register dedupes).
			OnUpdates: srv.bgpWatchNoteFeedUpdates,
		})
		logInfo("bgp-feed", "near-live BGP update feed enabled (RIPEstat poller; RIS Live is WebSocket-only and no websocket module is on the §6 allowlist)", map[string]any{
			"ring_size": bgpdepth.RingSize, "max_pollers": bgpdepth.MaxPollers,
			"lookback": srv.bgpFeed.Lookback().String(),
		})
	}
	// BGP-DEPTH-END
	// BGP-WATCH-BEGIN — the watchlist evaluator + its HTTP surface. The policy
	// store and the bogon set are always built (both are cheap and both are
	// useful with the evaluator off); the evaluator itself only under
	// FEATURE_BGP_ALERTS. Construction failure is LOUD, never silently dormant.
	srv.bgpWatchPolicy = newBGPAlertPolicyStore()
	// The origin-baseline register (tracker 281). Built alongside the policy
	// store and for the same reason: it is cheap, and a baseline recorded while
	// alerting is off is a baseline already in place the day it is turned on.
	srv.bgpWatchBaseline = newBGPOriginBaselineStore()
	bgpBogons := bgpwatch.NewBogonSet()
	if eval, err := srv.buildBGPWatch(srv.bgpWatchPolicy, srv.bgpWatchBaseline, bgpBogons); err != nil {
		logError("bgp-watch", "BGP alerting could not be constructed — NO watchlist alert will be raised", errf(err))
	} else {
		srv.bgpWatchEval = eval
	}
	if api, err := srv.buildBGPWatchAPI(srv.bgpWatchPolicy, srv.bgpWatchBaseline, bgpBogons, srv.bgpWatchEval); err != nil {
		logError("bgp-watch", "the BGP alerts/bogons routes could not be wired — they will answer 404", errf(err))
	} else {
		srv.bgpWatchAPI = api
	}
	// BGP-WATCH-END
	// DEM-BEGIN — the experience target catalogue + its HTTP surface. Both are
	// built unconditionally (see the field block); construction failure is LOUD,
	// never silently dormant, because a nil API answers 404 and a 404 on the
	// experience page is indistinguishable from "nothing is wrong".
	srv.demMetrics = dem.NewMetrics()
	srv.demRuns = dem.NewRunStore()
	srv.demTargets = newDEMStore()
	if api, err := srv.buildDEMAPI(srv.demTargets); err != nil {
		logError("dem", "the Digital Experience routes could not be wired — they will answer 404 and no experience score will be served", errf(err))
	} else {
		srv.demAPI = api
	}
	srv.demExperienceMetrics = experience.NewCounters()
	srv.experienceStore = newExperienceStore()
	// The change ledger's producers (Iris N-D2): config captures and audited
	// mutations → srv.experienceStore. Its queue is drained by the
	// "change-ledger" worker started beside the others.
	if cl, err := changeledger.New(changeledger.Deps{
		Sink:      srv.experienceStore,
		Directory: changeLedgerDirectory{users: srv.users},
		LogWarn:   func(m string, f map[string]any) { logWarn("change.ledger", m, f) },
	}); err != nil {
		logError("change.ledger", "the change-ledger producers could not be built — configuration changes and audited mutations will NOT appear in the change feed", errf(err))
	} else {
		srv.changeLedger = cl
	}
	if q, err := newExperienceEventLane(); err != nil {
		logError("dem", "the experience event lane could not be built — POST /api/dem/events and /api/dem/business-events will answer 503 and no first-party RUM or business evidence can be collected", errf(err))
	} else {
		srv.experienceEvents = q
	}
	if api, err := srv.buildExperienceAPI(srv.experienceStore, srv.demTargets); err != nil {
		logError("dem", "the Digital Experience causality routes could not be wired — they will answer 404, and a 404 on the experience screen is indistinguishable from 'nothing is wrong'", errf(err))
	} else {
		srv.experienceAPI = api
	}
	if envBool(dem.EnvFeatureFlag) {
		// Tracker 475: the work queue is signed with the prober-control key and
		// the run batches are verified, so neither direction trusts the store.
		if pr, err := dem.NewProjector(srv.demTargets, demPublisher{ring: probercontrol.KeyringFromEnv(os.Getenv, log.Printf)},
			durationOr(dem.EnvProjectInterval, dem.DefaultProjectInterval), srv.demMetrics,
			func(m string, f map[string]any) { logWarn("dem", m, f) }); err != nil {
			logError("dem", "the experience work-queue projector could not be built — the prober will receive NO targets and measure nothing", errf(err))
		} else {
			srv.demProjector = pr
		}
		if ri, err := dem.NewRunIntake(demRunFetcher{op: srv.demRunVerifier}, srv.demRuns,
			dem.DefaultRunIntakeInterval, srv.demMetrics,
			func(m string, f map[string]any) { logWarn("dem", m, f) }); err != nil {
			logError("dem", "the experience run-record intake could not be built — every check will grade as ungraded and no experience incident will reach a high severity", errf(err))
		} else {
			srv.demRunIntake = ri
		}
	}
	// DEM-END
	// PROTOCOL-DIAG-BEGIN — Routing-protocol diagnostics (Troubleshooting item
	// 7): the catalog + signatures are a pure, always-available library (they
	// never touch a device). The LIVE collect transport is opt-in and
	// default-OFF: unless FEATURE_PROTOCOL_DIAG_COLLECT=true the collector stays
	// nil and the collect endpoint returns an honest 503 rather than fabricating
	// a capture. When the flag is on, buildProtocolDiagCollector wires the
	// read-only SSH command source (protocol_diag_gateway.go) — same ssh client,
	// same pinned host-key TOFU custody and same sealed credentials as config
	// capture and the operator terminal.
	srv.protocolCatalog = protocoldiag.DefaultCatalog()
	srv.protocolAnalyzer = protocoldiag.DefaultAnalyzer()
	// Device logins first: diagnostics, TAC, config backup and packet capture
	// all resolve their SSH login through this store.
	if err := srv.buildDeviceLogins(); err != nil {
		logError("device.login", "device login store could not be built — features that log in to devices will only find a support break-glass login", errf(err))
	}
	if err := srv.buildProtocolDiagCollector(); err != nil {
		// Fail LOUD, not silently dormant: the operator asked for live collect.
		logError("protocol-diag", "live collect transport could not be wired — collect stays 503", errf(err))
	}
	// PROTOCOL-DIAG-END
	// TAC-ROUTES-BEGIN — the escalation pack. A failure here means the EMBEDDED
	// taxonomy/plan data did not load, which the package's own test would have
	// caught; it is logged loudly and leaves every /tac route answering an
	// honest 503 rather than taking the api down.
	if err := srv.buildTACService(); err != nil {
		logError("tac", "TAC escalation catalog could not be built — the escalation routes will answer 503", errf(err))
	}
	// TAC-ROUTES-END
	// NMS vendor-controller framework (#95 P3b): dormant unless
	// FEATURE_NMS_INTEGRATIONS=true. PG-backed on postgres (migration 0020,
	// FORCE-RLS); in-memory store on the file backend (dev).
	if nms.Enabled() {
		if ps, ok := platformdb.ActivePG(); ok {
			srv.nms = newNMSRuntime(nms.NewPGStore(ps.DB(), vault))
		} else {
			// F-76: the catalog + integration list still render on a fresh
			// install, but credential writes are REFUSED rather than held as
			// plaintext in a map that dies with the process.
			srv.nms = newNMSRuntime(nms.NewNonDurableStore())
		}
		srv.nms.SetWirelessStore(srv.wireless) // #128: wireless-inventory sink
		// Cloud-hosted controllers are reached through the Outbound network
		// proxy and its inspection CAs; private addresses go direct.
		srv.nms.SetEgressTransport(srv.egress.RoundTripper(egress.Open("nms-controllers")))
		// One router = one entity: controller device keys join inventory ids.
		srv.nmsResolver = &nms.InventoryResolver{}
		srv.nms.SetDeviceResolver(srv.nmsResolver)
		// The Logs page folds the controller's own sessions away (owner
		// 2026-11-11): its node addresses, tenant-scoped, cached briefly.
		srv.routineCtl = logroutine.NewControllerAddrs(srv.nms.Store(), logroutine.ControllerTTL, nil)
		// Controller interface lists feed the interface bridge (tracker 387 PR 13a).
		srv.nms.SetInterfaceSink(srv.ingestNMSInterfaces)
	}
	// TRACKER 256 — wireless controllers and access points are DEVICES, and one
	// entitlement each when Correlix is collecting from them. Registering them
	// as an ordinary discovery source is the whole mechanism: from here the
	// single monitored-device definition (internal/devmon) decides, the same
	// dedupe collapses a controller SNMP also found into one device, and the
	// same ceiling gate is asked at the transition — no second counter exists.
	//
	// Registered here rather than beside the other sources because it needs the
	// wireless store and the NMS integration list, both built above; still
	// before discovery.Start(), which copies the source set once.
	if srv.wireless != nil {
		srv.discovery.Register(wireless.NewDeviceSource(srv.wireless, srv.wirelessActiveTenants, 0))
	}
	// Controller-sourced inventory (owner 2026-10-19): devices known only
	// through a controller integration become the owning tenant's inventory —
	// the same registration pattern as the wireless source above, so the one
	// monitored-device definition (internal/devmon), the same tenant-partitioned
	// dedupe and the same licence ceiling apply. Registered before
	// discovery.Start, which copies the source set once.
	if srv.nms != nil {
		srv.discovery.Register(nms.NewControllerDeviceSource(srv.nms.Store(), 0))
	}
	srv.intMetrics = &integrationMetrics{}
	srv.vault = vault
	srv.exportPolicy = newExportPolicyStore(envOr("EXPORT_POLICY_FILE", "/data/export_policy.json"))
	srv.exportLimiter = ratelimit.New()
	srv.copilotLimiter = ratelimit.New()
	srv.aiToolBudget = ai.NewDailyBudget()
	srv.aiBreaker = aiprovider.NewBreaker(aiBreakerConfig())
	srv.aiProvCalls = aiprovider.NewMetrics(srv.aiBreaker)
	engine.OnFire = srv.ingestAlertIncident
	// Alert episode grouping + triage (Wave 2 #6): fold fire/resolve transitions
	// into per-tenant episodes; muted/snoozed episodes pause NOTIFICATIONS only.
	srv.alertEpisodes = newAlertEpisodeStore(envOr("ALERT_EPISODES_FILE", "/data/alert_episodes.json"))
	// Maintenance windows (item 121): a covering window pauses notifications for
	// newly-firing alerts and stamps timeintel snapshots as planned maintenance.
	srv.maintWindows = newMaintenanceWindowStore()
	// The security notifier (N1) reads the maintenance windows above and the
	// tenants' lanes; it is built before config backup and the security lane,
	// which feed it.
	srv.buildSecNotify()
	// Per-tenant pipeline processor rules (item 121): structured redact/drop/set
	// shaping compiled into the router's processors.yaml by the config writer.
	srv.processors = newProcessorStore()
	engine.OnTransition = srv.observeAlertTransition
	engine.SuppressNotify = srv.alertNotifySuppressed
	// DURABLE notified set (alerts/notifystate.go). Without it every api
	// restart re-paged every still-firing alert, because the engine's "already
	// notified" record lived only in memory — two deploys inside an hour on
	// 2026-09-03 produced exactly that burst. Tenant derivation is the same
	// device→tenant rule the episode fold uses (§3a): never the alert's labels.
	engine.TenantOf = srv.alertTenant
	// Tracker 368: the device→site membership SiteCollectionLost joins, and the
	// snapshot that alert's owner is checked against.
	srv.siteCollect = sitecollect.New(srv.siteMemberships, nil)
	// Alert summaries name a device by its hostname, never its internal id.
	engine.DeviceNames = srv.alertDeviceNames
	if st, err := alerts.NewNotifyStateStore(envOr("ALERT_NOTIFY_STATE_FILE", "/data/alert_notify_state.json")); err != nil {
		// NOT fatal: the worst case is the pre-existing behaviour (one
		// duplicate notification per still-firing alert). Loud, though — a
		// silently empty store would look identical to a clean boot (§10).
		logError("alerts", "the notified-alert state could not be loaded — still-firing alerts may be re-notified once after this restart", errf(err))
	} else if n := engine.SetNotifyState(st); n > 0 {
		logInfo("alerts", "restored the notified-alert state across the restart", map[string]any{
			"restored": n,
			"note":     "still-firing alerts will NOT be re-notified; anything that cleared while down resolves on the first tick",
		})
	}
	// N-H4: every alias write invalidates the Iris alias cache, from the store
	// itself so no writer can skip it.
	srv.nlqAliases.OnWrite = srv.irisAliasesChanged
	srv.reports = newReportScheduler(srv, envOr("REPORT_RUNS_FILE", "/data/report_runs.json"))
	srv.copilotCfg = newCopilotConfigStore(envOr("COPILOT_CONFIG_FILE", "/data/copilot_config.json"), vault)
	srv.aiTenantCfg = newAITenantConfigStore(aiTenantConfigPath(), vault)
	srv.displayPrefs = newTenantDisplayStore(tenantDisplayPath())
	// Active Verification (RCA spec item 8): per-tenant opt-in config (SSH
	// secrets vault-sealed), bounded run store, per-tenant rate limiter.
	srv.verifyCfg = verify.NewConfigStore(verifyConfigPath(), vault)
	srv.verifyRuns = verify.NewRunStore(envOr("VERIFY_RUNS_FILE", "/data/verify_runs.json"))
	srv.verifyLimiter = ratelimit.New()
	srv.governance = newTenantGovernanceStore(tenantGovernancePath())
	srv.cloudSLOs = newCloudSLOStore(cloudSLOPath())
	srv.cloudMonitors = newCloudMonitorStore(cloudMonitorsPath())
	srv.rcaPromotions = newRcaPromotionStore(rcaPromotionsPath()) // #113 point 3
	srv.rcaActionItems = newRcaActionItemStore(rcaActionItemsPath())
	srv.rcaFeedback = newRcaFeedbackStore()           // Project 2 P7 operator verdicts (migration 0036 / file fallback)
	srv.rcaFeedbackMetrics = rcafeedback.NewMetrics() // netops_rca_feedback_total{verdict}
	srv.secStore = newSecurityControlPlaneStore()     // Project 3 P3-API (migration 0037 / file fallback)
	// SEC-FRAMEWORKS-BEGIN
	srv.secFrameworks = newSecurityFrameworkStore() // per-tenant framework opt-in (migration 0042 / file fallback)
	// SEC-FRAMEWORKS-END
	srv.secFindMetrics = secapi.NewMetrics()           // netops_security_findings_queries_total{op}
	srv.secAPI = secapi.New(srv.securityAPIDeps())     // handlers over injected seams (§5)
	srv.parserCovMetrics = parsercov.NewMetrics()      // netops_parser_coverage_* counters
	srv.parserCov = parsercov.New(srv.parserCovDeps()) // handlers over injected seams (§5)
	// DEBUG-ROUTES-BEGIN
	// The ring is installed as the applog OBSERVER, so any log line carrying a
	// `cx_debug=<ulid>` marker is retained in memory for the trace that owns it.
	// Off-path cost when no trace is running is one map lookup per log line; the
	// ring itself is bounded at pipedebug.RingCapacity lines.
	srv.debugRing = pipedebug.NewRing()
	applog.SetObserver(func(level, component, msg string, fields map[string]any) {
		marker := pipedebug.MarkerIn(msg, fields)
		if marker == "" {
			return
		}
		srv.debugRing.Append(marker, pipedebug.RingLine{
			Level: level, Component: component, Msg: msg, Fields: fields,
		})
	})
	srv.debugAPILevel = pipedebug.NewLevelSwitch(pipedebug.ModuleAPI, func(l pipedebug.Level) error {
		applog.SetLevel(string(l))
		return nil
	})
	// The collectors' parse hook and the debug ring are joined HERE, and only
	// here: internal/parsetrace knows nothing about the debugger's HTTP surface
	// and internal/pipedebug knows nothing about the SNMP decoder, so neither
	// imports the other (§2 — no hidden coupling). A decision line lands in the
	// ring under the record's marker AND in the structured application log, so
	// it survives whether the reader is `correlix-debug` or `docker logs api`.
	srv.debugParseFilter = parsetrace.Default()
	srv.debugParseFilter.SetSink(srv.parseTraceSink)
	srv.debugAPI = pipedebug.New(srv.debugDeps()) // handlers over injected seams (§5)
	// DEBUG-ROUTES-END
	srv.rcaRevisions = newRcaRevisionStore(rcaRevisionsPath())

	srv.portStore = newPortStore() // Port Intelligence #94 P5
	srv.netboxCfg = netboxCfg
	srv.discoveryCfg = discoveryCfg
	srv.discoveryScopes = discoveryScopes
	// Write-through: reconcile discovered devices INTO NetBox (the source of truth),
	// reading the deduped inventory. No-op while NetBox is disabled.
	srv.netboxSync = newNetboxSyncer(netboxCfg.effective, srv.discovery.Devices)
	// UI-configurable email/SMS/push channels (registers live channels into the
	// dispatcher built above). Must come after notifier is set on srv.
	// The SHARED per-push-server budget (notify/pushbudget.go). Built BEFORE the
	// notify config store, because that store's apply() constructs the product
	// ntfy channel and the channel must be born holding the shared bucket — a
	// channel wired without one is a sender the page reserve cannot see.
	// The knobs keep the PLATFORM_ALERTS_PUSH_BUDGET* names; their scope is now
	// the server host, shared across the product and platform routes.
	srv.pushBudgets = notify.NewPushBudgets(
		alertwebhook.ParseCount(os.Getenv(alertwebhook.EnvPushBudget),
			alertwebhook.DefaultPushBudget, alertwebhook.EnvPushBudget, alertWebhookLog),
		alertwebhook.ParseCount(os.Getenv(alertwebhook.EnvPushBudgetPageReserve),
			alertwebhook.DefaultPageReserve, alertwebhook.EnvPushBudgetPageReserve, alertWebhookLog),
		nil)
	srv.notifier.SetPushBudgets(srv.pushBudgets)
	// The platform self-health route's settings (Platform → Platform alerts).
	// Built BEFORE the notify config store so the product ntfy channel's
	// "never the platform route's topic" refusal can consult it, and after
	// the vault so its secrets open under the platform DEK.
	srv.platformAlerts, srv.platformAlertRouter, srv.platformAlertIgnoredEnv = srv.buildPlatformAlertRoute()
	srv.corsAllow = buildCORSAllowlist()
	// After the vault (the proxy password is sealed under the platform DEK).
	srv.egressStore = srv.buildEgressStore()
	srv.notifyCfg = newNotifyConfigStore(envOr("NOTIFY_CONFIG_FILE", "/data/notify_config.json"), srv)
	// VMALERT-WEBHOOK-BEGIN — the vmalert delivery path. Must come after the
	// notifier is on srv (it is the fan-out target).
	srv.vmalertWebhookMetrics = alertwebhook.NewMetrics()
	if token := strings.TrimSpace(os.Getenv(alertwebhook.EnvToken)); token == "" {
		// LOUD, not silent (§10): with no shared secret the receiver stays
		// unregistered, which means vmalert's alerts go nowhere again — the
		// exact condition this module exists to end. Name the variable so the
		// fix is one line away.
		logWarn("alertwebhook", "vmalert alert delivery is DISABLED: "+alertwebhook.EnvToken+" is unset — "+
			"vmalert rules will fire and nothing will be delivered to any notification channel", map[string]any{
			"env":      alertwebhook.EnvToken,
			"endpoint": alertwebhook.AlertsPath,
		})
	} else {
		h, err := alertwebhook.Handler(alertwebhook.Deps{
			Dispatcher: srv.notifier,
			// The destinations an administrator set on Platform → Platform
			// alerts, resolved per push. Each target carries its own bucket:
			// the ntfy one is the SHARED per-server bucket (the 2026-09-03
			// defect: the page reserve must see the product channel's traffic
			// against the same server), the SMS one is the route's SMS cap.
			HostRouter: srv.platformAlertRouter,
			Budgets:    srv.pushBudgets,
			Token:      token,
			Cooldown:   alertwebhook.ParseCooldown(os.Getenv(alertwebhook.EnvCooldown), alertWebhookLog),
			// Noise + rate-limit control (2026-09-03): the warning tier is
			// summarized into one push per window instead of buzzing per alert,
			// and the outbound budget reserves capacity so a chronic warning can
			// never spend the token a page needs. Env is read HERE and the
			// values injected — the package stays env-free.
			WarningDigestInterval: alertwebhook.ParseDigestInterval(os.Getenv(alertwebhook.EnvWarningDigestInterval), alertWebhookLog),
			PushBudget: alertwebhook.ParseCount(os.Getenv(alertwebhook.EnvPushBudget),
				alertwebhook.DefaultPushBudget, alertwebhook.EnvPushBudget, alertWebhookLog),
			PageReserve: alertwebhook.ParseCount(os.Getenv(alertwebhook.EnvPushBudgetPageReserve),
				alertwebhook.DefaultPageReserve, alertwebhook.EnvPushBudgetPageReserve, alertWebhookLog),
			Metrics: srv.vmalertWebhookMetrics,
			Log:     alertWebhookLog,
		})
		if err != nil {
			logError("alertwebhook", "vmalert webhook receiver could not be built — NO vmalert alert will be delivered", errf(err))
		} else {
			srv.vmalertWebhook = h
		}
	}
	// VMALERT-WEBHOOK-END
	// The same two stores the deterministic identity backfill read at boot — not
	// rebuilt, so the issuer namespace the migration wrote is exactly the one this
	// door resolves against.
	srv.ldap = ldapCfgStore
	srv.tacacs = tacacsCfgStore
	srv.tokenPolicy = newTokenPolicyStore(envOr("TOKEN_POLICY_FILE", "/data/token_policy.json"), refresh)
	// Security Policy engine (#24): deterministic System→Tenant→Role→User
	// resolution of NIST-aligned controls. The store (Phase 2) is the engine's
	// persistence Source; the handlers (Phase 3, policy_http.go) expose the
	// catalog, the effective-policy/simulator view, and per-scope editing.
	srv.secPolicy = policy.NewSecurityStore(envOr("SECURITY_POLICY_FILE", "/data/security_policies.json"), platformKV{}, logError)
	// SSO/OIDC: runtime-configurable overlay over the env defaults. The store
	// builds the initial live provider into the atomic pointer and swaps it on
	// every admin save (see oidc_config.go).
	srv.oidcCfg = newOIDCConfigStore(envOr("OIDC_CONFIG_FILE", "/data/oidc_config.json"), srv)
	srv.oidc.Store(oidc.NewProviderFromConfig(srv.oidcCfg.effective(), jwksTTL()))
	srv.ssoTxns = newSSOTxnStore()
	srv.wsTickets = wsticket.NewStore()
	srv.sshGW = newDeviceSSHGateway(srv)
	// GUI-configurable SSO (Keycloak side): the desired-state IdP store plus the
	// admin client that reconciles it into the bundled broker (internal/ssoidp +
	// internal/keycloak; HTTP boundary + apply path in oidc_config.go). Env is
	// read HERE (wiring layer) and injected; the packages stay env-free.
	ssoSeal, ssoOpen := ssoIdPSecretXforms(vault)
	srv.ssoIdPCfg = ssoidp.NewStore(envOr("SSO_IDP_CONFIG_FILE", "/data/sso_idp_config.json"), ssoidp.Deps{
		Seal:               ssoSeal,
		Open:               ssoOpen,
		RoleValid:          func(role string) bool { _, ok := srv.roles.Get(role); return ok },
		AllowPlatformOwner: func() bool { return os.Getenv("FEDERATION_ALLOW_PLATFORM_OWNER") == "true" },
		Errorf:             logError,
	})
	srv.kc = keycloak.New(keycloak.Config{
		BaseURL:       envOr("KEYCLOAK_INTERNAL_URL", "http://keycloak:8080/auth"),
		AdminUser:     os.Getenv("KEYCLOAK_ADMIN"),
		AdminPassword: os.Getenv("KEYCLOAK_ADMIN_PASSWORD"),
		Realm:         envOr("KEYCLOAK_REALM", "correlix"),
	})
	// PBAC Phase A: ensure every existing user has its mirror role_binding so the
	// auditable artifact is complete on boot. Idempotent; behaviour-preserving.
	srv.backfillBindings()
	// The AI add-on (owner 2026-11-12/13): the console-only AI switches need
	// the licence, and an install that was already using a model keeps it on
	// across this upgrade — once. Requirements first, so the seed sees them.
	srv.wireAISwitches(time.Now())
	// Tenant runbooks (N-F2) need the platform's models for their harness
	// fingerprint, so the store is built once the configuration is loaded.
	srv.tenantRunbooks = srv.newTenantRunbookStore()
	// Iris in Slack / Teams (N-I6): built here, answered by the workers started
	// in run; every inbound request is refused until the console switch is on.
	srv.chatops = srv.newChatops()
	return srv
}

// wireAISwitches injects the licence check behind every Requires flag and runs
// the one-shot upgrade seed for the two AI switches.
//
// The seed (owner 2026-11-13: "installs already using a model start ON;
// everyone else OFF") reads the PRE-UPGRADE posture exactly as the old gates
// did: Iris on (FEATURE_AI / FEATURE_COPILOT) and a provider key present (an
// env key, the stored platform key, or any workspace's own key) → models on;
// and FEATURE_AI_TOOLS=true on top → investigations on. It writes once per
// flag and never again (featureflags.Seed), so an operator's later choice is
// never overwritten, and a key added after the upgrade does not flip anything.
// Each seeded value is audited.
func (s *server) wireAISwitches(now time.Time) {
	s.features.SetRequirements(func(name string) (bool, string) {
		err := entitlement.Require(s.entitlements, entitlement.Feature(name))
		if err == nil {
			return true, ""
		}
		return false, err.Error()
	})
	modelsInUse := aientitlement.IrisOn(os.Getenv) && (s.copilotKeyPresent() || s.aiTenantCfg.AnyBYOKey())
	seeds := []struct {
		flag string
		on   bool
	}{
		{aientitlement.SwitchModels, modelsInUse},
		{aientitlement.SwitchInvestigations, modelsInUse && os.Getenv(aientitlement.EnvAITools) == "true"},
	}
	for _, sd := range seeds {
		by := "install default (off until a platform administrator turns it on)"
		if sd.on {
			by = "upgrade (this installation was already using an AI model)"
		}
		seeded, err := s.features.Seed(sd.flag, sd.on, by, now)
		if err != nil {
			logError("features", "the AI switch could not be seeded — it stays off until set on the Features page", map[string]any{"flag": sd.flag, "error": err.Error()})
			continue
		}
		if !seeded {
			continue // already decided, by the page or an earlier seed
		}
		st, _ := s.features.Get(sd.flag) // discard: a known flag — Seed just wrote it
		logInfo("features", "AI switch seeded on upgrade", map[string]any{"flag": sd.flag, "desired": st.Desired, "running": st.Running})
		s.audit.Record(AuditEvent{Actor: "system", Cross: true, Method: "SEED", Path: "/api/platform/features", Status: http.StatusOK, Decision: "allow",
			Detail: map[string]any{"action": "feature_flag_seed", "flag": sd.flag, "to": st.Desired, "reason": by}})
	}
}

// ── goroutine safety + shutdown drain ────────────────────────────────────────

// apiPanicLogger routes a recovered goroutine panic into the structured app log,
// so the bug is as visible as the crash was (§10) — searchable next to every
// other event instead of being a container restart with no explanation.
func apiPanicLogger(name string, recovered any, stack []byte) {
	logError("panic", "goroutine panic recovered", map[string]any{
		"goroutine": name,
		"panic":     fmt.Sprint(recovered),
		"stack":     string(stack),
	})
}

// safeGo starts fn on its own goroutine with panic recovery. Nothing recovers
// panics outside net/http's per-request handler, so ANY background loop or
// per-connection pump that panics takes the whole API down for every tenant.
func safeGo(name string, fn func()) { safego.GoWith(apiPanicLogger, name, fn) }

// workerGroup tracks background workers so shutdown can WAIT for them. Without
// it, SIGTERM cancelled the root context and returned immediately: every
// in-flight Postgres/ClickHouse write (ticketing outbox, report jobs, incident
// sync) was abandoned mid-operation on every deploy.
//
// It also tracks each worker BY NAME while it runs. A drain that times out and
// says only "workers did not drain" is unactionable — the operator cannot tell
// whether a report render or a ClickHouse backfill was cut short. The names are
// the difference between an observable shutdown and a shrug (§10).
type workerGroup struct {
	wg sync.WaitGroup

	mu      sync.Mutex
	running map[string]int // worker name → live goroutines under that name
}

// start launches a tracked worker. fn must return when the root context is
// cancelled — a worker that ignores cancellation only costs the drain timeout.
//
// A nil group still runs the worker (a background loop must never be dropped
// because wiring was missed) but says so: it will NOT be drained.
func (g *workerGroup) start(name string, fn func()) {
	if g == nil {
		logWarn("shutdown", "worker started without a tracking group — it will NOT be waited for at shutdown",
			map[string]any{"worker": name})
		safeGo(name, fn)
		return
	}
	g.wg.Add(1)
	g.mark(name, 1)
	safeGo(name, func() {
		// One deferred closure so the count and the WaitGroup are released on a
		// panic too — safego recovers ABOVE this frame, so a panicking worker
		// must not leave the drain waiting on a goroutine that is already gone.
		defer func() {
			g.mark(name, -1)
			g.wg.Done()
		}()
		fn()
	})
}

// mark adjusts the live count for a worker name.
func (g *workerGroup) mark(name string, delta int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.running == nil {
		g.running = map[string]int{}
	}
	if g.running[name] += delta; g.running[name] <= 0 {
		delete(g.running, name)
	}
}

// stillRunning lists the tracked workers that have not returned yet, sorted for
// a stable log line.
func (g *workerGroup) stillRunning() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	names := make([]string, 0, len(g.running))
	for n := range g.running {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// drain waits up to d for the tracked workers to return after cancellation and
// returns the names of those still running when it gave up — empty means a
// clean drain.
//
// It is bounded on purpose: a worker that ignores cancellation (or is parked on
// a slow upstream) costs exactly d and then shutdown continues, so one stuck
// loop can never hold the process open forever. What it must NOT do is exit
// quietly, which is why the caller gets the names rather than a bare bool.
func (g *workerGroup) drain(d time.Duration) []string {
	if g == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		g.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(d):
		return g.stillRunning()
	}
}

// cancelOnlyWorkers names the background subsystems main starts through their
// OWN Start()/start*() entry points. Each of those spawns its goroutines inside
// that call and hands main no handle to wait on, so they are cancel-only: the
// root context stops them and the process then exits — they are NOT drained.
//
// This list exists so that is a stated decision instead of a silent omission,
// and so the shutdown log names precisely what was cut short. Before it, the
// drain returned "all workers finished" while collectors, discovery, the report
// pipeline and the 30-minute backfills were still mid-write to ClickHouse and
// Postgres — a shutdown that lies is the silent-failure class this release is
// closing (§10).
//
// Adopting one is a one-line change IN ITS OWN FILE: replace the internal
// `go func(){…}()` / `safeGo(name, …)` with `s.workers.start(name, …)` — the
// group hangs off *server for exactly that reason — then delete the entry here.
// Subsystems outside package main (collectors.Pool, alerts.Engine) cannot see
// this type, so they need an additive `Wait()` over their own WaitGroup, which
// main then waits on inside a tracked worker.
func cancelOnlyWorkers() []string {
	return []string{
		"alerts-engine",            // alerts.Engine.Start → go e.loop(ctx)
		"appid-catalog-refresh",    // appCatalogHolder.startRefresh
		"audit-retention",          // startAuditRetention → safego.Go
		"ch-row-policies",          // ensureCHRowPolicies (bounded retry, then exits)
		"cloud-appid-refresh",      // cloudAppResolver.startRefresh
		"cloud-inventory",          // server.startCloudInventory
		"cloud-monitor-eval",       // cloudMonitorEvaluator.Start → go e.loop(ctx)
		"collectors",               // collectors.Pool.Start → one goroutine per collector
		"cred-cache-reload",        // server.startCredCacheReload
		"discovery",                // discovery.DiscoveryAggregator.Start → per-source pollLoop + vendorLoop
		"entity-resolver-enrich",   // server.startEntityResolverEnrichment
		"fusion-worker",            // fusionWorker.start
		"incident-time-backfill",   // server.startIncidentTimeMetricsBackfill (CH writes)
		"itsm-drift-reconciler",    // server.startDriftReconciler → safeGo
		"netbox-sync",              // netboxSyncer.Start (writes INTO NetBox)
		"ngfw-appid-refresh",       // ngfwAppResolver.startRefresh
		"path-baseline-precompute", // server.startPathBaselinePrecompute (CH writes)
		"path-graph-enrich",        // server.startPathGraphEnrichment
		"path-graph-ingest",        // server.startPathGraphIngest (CH/PG writes)
		"pipeline-processors",      // server.startProcessorsConfigWriter (ticker + mutation kicks)
		"probe-paths-enrich",       // server.startProbePathsEnrichment
		"report-pipeline",          // reportPipeline.Start → scheduler + N render workers
		"report-scheduler-file",    // reportScheduler.Start (file backend)
		"routing-direction-enrich", // server.startRoutingDirectionEnrichment
		"seam-bootstrap",           // server.startSeamBootstrap (PG writes)
		"seam-enrich",              // server.startSeamEnrichment
		"svc-flow-rollup",          // server.startSvcFlowRollup (CH writes)
		"tenant-enrichment",        // server.startTenantEnrichment
		"topology-links-enrich",    // server.startTopologyLinksEnrichment
		"topology-reconciler",      // server.startTopologyReconciler (PG writes)
		"wan-circuit-publish",      // server.startWANCircuitPublish
	}
}

// newAPIServer builds the HTTP server with a COMPLETE timeout set.
//
// Only ReadHeaderTimeout was set before, which leaves a request BODY dribblable
// forever and connections parkable indefinitely (slowloris-on-body). nginx's
// client_body_timeout covers the default deployment — but in TLS/mTLS mode this
// server is reachable directly, with nothing in front of it.
//
// The WebSocket and SSH-proxy handlers hijack their connections and manage
// their own per-read/per-write deadlines, so these values do not cap session
// length there.
func newAPIServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: durationOr("HTTP_READ_HEADER_TIMEOUT", 10*time.Second),
		// Generous: large SOT/profile imports upload over slow links.
		ReadTimeout: durationOr("HTTP_READ_TIMEOUT", 120*time.Second),
		// Must exceed the slowest upstream a handler waits on (copilot proxy, 60s).
		WriteTimeout:   durationOr("HTTP_WRITE_TIMEOUT", 180*time.Second),
		IdleTimeout:    durationOr("HTTP_IDLE_TIMEOUT", 120*time.Second),
		MaxHeaderBytes: 1 << 20, // 1 MiB header cap (SR-012); default is also 1 MiB, set explicitly.
	}
}

// newTicketingStore picks the backend: an RLS-scoped pg repository under
// STORE_BACKEND=postgres, else an in-memory store. Always non-nil.
func newTicketingStore() ticketing.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return ticketing.NewPGStore(ps.DB())
	}
	return ticketing.NewMemStore()
}

// newPathGraphStore picks the backend: pg registries + ClickHouse streams under
// STORE_BACKEND=postgres, else in-memory (with env-tunable retention).
func newPathGraphStore() pathgraph.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return pathgraph.NewPGCHStore(ps.DB(), chSeam{})
	}
	st := pathgraph.NewMemStoreWithRetention(envInt("PATH_GRAPH_MEM_RETENTION", pathgraph.DefaultObsRetention))
	st.SetInfof(func(msg string, fields map[string]any) { logInfo("pathgraph", msg, fields) })
	return st
}

// chSeam adapts main's ClickHouse plumbing to pathgraph.CH. Exec preserves the
// no-ClickHouse-configured → no-op semantics the purge relied on.
type chSeam struct{}

func (chSeam) InsertJSON(ctx context.Context, table, scope string, rows []map[string]any) error {
	return chInsertJSON(ctx, table, scope, rows)
}
func (chSeam) Select(ctx context.Context, scope, sql, comment string) ([]map[string]any, error) {
	return chSelect(ctx, scope, sql, comment)
}
func (chSeam) Exec(sql string) error {
	base := envOr("CLICKHOUSE_URL", "")
	if base == "" {
		return nil
	}
	if msg := chExecErr(base, sql); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// newCloudStore picks the backend: RLS-scoped pg under STORE_BACKEND=postgres,
// else in-memory (both enforce §3a tenant isolation in the store itself).
func newCloudStore() cloud.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return cloud.NewPGStore(ps.DB())
	}
	return cloud.NewMemStore()
}

// newCloudConnStore picks the connector-credential backend: only the RLS-scoped
// pg repository qualifies — credentials must not live only in RAM.
func newCloudConnStore() cloudconn.Repo {
	if ps, ok := platformdb.ActivePG(); ok {
		return cloudconn.NewPGStore(ps.DB())
	}
	logWarn("cloud", "cloud connectors disabled: durable storage required", map[string]any{
		"reason": "STORE_BACKEND is not postgres; credentials would live only in RAM",
	})
	return nil
}

// newBusinessServiceStore: Business Service Observability is Postgres-only
// (nil on the file backend — handlers 503 with a clear message).
func newBusinessServiceStore() *cloud.BizSvcStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return cloud.NewBizSvcStore(ps.DB())
	}
	return nil
}

// newApplicationStore picks the Applications registry backend EXPLICITLY
// (tracker 245). There is no file implementation for this registry, and the old
// "else in-memory" fallback made that invisible: on the file backend — the
// packaged default at the time — an operator could create an application, see
// it listed, and lose it on the next api restart, with nothing in the API or the
// Registries page able to say why.
//
// The three cases are now closed:
//   - postgres → the RLS-scoped durable store (the authoritative backend);
//   - memory   → the ephemeral store, reachable ONLY by an explicit
//     STORE_BACKEND=memory (a development/test mode that says so);
//   - file     → nil. The registry is UNSUPPORTED on this backend and the
//     handlers refuse with 501 + a machine-readable code instead of
//     acknowledging writes nothing durable will keep.
//
// A nil store is never a Postgres-outage state: a configured-postgres process
// fails its boot when the database is unreachable (initStoreBackend), so a
// running api on the postgres backend always has the pg store — an outage
// AFTER boot surfaces as 503 from the handlers, never as a silent switch to
// another backend.
func newApplicationStore() appid.AppStore {
	switch platformdb.Kind() {
	case platformdb.KindPostgres:
		ps, ok := platformdb.ActivePG()
		if !ok {
			// Unreachable in practice (Kind and active are set together); a
			// wrong answer here would resurrect the silent-fallback bug, so it
			// is loud and unsupported rather than quietly ephemeral.
			logError("store", "applications registry unavailable: postgres backend selected but no pg store is active", nil)
			return nil
		}
		logInfo("store", "applications registry storage", map[string]any{
			"backend": platformdb.KindPostgres, "persistent": true,
		})
		return appid.NewPGAppStore(ps.DB())
	case platformdb.KindMemory:
		logWarn("store", "applications registry storage is EPHEMERAL — records are lost on restart", map[string]any{
			"backend": platformdb.KindMemory, "persistent": false,
		})
		return appid.NewMemAppStore()
	default:
		logWarn("store", "applications registry unavailable", map[string]any{
			"configured_backend": platformdb.Kind(), "reason": "backend_not_supported",
		})
		return nil
	}
}

// newIncidentTimelineStore picks the incident-timeline backend: RLS-scoped pg
// under STORE_BACKEND=postgres, else in-memory.
func newIncidentTimelineStore() timeintel.TimelineStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return timeintel.NewPGTimelineStore(ps.DB())
	}
	return timeintel.NewMemTimelineStore()
}

// devicesPath resolves the manual-device store location (env-overridable).
func devicesPath() string {
	if p := strings.TrimSpace(os.Getenv("DEVICES_STORE_PATH")); p != "" {
		return p
	}
	return "/data/devices.json"
}

// MONITORING-BEGIN — the composition-root adapters for device monitoring.
// Wiring only: the POLICY is internal/devmon and the STATE is
// internal/discovery, and neither knows this file exists.

// monitoredOnly narrows a device-list source to the devices Correlix collects
// from. Anything that REACHES a device on a schedule reads through this, so a
// device past the licence ceiling is never probed.
func monitoredOnly(all func() []models.Device) func() []models.Device {
	return func() []models.Device {
		devs := all()
		out := make([]models.Device, 0, len(devs))
		for _, d := range devs {
			if d.Monitored {
				out = append(out, d)
			}
		}
		return out
	}
}

// monitorCollectionLimit is the number of devices the registry may collect
// from. It is the licence's device ceiling where that ceiling is HARD
// (Community, or any licence past its grace period); where it is SOFT (paid
// tiers — "never a kill switch during an incident", owner decision 2026-09-05)
// every addressable device is collected from and the excess is recorded for
// true-up instead (licenceOverCeilingDevices). Called under the registry's
// lock; it reads only the licence store, which never calls back.
func (s *server) monitorCollectionLimit() int {
	if s.entitlements == nil {
		return devmon.NoLimit
	}
	limit, _ := s.entitlements.Ceiling(entitlement.CeilingDevices)
	if limit == entitlement.Unlimited || entitlement.SoftCeiling(entitlement.CeilingDevices, s.entitlements.Tier()) {
		return devmon.NoLimit
	}
	if limit < 0 {
		// Any other negative is a malformed licence: monitor nothing rather
		// than read it as "unlimited" by accident.
		return 0
	}
	return limit
}

// collectorEnabledFor reports whether a collector for a device telemetry method
// is running, from the pool's own enablement — what the status surface needs to
// tell "monitored" from "monitored and actually collecting".
func collectorEnabledFor(pool *collectors.Pool) func(method string) bool {
	byMethod := map[string][]string{
		devmon.MethodSNMP: {"snmpv2c", "snmpv3", "snmpmetrics"},
		devmon.MethodGNMI: {"gnmi"},
		"netconf":         {"netconf"},
	}
	return func(method string) bool {
		if pool == nil {
			return false
		}
		names := byMethod[strings.ToLower(strings.TrimSpace(method))]
		if len(names) == 0 {
			return false
		}
		on := map[string]bool{}
		for _, st := range pool.Status() {
			on[st.Name] = st.Enabled
		}
		for _, n := range names {
			if on[n] {
				return true
			}
		}
		return false
	}
}

// devmonGate adapts the platform's permission gate to the monitoring module's
// seam: infrastructure:read, the gate the device routes take, plus the caller's
// tenant scope so the module can 404 a device the caller may not see.
func (s *server) devmonGate(w http.ResponseWriter, r *http.Request) (devmon.Principal, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return devmon.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	return devmon.Principal{Subject: claims.Sub, Tenant: tenant, CrossTenant: cross}, true
}

// deviceFirstSeenStore persists the registry's first-seen ledger as one blob on
// the platform kv (file, or an app_kv row on Postgres).
//
// §3a: the ledger is REGISTRY-INTERNAL state and is never served to a caller —
// the same standing DeviceStore.Devices has. Every record carries the owning
// tenant, stamped by the registry from the device record (server-side state),
// and every read of monitoring state goes through the registry's own scoped
// views (canSeeDevice, MonitoringWithheldFor), never through this store.
type deviceFirstSeenStore struct {
	path string
	mu   sync.Mutex
	// seed is the ledger as read at construction — the registry reads it once,
	// at wiring time.
	seed []discovery.FirstSeenRecord
}

// newDeviceFirstSeenStore reads the ledger. ABSENT is a normal first boot (an
// empty ledger); UNREADABLE or UNPARSEABLE fails the boot instead: silently
// starting a new ledger would hand the licence slots to whichever source polls
// first, an outage of the licence order nobody would see.
func newDeviceFirstSeenStore(path string) (*deviceFirstSeenStore, error) {
	st := &deviceFirstSeenStore{path: path}
	b, err := platformdb.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return st, nil
	case err != nil:
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(b) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(b, &st.seed); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return st, nil
}

// FirstSeenRecords is the boot-time seed.
func (s *deviceFirstSeenStore) FirstSeenRecords() []discovery.FirstSeenRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]discovery.FirstSeenRecord(nil), s.seed...)
}

// SaveFirstSeen replaces the stored ledger.
func (s *deviceFirstSeenStore) SaveFirstSeen(recs []discovery.FirstSeenRecord) error {
	b, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return platformdb.Save(s.path, b)
}

// retireDeviceMonitoringDecisions removes the per-device on/off decisions an
// older build persisted (owner decision 2026-10-03: the switch is gone). They
// are IGNORED either way — nothing reads them — so a failure here is logged and
// never fatal.
//
// ROLLBACK: the decisions lived in one kv blob (a file, or an app_kv row on
// Postgres); there is no table and so no SQL migration. A build rolled back
// after this ran finds no decisions and applies its own provenance defaults
// (declared devices on, subnet-scan finds off) — it starts, and collects from
// at least every device an operator declared.
func retireDeviceMonitoringDecisions(path string) {
	b, err := platformdb.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return // never written, or already retired
	case err != nil:
		// Unreadable is not absent: say so, and leave it for the next boot.
		logWarn("discovery", "retired per-device monitoring decisions could not be read; they are ignored and removal is retried at the next boot",
			map[string]any{"path": path, "err": err.Error()})
		return
	}
	var recs []json.RawMessage
	n := -1
	if len(b) > 0 && json.Unmarshal(b, &recs) == nil {
		n = len(recs)
	}
	if err := platformdb.Delete(path); err != nil {
		logWarn("discovery", "retired per-device monitoring decisions could not be removed; they are ignored",
			map[string]any{"path": path, "err": err.Error()})
		return
	}
	logInfo("discovery", "removed the per-device monitoring decisions of an older build; every addressable device is now monitored up to the license limit",
		map[string]any{"path": path, "decisions": n})
}

// MONITORING-END

// newDeviceStore wires the manual-device store onto the platform kv + logger.
// When the active backend supports per-record persistence (both production
// backends do), the store gets the prefix capability and writes O(1) records
// per Put/Remove instead of the whole fleet (GA scale P0); otherwise it keeps
// the whole-blob path.
func newDeviceStore(path string) *discovery.DevStore {
	if _, ok := platformdb.ActivePrefix(); ok {
		return discovery.NewDevStore(path, platformPrefixKV{}, logError)
	}
	return discovery.NewDevStore(path, platformKV{}, logError)
}

// discoveredDevicesPath is where the file backend keeps the SNMP scan memory.
func discoveredDevicesPath() string {
	if p := strings.TrimSpace(os.Getenv("DISCOVERED_DEVICES_STORE_PATH")); p != "" {
		return p
	}
	return "/data/discovered_devices.json"
}

// newFoundStore picks the SNMP scan-memory backend the way the device store
// does: the RLS-scoped discovered_devices table under STORE_BACKEND=postgres,
// else one record per device on the platform kv's per-record capability. A
// blob-only backend gets no store and the scanner keeps the pre-366
// in-memory behaviour (said once, here).
func newFoundStore() discovery.FoundStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return discovery.NewPGFoundStore(ps.DB())
	}
	if _, ok := platformdb.ActivePrefix(); ok {
		return discovery.NewFileFoundStore(discoveredDevicesPath(), platformPrefixKV{})
	}
	logWarn("discovery", "the store backend has no per-record capability — the SNMP scan memory is not persisted", nil)
	return nil
}

// restoreSNMPScanMemory attaches the scan-memory store and loads it under a
// bounded boot deadline (§9: all IO has a timeout).
func restoreSNMPScanMemory(src *discovery.SNMPSource) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return src.Restore(ctx, newFoundStore())
}

// newSavedStore selects the saved-objects backend: RLS-scoped pg under
// STORE_BACKEND=postgres, else the file store on the platform kv.
func newSavedStore(path string) (saved.Repo, error) {
	if ps, ok := platformdb.ActivePG(); ok {
		return saved.NewPGStore(ps.DB(), logError), nil
	}
	return saved.NewFileStore(path, platformKV{})
}

// newTopologyStore picks the graph-store backend: RLS-scoped pg under
// STORE_BACKEND=postgres, else in-memory.
func newTopologyStore() topology.GraphStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return topology.NewPGStore(ps.DB())
	}
	return topology.NewMemStore()
}

// newAIFeedbackStore picks the copilot-feedback backend: RLS-scoped pg under
// STORE_BACKEND=postgres, else in-memory.
func newAIFeedbackStore() ai.FeedbackStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return ai.NewPGFeedbackStore(ps.DB())
	}
	return ai.NewMemFeedbackStore()
}

// newSelfHealer wires the ingest self-healer onto env config + the platform
// mTLS-aware HTTP client and structured logs.
func newSelfHealer(notifier *notify.Dispatcher) *selfheal.Healer {
	clearPct := 90
	if v, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SELF_HEAL_CLEAR_PCT"))); err == nil && v > 0 && v < 100 {
		clearPct = v
	}
	return selfheal.NewHealer(notifier, selfheal.Config{
		OSURL:    envOr("OPENSEARCH_URL", "http://opensearch:9200"),
		DiskPath: envOr("SELF_HEAL_DISK_PATH", "/data"),
		ClearPct: clearPct,
		Enabled:  strings.ToLower(strings.TrimSpace(os.Getenv("SELF_HEAL"))) != "false",
		HTTP:     backendHTTPClient,
		Infof:    logInfo,
		Errorf:   logError,
	})
}

// initStoreBackend selects the store backend from STORE_BACKEND; env stays
// here, the machinery lives in internal/platformdb.
//
// DEFAULTS (tracker 245). New normal installations are generated with
// STORE_BACKEND=postgres — that is the PRODUCT default, written explicitly by
// scripts/install.py into deployment/docker/.env. The BINARY's unset default
// stays "file" on purpose: an existing install whose configuration is lost or
// not yet migrated must keep reading the registry data it already has on the
// data volume, not silently start serving an empty Postgres. An unset variable
// is therefore "the historical compatibility backend", never "guess postgres".
//
// There is NO failover between backends: the selection is made once, here, and
// holds for the life of the process. A configured-postgres deployment whose
// database is unreachable fails its boot loudly (below) rather than writing
// authoritative state into files or RAM that nothing would ever reconcile.
func initStoreBackend() error {
	platformdb.SetLoggers(logInfo, logWarn, logError)
	switch strings.ToLower(strings.TrimSpace(os.Getenv("STORE_BACKEND"))) {
	case "", "file":
		platformdb.UseFile()
		// Anchor RELATIVE store keys (the vault's wrapped-keys file) on the
		// data volume — unanchored they resolved against the distroless CWD
		// and sealing custody could not persist on the file backend at all
		// (CI tls-boot find, 2026-08-12).
		platformdb.SetFileRoot(envOr("DATA_DIR", "/data"))
		logInfo("store", "state backend selected", map[string]any{
			"backend": platformdb.KindFile, "persistent": true,
		})
		return nil
	case "postgres", "postgresql", "pg":
		// This bound is a BACKSTOP for a wedged boot, not the schedule.
		//
		// It used to be a flat 30 s covering connect + migrate + the legacy blob
		// import + EVERY file-state collection of the one-time cutover. On the
		// lab's real cutover (2026-09-06 15:54 UTC) that made a legitimately
		// large /data/audit.json (5,000 rows) miss the deadline after six small
		// collections had already spent the budget: the boot failed closed
		// (correct), the container restarted, and only the SECOND boot — whose
		// first six collections were already marked done — fit. A customer with
		// a big audit trail would see that as a boot loop that clears by luck.
		//
		// The real bounds now sit where the work is: connect/ping/RLS-assert at
		// 10 s and migrations at 5 min inside NewDB, and every imported
		// collection under its own work-proportional budget (platformdb's
		// importBudget, logged with the row count). This one only has to be
		// larger than the sum of them for a healthy install.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		dsn, err := platformdb.ResolveDSN(os.Getenv)
		if err != nil {
			return err
		}
		if err := platformdb.UsePostgres(ctx, dsn); err != nil {
			return err
		}
		logInfo("store", "state backend selected", map[string]any{
			"backend": platformdb.KindPostgres, "persistent": true,
		})
		return nil
	case "memory", "mem":
		// Explicit ephemeral mode: development and tests only. It is never a
		// fallback and never a packaged default — reaching it takes deliberately
		// setting STORE_BACKEND=memory, and it says so on every boot.
		platformdb.UseMemory()
		logWarn("store", "state backend is EPHEMERAL — nothing persists across a restart (STORE_BACKEND=memory)",
			map[string]any{"backend": platformdb.KindMemory, "persistent": false})
		return nil
	default:
		// A typo (STORE_BACKEND=postgress) must abort, never silently select
		// file or memory: a misconfigured persistent deployment that comes up on
		// the wrong backend is exactly the failure tracker 245 closes.
		return fmt.Errorf("unknown STORE_BACKEND %q (want postgres|file|memory)", os.Getenv("STORE_BACKEND"))
	}
}

// importDomainCollections is the WIRING for the one-time file→Postgres import
// of every collection whose Postgres target is a normalized DOMAIN table.
//
// It is a list, not logic: each entry names the collection, the file under
// IMPORT_FILE_STATE_DIR, and the owning package's own Count/Import pair. The
// mechanism (the at-most-once marker, the skipped-populated decision, the
// row-count verification, the fail-the-boot contract) lives in
// platformdb.ImportCollections; the ROW SHAPE lives in the owning package,
// which is the only place that knows it.
//
// The file names are the stores' DEFAULT basenames. A deployment that moved a
// store with its own env knob is out of scope by construction — the same
// contract the blob-key importer has always had, and it is stated in
// docs/DEPLOY_POSTGRES_APPSTATE.md rather than guessed at here.
//
// No-op unless IMPORT_FILE_STATE_DIR is set AND the Postgres backend is active.
func importDomainCollections() error {
	dir := strings.TrimSpace(os.Getenv("IMPORT_FILE_STATE_DIR"))
	if dir == "" {
		return nil
	}
	ps, ok := platformdb.ActivePG()
	if !ok {
		return nil // file/memory backend: the files ARE the store
	}
	// Bounded like every other boot step (§9). Generous, because this runs once,
	// before the listener opens, over an install's whole durable state.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	return platformdb.ImportCollections(ctx, dir, domainImportCollections(ps.DB()))
}

// domainImportCollections is the list itself, split from the wiring above so a
// guard test can inspect it without a database: no collection name may collide
// with a blob-key basename (they would share an import marker and the second
// one would silently never run).
func domainImportCollections(db *platformdb.DB) []platformdb.Collection {
	return []platformdb.Collection{
		{
			Name: "dem_targets", File: "dem_targets.json",
			Count:  func(c context.Context) (int, error) { return dem.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return dem.ImportFile(c, db, raw) },
		},
		{
			Name: "dem_experience", File: "dem_experience.json",
			Count:  func(c context.Context) (int, error) { return experience.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return experience.ImportFile(c, db, raw) },
		},
		{
			Name: "iris_investigations", File: "iris_investigations.json",
			Count:  func(c context.Context) (int, error) { return ai.CountInvestigationRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return ai.ImportInvestigationFile(c, db, raw) },
		},
		{
			Name: "config_backup_versions", File: "config_backup_versions.json",
			Count:  func(c context.Context) (int, error) { return configstore.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return configstore.ImportFile(c, db, raw) },
		},
		{
			Name: "config_drift_state", File: "config_drift_state.json",
			Count:  func(c context.Context) (int, error) { return configdrift.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return configdrift.ImportFile(c, db, raw) },
		},
		{
			Name: "security_control_plane", File: "security_control_plane.json",
			Count:  func(c context.Context) (int, error) { return secapi.CountControlPlaneRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return secapi.ImportControlPlaneFile(c, db, raw) },
		},
		{
			Name: "security_frameworks", File: "security_frameworks.json",
			Count:  func(c context.Context) (int, error) { return secapi.CountFrameworkRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return secapi.ImportFrameworkFile(c, db, raw) },
		},
		{
			Name: "bgp_watchlist", File: "bgp_watchlist.json",
			Count:  func(c context.Context) (int, error) { return bgpwatch.CountWatchlistRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return bgpwatch.ImportWatchlistFile(c, db, raw) },
		},
		{
			Name: "bgp_alert_policy", File: "bgp_alert_policy.json",
			Count:  func(c context.Context) (int, error) { return bgpwatch.CountPolicyRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return bgpwatch.ImportPolicyFile(c, db, raw) },
		},
		{
			Name: "maintenance_windows", File: "maintenance_windows.json",
			Count:  func(c context.Context) (int, error) { return maintenance.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return maintenance.ImportFile(c, db, raw) },
		},
		{
			Name: "pcap_captures", File: "pcap_captures.json",
			Count:  func(c context.Context) (int, error) { return pcap.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return pcap.ImportFile(c, db, raw) },
		},
		{
			Name: "pipeline_processors", File: "pipeline_processors.json",
			Count:  func(c context.Context) (int, error) { return processors.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return processors.ImportFile(c, db, raw) },
		},
		{
			Name: "rca_feedback", File: "rca_feedback.json",
			Count:  func(c context.Context) (int, error) { return rcafeedback.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return rcafeedback.ImportFile(c, db, raw) },
		},
		{
			Name: "tac_templates", File: "tac_templates.json",
			Count:  func(c context.Context) (int, error) { return tac.CountTemplateRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return tac.ImportTemplateFile(c, db, raw) },
		},
		{
			// Output views (Iris AI §5.3): each row re-validated through the
			// same four checks a write runs, or the import refuses.
			Name: "tac_output_views", File: "tac_output_views.json",
			Count:  func(c context.Context) (int, error) { return outputshape.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return outputshape.ImportFile(c, db, raw) },
		},
		{
			// The metering history lives BESIDE the licence, under /data/api —
			// one operational object an operator copies out whole. It is the one
			// collection whose file is not at the top of the import dir.
			Name: "metering_daily", File: "api/metering.json",
			Count:  func(c context.Context) (int, error) { return metering.CountRows(c, db) },
			Import: func(c context.Context, raw []byte) (int, error) { return metering.ImportFile(c, db, raw) },
		},
	}
}

// Run is the backend entrypoint: cmd/api/main.go calls it. It owns flag/env
// resolution, wiring and the serve loop — /cmd stays logic-free (§2).
func Run() {
	// tracker 367: every stdlib `log` line (212 call sites, and slog's default
	// handler, which writes through it) passes the credential backstop. First,
	// so the prober below is covered too.
	log.SetOutput(logredact.NewWriter(os.Stderr))
	// Prober mode: a minimal, least-privilege sidecar that runs ONLY the active
	// measurement collectors (STAMP / traceroute) — the single component that
	// needs CAP_NET_RAW. No HTTP API, no DB, no auth surface. It shares the
	// traceroute path topology with the API via PROBE_PATHS_FILE on a shared
	// volume; metrics flow independently to VictoriaMetrics. Keeps the main API
	// container unprivileged.
	if os.Getenv("PROBER_ONLY") == "true" {
		runProber()
		return
	}
	addr := envOr("LISTEN_ADDR", ":8080")
	srv := newServer()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Background workers started through this group are waited for on shutdown
	// (see the drain below) instead of being abandoned mid-write. The group is
	// the server's own, so a subsystem that starts goroutines from a *server
	// method can join the drain without main having to reach into it.
	// Subsystems NOT in the group are listed by cancelOnlyWorkers().
	workers := srv.workers
	// OS-VERSION SOURCE LADDER — wired here, before the discovery loops start,
	// so the first enrichment tick already has its rungs (see vulns_http.go).
	srv.buildOSVersionLadder()
	// SECURITY-LANE-BEGIN — vendor advisory sync + match register: built
	// before the security lane, which reads the corpus through it.
	srv.buildAdvisoryExposure()
	if srv.advSync != nil && srv.advMatch != nil {
		workers.start("advisory-sync", func() { srv.advSync.Run(ctx) })
		workers.start("advisory-match", func() { srv.advMatch.Run(ctx) })
		workers.start("advisory-notify-backfill", func() { srv.advisoryNotifyBackfill(ctx) })
	}
	// SECURITY-LANE-END
	srv.discovery.Start(ctx)
	// A failed boot load of the customer discovery scans is retried until it
	// succeeds (the last good set otherwise stays in force).
	workers.start("discovery-scope-reload", func() { srv.discoveryScopes.RetryLoop(ctx, time.Minute) })
	// The platform alert route's settings are re-read every minute: a change
	// saved on another api replica arrives, and a failed read recovers without
	// a restart (the last good settings stay in force meanwhile).
	workers.start("platform-alert-route-refresh", func() { srv.platformAlerts.RefreshLoop(ctx, time.Minute) })
	// The Outbound network record likewise (a change saved on another replica
	// arrives within a minute; a failed read keeps the last good record).
	if srv.egressStore != nil {
		workers.start("outbound-network-refresh", func() { srv.egressStore.RefreshLoop(ctx, time.Minute) })
	}
	// Triggered Iris investigations (tracker 337 N-I2): two run workers drain
	// the bounded queue; the scheduler queues due schedules every minute.
	for i := 0; i < irisTriggerWorkers; i++ {
		workers.start("iris-trigger-run", func() { srv.irisTriggerWorker(ctx) })
	}
	workers.start("iris-trigger-schedule", func() { srv.irisTriggerScheduleLoop(ctx, time.Minute) })
	// Iris in Slack / Teams: two answer workers drain the bounded chat queue.
	if srv.chatops != nil {
		for i := 0; i < 2; i++ {
			workers.start("chatops-answer", func() { srv.chatops.Run(ctx) })
		}
	}
	srv.netboxSync.Start(ctx)
	srv.collectors.Start(ctx)
	// Credential sentinel — self-healing SNMP credential resolution. Runs with
	// SNMP collection; CRED_AUTO_RESOLVE=false opts out (bound refs then fail
	// dark exactly as before).
	if os.Getenv("ENABLE_SNMP_COLLECTION") == "true" && os.Getenv("CRED_AUTO_RESOLVE") != "false" {
		workers.start("cred-sentinel", func() { srv.credSentinel.Run(ctx) })
	}
	srv.alerts.Start(ctx)
	srv.loadUserRules() // re-feed persisted operator-created monitors (rules_user.go)
	// Per-tenant cloud monitor evaluation (Wave 5 #14 slice 3): a bounded poll
	// loop over each tenant's OWN inventory scope. CLOUD_MONITOR_EVAL_SECONDS=0
	// opts out.
	newCloudMonitorEvaluator(srv, cloudMonitorEvalInterval()).Start(ctx)
	// Export the device→tenant map for the ingest tier to stamp tenant_id onto
	// telemetry (#20 Phase 1). No-op unless TENANT_ENRICHMENT_DIR is set.
	srv.startTenantEnrichment(ctx)
	srv.startProcessorsConfigWriter(ctx) // item 121: rules → router processors.yaml
	// Bounded growth for the Postgres audit trail (F-57). Opt-in and OFF by
	// default — an audit trail is evidence; only an operator decides how long
	// it is kept. No-op unless AUDIT_RETENTION_DAYS is a positive integer and
	// the Postgres backend is active (the file backend self-bounds).
	if ps, ok := platformdb.ActivePG(); ok && ps != nil {
		// The platform-global config changes keep their own, longer floor under
		// the general horizon (tracker 235) — the same policy the file backend's
		// retained trail uses, so the two backends promise the same thing.
		audit.StartRetention(ctx, ps.DB(),
			audit.ParseRetentionDays(os.Getenv("AUDIT_RETENTION_DAYS")),
			audit.ParseTrailPolicy(os.Getenv(audit.EnvTrailDays), os.Getenv(audit.EnvTrailMaxEvents)).Days)
	}
	// Self-heal the ClickHouse tenant row policies (#20 Phase 2) in the background.
	ensureCHRowPolicies()
	// corr_current projection drift repair (#101): detect + re-seed hot-read rows
	// whose dual-write was lost. No-op when ClickHouse is not configured.
	workers.start("corr-current-reconcile", func() { srv.corrCurrentReconcileLoop(ctx) })
	workers.start("site-collection-membership", func() {
		srv.siteCollect.Run(ctx, time.Minute, func(err error) {
			logWarn("sitecollect", "device-site membership not refreshed — SiteCollectionLost reads the previous snapshot", map[string]any{"error": err.Error()})
		})
	})
	// ITSM drift reconciler (#43 enhancement). No-op unless FEATURE_ITSM_RECONCILE.
	srv.startDriftReconciler(ctx)
	// App-identity catalog hot-reload (#81 P1b). No-op unless APPID_FEEDS_DIR set.
	srv.appCatalog.StartRefresh(ctx, time.Duration(envInt("APPID_REFRESH_MINUTES", 360))*time.Minute)
	// NGFW app-id overlay refresh (#81 P-NGFW pt2): aggregate firewall app-id events
	// from OpenSearch into the resolver. Harmless empty map if no firewall onboarded.
	srv.ngfw.startRefresh(ctx)
	// Cloud App Observability inventory (#81 P3A): load fixtures into the store.
	// No-op unless CLOUD_FIXTURES_DIR set (real per-tenant SDK connectors come later).
	srv.startCloudInventory(ctx)
	// Appliance self-health guard: watches disk + OpenSearch read-only blocks,
	// heals ingest after disk pressure, pages via the platform lane (self_heal.go).
	workers.start("self-heal", func() { srv.selfHeal.Run(ctx) })
	// The vendor-case status poller (owner, 2026-09-07: "update the status of
	// the case with a refresh interval that is reasonable for case management").
	// It is in the drain group rather than a bare goroutine because it WRITES —
	// onto the incident record — and a shutdown that abandoned it mid-write is
	// exactly the silent failure the group exists to close.
	if srv.tacPoller != nil {
		workers.start("tac-case-poller", func() { srv.tacPoller.Run(ctx) })
	}
	// Service Path Graph ingest (contract v1): the prober's traceroutes → immutable
	// PathObservations + ordered PathHops, each hop resolved through the §3 ranked
	// resolver. Opt-in (FEATURE_PATH_GRAPH=true), dormant by default.
	srv.startPathGraphIngest(ctx)
	// …and export the resulting path graph to the shared enrichment volume
	// (/data/enrichment/path_graph.json), which is what the correlation engine's
	// NEW ranked edge-admission gate reads instead of token overlap. Same mechanism
	// as seams.json; no-op without TENANT_ENRICHMENT_DIR.
	srv.startPathGraphEnrichment(ctx)
	// Cloud identity-map → appid bridge (#81 P3F+1): index the cloud inventory's
	// (private-IP/ENI/resource → app) mappings into the shared resolver so flows/logs
	// to cloud resources name their app. Runs after the fixture load above.
	srv.cloudApp.StartRefresh(ctx)
	// Application Identity Fusion worker (#81 P4): pull vendor app events → adapters →
	// observations → fuse → persist app_observations/app_identities. Opt-in + default-off
	// (FUSION_WORKER_ENABLED=true) so it never runs unasked; metrics at /api/appid/fusion/status.
	srv.fusion = newFusionWorker(openSearchSource{})
	if envOr("FUSION_WORKER_ENABLED", "") == "true" {
		srv.fusion.start(ctx)
	}
	// BGP-WATCH-BEGIN — the BGP watchlist evaluator (tracker #5/#10): per
	// tenant, on a bounded jittered ticker, classifying each watched prefix and
	// emitting notifications + evidence on the TRANSITIONS. Opt-in and
	// default-off (FEATURE_BGP_ALERTS=true); with the flag off nothing was
	// constructed above and no worker starts here.
	if srv.bgpWatchEval != nil {
		eval := srv.bgpWatchEval
		workers.start("bgp-watch", func() { eval.Run(ctx) })
	}
	// BGP-WATCH-END
	if srv.changeLedger != nil {
		cl := srv.changeLedger
		workers.start("change-ledger", func() { cl.Run(ctx) })
	}
	// CONFIG-BACKUP-BEGIN — Config Backup & Drift (P3-CFG): capture over the SSH
	// gateway → sealed, content-addressed version store → drift verdict →
	// ConfigDrift finding onto netops.security. Opt-in and default-off; with the
	// flag off NOTHING is constructed, started or routed.
	if envBool(configstore.EnvFeatureFlag) {
		if err := srv.buildConfigBackup(); err != nil {
			// Fail LOUD, not silently dormant: the operator asked for backups.
			logError("config.backup", "config backup could not be started — NO device configurations will be captured", errf(err))
		} else {
			workers.start("config-backup", func() { srv.configBackup.Run(ctx) })
			// The sync check's own scheduler: a separate cadence from the
			// backup's, read-only, and it obeys the LIVE FEATURE_CONFIG_SYNC
			// switch every tick (so the worker always runs; the switch decides
			// whether it dials anything).
			workers.start("config-sync", func() { srv.configSync.Run(ctx) })
		}
	}
	// CONFIG-BACKUP-END
	// The change-ledger signal bridge starts AFTER the config-backup block on
	// purpose: it hands every new device config-change row to the sync
	// scheduler (Sync PR 2), and srv.configSync is assigned by buildConfigBackup
	// above. Built earlier, the bridge would capture a nil scheduler (no hints),
	// and a lazily-read one would race the bridge goroutine.
	if srv.changeLedger != nil {
		if bridge, err := srv.buildChangeLedgerBridge(); err != nil {
			logError("change.ledger", "the change-ledger signal bridge could not be built — device and cloud changes will NOT appear in the change feed", errf(err))
		} else {
			srv.changeLedgerBridge = bridge
			workers.start("change-ledger-signals", func() { bridge.Run(ctx) })
		}
	}
	if srv.secNotify != nil {
		sn := srv.secNotify
		workers.start("security-notify", func() { sn.Run(ctx, secnotify.DefaultTick) })
	}
	// SECURITY-LANE-BEGIN — Security evidence producer (Project 3, P3-EMIT):
	// hardening + vendor-advisory verdicts → secbus.FromFinding → netops.security.audit
	// (the findings store; never the correlation engine since 2026-12-03), per tenant, on a bounded jittered ticker. Opt-in and
	// default-off (FEATURE_SECURITY_LANE=true); with the flag off NOTHING is
	// constructed, started or routed.
	//
	// ORDER IS LOAD-BEARING, and this is where it was got wrong (lab, 2026-09-03).
	// securityLaneDeps() RESOLVES Deps.ConfigSource ONCE, here, by calling
	// configHardeningSource() — which reads s.configDrift. This block used to sit
	// ABOVE the CONFIG-BACKUP block that assigns that field, so the lane captured
	// a nil ConfigSource on every boot and every §5e hardening rule reported
	// "running-config unavailable — control not assessed (fail-closed)" even
	// though the lab spines each had a captured, unsealable running-config on
	// file. The lane MUST be constructed after every module whose value it
	// injects; keep it BELOW config backup.
	if envBool(seclane.EnvFeatureFlag) {
		lane, err := seclane.New(srv.securityLaneDeps())
		if err != nil {
			// Fail LOUD, not silently dormant: the operator asked for the lane.
			logError("security.lane", "security evidence lane could not be constructed — NOTHING will be emitted",
				errf(err))
		} else {
			srv.securityLane = lane
			workers.start("security-lane", func() { lane.Run(ctx) })
		}
	}
	// SECURITY-LANE-END
	// PACKET-CAPTURE-BEGIN — Packet Capture: bounded, per-interface, on-device
	// capture over the SSH gateway → sealed capture store. There is NO scheduler
	// and NO worker: every capture is an explicit, audited operator action.
	// Opt-in and default-off; with the flag off NOTHING is constructed or routed.
	if envBool(pcap.EnvFeatureFlag) {
		if err := srv.buildPacketCapture(); err != nil {
			// Fail LOUD, not silently dormant: the operator asked for capture.
			logError("pcap", "packet capture could not be started — NO captures will be possible", errf(err))
		}
	}
	// PACKET-CAPTURE-END
	// SNAPSHOT-RESTORABILITY-BEGIN — the nightly restorability probe. It
	// RESTORES the smallest index out of the newest SUCCESS snapshot into a
	// disposable probe-* index and compares doc counts, then deletes it. This is
	// the only thing in the platform that can distinguish "a snapshot exists"
	// from "a snapshot can be restored" — the distinction the 2026-08-27
	// incident turned on. Bounded, jittered off the 01:30 snapshot window, and
	// killable with SNAPSHOT_PROBE_ENABLED=false (in which case the metric says
	// so rather than reporting a fake pass).
	workers.start("snapshot-restorability-probe", func() { srv.dataProtect.StartRestorabilityProbe(ctx) })
	// STORAGE-MEASUREMENT-BEGIN — the sampler. The /metrics scrape formats this
	// worker's CACHE and never probes a store itself: a scrape that runs
	// `system.parts` is a scrape that times out under load.
	workers.start("storage-measurement-sampler", func() { srv.storageMeter.RunSampler(ctx) })
	// STORAGE-MEASUREMENT-END
	// AI-SCORECARD-BEGIN — same rule: the scrape formats the cache, never queries.
	workers.start("ai-scorecard-sampler", func() { srv.aiScoreSampler.RunSampler(ctx) })
	// AI-SCORECARD-END
	// METERING-BEGIN — the hourly usage snapshot (tracker 258). It takes one
	// reading immediately and then every hour: immediately, because otherwise
	// the staleness rule spends its first hour unable to tell "just booted" from
	// "stopped recording". It joins the drain group, so a snapshot in flight at
	// shutdown finishes its write instead of being abandoned mid-file.
	//
	// A failed snapshot is counted and logged, never fatal: metering gates
	// nothing, so an hour missing from a roll-up costs a usage report some
	// precision and costs collection nothing at all.
	workers.start("metering-snapshot", func() {
		srv.meteringRecorder.Run(ctx, durationOr("METERING_INTERVAL", metering.DefaultInterval))
	})
	// METERING-END
	// DEM-BEGIN — publish the prober's experience work queue. Only under
	// FEATURE_DEM (the projector is nil otherwise), and the published entry
	// carries a short TTL so a prober that loses the api stops measuring a stale
	// list rather than measuring deleted targets forever.
	if srv.demProjector != nil {
		workers.start("dem-target-projector", func() { srv.demProjector.Run(ctx) })
	}
	// …and drain the run records the prober publishes back on the same channel
	// (tracker 253). Without this every check grades `unknown`, and an ungraded
	// check can never raise a high-severity experience incident.
	if srv.demRunIntake != nil {
		workers.start("dem-run-intake", func() { srv.demRunIntake.Run(ctx) })
	}
	// The experience-event lane's drain (tracker 254). It is the queue's ONLY
	// consumer; without it every ingest request would fill the queue and then
	// answer 503 forever, which is at least honest but is not the feature.
	// Started unconditionally with the routes — the lane carries first-party
	// RUM, which has no FEATURE_DEM dependency of its own (a tenant may collect
	// experience evidence before it declares a single synthetic target).
	if srv.experienceEvents != nil {
		workers.start("dem-experience-lane", func() { srv.experienceEvents.Run(ctx) })
	}
	// DEM-END
	// SNAPSHOT-RESTORABILITY-END
	// BMP-BEGIN — BGP Monitoring Protocol receiver (internal/bmp): a TCP
	// listener a router pushes its Adj-RIB-In to. READ-ONLY toward the network —
	// it accepts a feed and configures nothing on any device. Opt-in and
	// default-off; with the flag off NO port is bound, no goroutine starts and
	// the three read routes answer 404.
	if envBool(bmp.EnvFeatureFlag) {
		api, err := srv.buildBMP()
		if err != nil {
			// Fail LOUD, not silently dormant: the operator asked for the feed.
			logError("bmp", "BMP receiver could not be constructed — NO router feed will be received", errf(err))
		} else {
			srv.bmpAPI = api
			// TRACKED worker (not a fire-and-forget goroutine): shutdown WAITS
			// for the receiver, and Listener.Run closes the bound socket and
			// every live connection when ctx is cancelled.
			workers.start("bmp-receiver", func() { srv.bmpAPI.Run(ctx) })
		}
	}
	// BMP-END
	// seam.Seam bootstrap engine (#67 build ⑤ / cloud-ingestion §4.1): auto-suggest
	// seam instances from telemetry so the grounding gate has an inventory.
	srv.startSeamBootstrap(ctx)
	// Export active seams to the enrichment dir for the correlation engine's
	// grounding gate (#67 build ⑥).
	srv.startSeamEnrichment(ctx)
	// L2/L3 adjacency export for the correlation engine's adjacency grounding (G1).
	srv.startTopologyLinksEnrichment(ctx)
	// IP→device + (device,ifIndex)→ifName export for the C7.1 EntityResolver (the
	// keystone for directed-topology direction sources C7.3–C7.5 + G2 canonicalize).
	srv.startEntityResolverEnrichment(ctx)
	// (tenant, exporter, ifIndex)→ifName rows in netops.iface_names, the table the
	// flows API names interfaces through (tracker 387 PR 13b).
	settlePlatformAddrs(outboundSourceAddr)
	srv.workers.start("iface-names-export", func() { srv.runIfaceNamesExport(ctx) })
	// Tracker 401 (a): the per-interface flow rollup the link views read.
	srv.workers.start("flow-iface-rollup", func() { srv.runFlowIfaceRollup(ctx) })
	// Tracker 410: per-minute roll-ups of routine management-session syslog,
	// folded from the stored originals before their short window expires.
	srv.routineRollupMetrics = routinerollup.NewMetrics()
	srv.workers.start("routine-syslog-rollup", func() { srv.runRoutineRollup(ctx) })
	// The SNMP trap receiver's interface-address rung and ifIndex names
	// (tracker 387 PR 13c', 13c).
	srv.workers.start("trap-addr-index", func() { srv.runTrapAddressIndex(ctx) })
	// The interface bridge's NMS half: project, store, count (tracker 387 PR 13a).
	srv.workers.start("iface-bridge", func() { srv.runIfaceBridge(ctx) })
	// Measured forwarding paths (traceroute hop order) for the C7.4 active-path-trace
	// direction source — the highest-precedence (measured) direction signal.
	srv.startProbePathsEnrichment(ctx)
	// Computed forwarding direction (BGP-LS/IGP SPF) for the C7.5 routing source —
	// the lowest-precedence (computed) signal; empty until the LSDB has data.
	srv.startRoutingDirectionEnrichment(ctx)
	// WAN circuit SLA targets: publish the projected circuit mesh to Redis for
	// the wan-echo collector (#2). Gated by FEATURE_WAN_ECHO; no-op without Redis.
	srv.startWANCircuitPublish(ctx)
	// The prober's measurement switches (Paths redesign P2): publish the
	// Features page's resolved values for the prober to read every check.
	if srv.features != nil {
		// Signed (P3): only the api and the prober hold the key.
		ring := probercontrol.KeyringFromEnv(os.Getenv, log.Printf)
		pub := probercontrol.NewPublisher(collectors.ControlKV{}, srv.features.Enabled, ring, time.Now, log.Printf)
		workers.start("prober-switch-publish", func() { pub.Run(ctx) })
		// The catalogue's traced / STAMP targets, resolved, checked against
		// each tenant's own inventory and pinned (P3), signed with the same key.
		tpub := probercontrol.NewTargetsPublisher(collectors.ControlKV{}, srv.proberTargetCollect(), ring, time.Now, log.Printf)
		workers.start("prober-target-publish", func() { tpub.Run(ctx) })
	}
	if os.Getenv("ENABLE_REPORT_SCHEDULER") != "false" {
		// On the Postgres backend, run the durable async pipeline (queue + workers
		// + immutable execution history). On the file backend, keep the in-process
		// scheduler so the offline/dev build still delivers scheduled reports.
		if ps, ok := platformdb.ActivePG(); ok {
			renderer, err := reports.NewHTMLRenderer()
			if err != nil {
				log.Fatalf("report renderer: %v", err)
			}
			srv.reportPipeline = newReportPipeline(srv,
				reports.NewPGJobQueue(ps.DB(), 5), reports.NewPGExecStore(ps.DB()), newKVArtifactStore(), renderer,
				reports.NewPGDeliveryStore(ps.DB()))
			srv.reportPipeline.Start(ctx)
		} else {
			srv.reports.Start(ctx)
		}
	}
	// RCA auto-ticketing (#78 P3): the sweeper enqueues policy-passing correlation
	// objects → the outbox worker drains them to ServiceNow. Opt-in + default-off
	// (FEATURE_RCA_TICKETING) so external ticketing never runs unasked, and it
	// never blocks correlation. The conn resolver reads each tenant's OWN ITSM
	// connection (a tenant can only ticket via its own ServiceNow).
	if os.Getenv("FEATURE_RCA_TICKETING") == "true" {
		resolve := func(_ context.Context, tenant, system string) (ticketing.SystemConfig, bool, error) {
			if srv.itsmCfg == nil {
				return ticketing.SystemConfig{}, false, nil
			}
			cfg, ok := srv.itsmCfg.SystemConfigFor(tenant, system)
			return cfg, ok, nil
		}
		tw := ticketing.NewWorker(srv.ticketing, resolve, func(msg string, fields map[string]any) { logWarn("ticketing", msg, fields) }, func(msg string, fields map[string]any) { logError("ticketing", msg, fields) })
		workers.start("ticketing-worker", func() {
			tw.Run(ctx, durationOr("RCA_TICKETING_WORKER_INTERVAL", 15*time.Second))
		})
		srv.ticketingRunning.Store(true)
		ts := newTicketSweeper(srv, srv.ticketing)
		workers.start("ticketing-sweeper", func() {
			ts.Run(ctx, durationOr("RCA_TICKETING_SWEEP_INTERVAL", 60*time.Second))
		})
		// Inbound state sync (#84): poll each live ticket's ServiceNow state back and
		// append the human-phase lifecycle events (acknowledged/resolved/closed/…) the
		// incident time-decomposition renders. Self-dormant when no connection is set.
		sy := ticketing.NewStateSyncer(srv.ticketing, resolve)
		workers.start("ticketing-inbound-sync", func() {
			sy.Run(ctx, durationOr("RCA_TICKETING_INBOUND_INTERVAL", 45*time.Second))
		})
		logInfo("ticketing", "RCA auto-ticketing enabled", nil)
	}
	// Cloud signal notifications (Wave 4 #12 slice 1): page/message the owning
	// tenant when a cloud correlation object OPENS, through that tenant's OWN
	// RCA Slack/PagerDuty lanes (itsmConfigStore). Opt-in + default-off; a
	// tenant with no configured lane is an honest no-op.
	if os.Getenv("FEATURE_CLOUD_SIGNAL_NOTIFICATIONS") == "true" {
		resolveNotify := func(tenant string) []cloudNotifyTarget {
			if srv.itsmCfg == nil {
				return nil
			}
			return rcaNotifyTargets(srv.itsmCfg, tenant)
		}
		cn := newCloudNotifySweeper(srv, resolveNotify)
		workers.start("cloud-notify-sweeper", func() {
			cn.Run(ctx, durationOr("CLOUD_NOTIFY_INTERVAL", 60*time.Second))
		})
		logInfo("cloud", "cloud signal notifications enabled", nil)
	}
	// NMS controller polling (#95 P3b): each enabled integration polls on its
	// own interval; the tick only re-evaluates due-ness. Non-nil only when
	// FEATURE_NMS_INTEGRATIONS=true.
	if srv.nms != nil {
		workers.start("nms-scheduler", func() { srv.nms.Run(ctx, durationOr("NMS_POLL_TICK", 30*time.Second)) })
		workers.start("nms-device-resolver", func() { srv.runNMSDeviceResolver(ctx) })
		logInfo("nms", "NMS integration scheduler enabled", nil)
	}
	// Active Verification auto-trigger (RCA spec item 8): watches suspected-tier
	// cases in opted-in tenants; bounded per tick, deduped per case (cooldown).
	if srv.verifyFeatureOn() {
		workers.start("verify-loop", func() { srv.verifyLoop(ctx, verifyScanInterval()) })
		logInfo("verify", "active-verification trigger enabled", nil)
	}
	workers.start("ws-broadcaster", func() { srv.startBroadcaster(ctx.Done()) })
	workers.start("ws-alert-watcher", func() { srv.watchAlertsForBroadcast(ctx) })
	// F-25: the failed-login map had no deletion path at all — a username spray
	// filled it permanently and lockout then failed OPEN for every account not
	// already tracked. The janitor is what keeps the cap reachable.
	workers.start("login-throttle-janitor", func() { srv.loginThrottle.RunJanitor(ctx) })
	// The by-value log scrubber follows credential changes made on another
	// replica, or by a path that does not call credScrubRefresh.
	workers.start("credscrub-refresh", func() {
		srv.credScrub.Run(ctx, time.Minute, func(err error) {
			logError("credscrub", "configured SNMP communities could not be re-read; the previous set stays in force", errf(err))
		})
	})
	// Multi-instance cache coherence for the cached-by-design stores: refresh
	// API keys + SNMP creds from the shared backend so a revoke/rotate on another
	// replica converges here (no-op for the single-writer file backend).
	srv.startCredCacheReload(ctx)
	srv.startTopologyReconciler(ctx)          // #77: keep the persistent topology graph fresh
	srv.startIncidentTimeMetricsBackfill(ctx) // #84: persist phase-metric snapshots (incl. seam_type)
	// ── #69 P2 (one contiguous block): service flow rollup + PBH V1 baselines ──
	// Both opt-in + default-off. The rollup worker materializes per-service
	// per-minute flow attribution WITHOUT an MV over the policy-protected flows
	// table (svc_rollup_worker.go); the baseline precompute feeds the
	// hour-of-week tier of the path-health cascade (path_health_baselines.go).
	if os.Getenv("FEATURE_SVC_FLOW_ROLLUP") == "true" {
		srv.startSvcFlowRollup(ctx)
	}
	if os.Getenv("FEATURE_PATH_BASELINES") == "true" {
		srv.startPathBaselinePrecompute(ctx)
	}
	// Tracker 337 N-H6 PR 2: the hourly roll-up behind Iris's seasonal
	// baselines (path_health_baselines.go, internal/seriesroll). Opt-in.
	if os.Getenv("FEATURE_SEASONAL_ROLLUP") == "true" {
		if run := srv.seasonalRollupRunner(ctx); run != nil {
			workers.start("seasonal-rollup", run) // drained at shutdown: an hour's write is not abandoned
		}
	}

	mux := http.NewServeMux()
	srv.routes(mux)

	handler := withCORS(srv.corsAllowed, withLogging(withBodyLimit(maxRequestBodyBytes(), srv.withAuth(srv.withAudit(mux)))))

	// Internal CA bootstrap (#18 phase 2). When TLS_INTERNAL_CA=true, self-issue
	// the API server + nginx client SVIDs and the CA bundle (CA key sealed by the
	// Vault) BEFORE the TLS server reads its cert paths. No-op otherwise.
	caMgr, err := bootstrapInternalCA(srv.vault)
	if err != nil {
		log.Fatalf("internal CA: %v", err)
	}
	// The CA has now written the trust bundle (and the API/nginx SVIDs), so the
	// internal-backend transport can be built for real. On the first boot of a
	// TLS-enabled deployment the earlier call deferred (backend_client.go);
	// this one fails closed exactly as it always did.
	if err := initBackendTransport(); err != nil {
		log.Fatalf("backend TLS (post-CA): %v", err)
	}

	// Opt-in TLS/mTLS (#18). Fail closed: a configured-but-broken cert/CA aborts
	// boot. Dormant (plaintext, nginx terminates ingress) when unset.
	tlsSrv, err := buildTLSServer()
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	srv.tlsSrv = tlsSrv

	// SEC-019.1: served-certificate expiry prober. The 2026-08-05 incident:
	// disk SVIDs were fresh (the reissue loop works) while clickhouse and
	// postgres SERVED expired copies loaded at their last start — invisible
	// until every client failed. Watch the wire, not the disk. Dormant on
	// the plaintext baseline, active whenever the internal mesh is
	// configured; a malformed endpoint override fails boot (a typo that
	// silently un-watches an endpoint is this feature's own failure mode).
	if os.Getenv("TLS_INTERNAL_CA") == "true" ||
		strings.TrimSpace(envOr("TLS_BACKEND_CA_FILE", os.Getenv("TLS_CLIENT_CA_FILE"))) != "" {
		// Present the api's client SVID (when it has one) so mTLS endpoints
		// see a completed handshake rather than a refused one every sweep —
		// see tlsprobe's file comment (2026-10-31: permanent syslog_in error).
		prober, err := tlsprobe.New(os.Getenv("TLS_PROBE_ENDPOINTS"),
			func(msg string, fields map[string]any) { logWarn("tls", msg, fields) },
			tlsprobe.WithClientCertificate(backendClientCertificate()))
		if err != nil {
			log.Fatalf("tls peer prober: %v", err)
		}
		srv.tlsPeerProber = prober
	}

	httpSrv := newAPIServer(addr, handler)
	if tlsSrv != nil {
		httpSrv.TLSConfig = tlsSrv.config
		httpSrv.Handler = hsts(handler) // HSTS only when actually serving TLS
		// Count + structure-log handshake failures instead of the default logger.
		httpSrv.ErrorLog = log.New(handshakeErrLog{tlsSrv.metrics}, "", 0)
		// Tracked (not bare safeGo): both loops select on ctx.Done and the reissue
		// loop REWRITES cert/key files — abandoning it mid-write is how a restart
		// finds a truncated key.
		workers.start("tls-cert-reloader", func() {
			tlsSrv.reloader.WatchInterval(ctx, tlsSrv.interval, func(e error) {
				logError("tls", "cert reload", errf(e))
			})
		})
	}
	// Periodic SVID re-issue (#18 phase 4): re-mint + rewrite the API/nginx/mesh
	// certs at ~half the TTL. This is gated on the CA being active (caMgr != nil),
	// NOT on THIS API serving TLS (tlsSrv != nil) — the two are independent env
	// conditions. When TLS_INTERNAL_CA=true but the API sits behind a TLS-
	// terminating nginx (no TLS_CERT_FILE, so tlsSrv == nil), the CA still mints
	// SVIDs for nginx/clickhouse/postgres at boot; nesting the reissue loop under
	// tlsSrv left those certs un-renewed, so the whole mesh expired at the SVID
	// TTL (~24h) with no rotation. The loop rewrites the cert FILES on disk; each
	// consumer reloads its own.
	if caMgr != nil {
		workers.start("tls-svid-reissue", func() { caMgr.startReissueLoop(ctx) })
	}
	if srv.tlsPeerProber != nil {
		workers.start("tls-peer-probe", func() { srv.tlsPeerProber.Run(ctx) })
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		if tlsSrv != nil {
			log.Printf("netops-api %s listening on %s (TLS, mTLS=%v)", version, addr, tlsSrv.mtls)
			// Certs are supplied by the reloader's GetCertificate, so the file args
			// are intentionally empty.
			if err := httpSrv.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed {
				log.Fatalf("https server: %v", err)
			}
			return
		}
		log.Printf("netops-api %s listening on %s", version, addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server: %v", err)
		}
	}()

	select {
	case <-stop:
		logInfo("shutdown", "shutdown requested", nil)
	case <-srv.restart.C:
		// Features page "restart to apply": the same graceful path; Run
		// returns, the process exits 0 and its supervisor starts it again.
		logInfo("shutdown", "restart requested from the Features page", nil)
	}
	// Order matters: stop accepting/finish in-flight HTTP first, THEN cancel the
	// workers' context, THEN wait for them. Cancelling before the drain (and not
	// waiting at all) is what abandoned in-flight ticketing/report/incident
	// writes on every deploy.
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), durationOr("HTTP_SHUTDOWN_TIMEOUT", 10*time.Second))
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logError("shutdown", "http graceful shutdown", errf(err))
	}
	cancel()
	// BGP-DEPTH-BEGIN — the feed's pollers run on their own contexts (they are
	// started lazily per tenant, long after this ctx was built), so they need an
	// explicit stop or they would keep making outbound calls during shutdown.
	if srv.bgpFeed != nil {
		srv.bgpFeed.Stop()
	}
	// BGP-DEPTH-END
	drainTimeout := durationOr("WORKER_DRAIN_TIMEOUT", 15*time.Second)
	if stuck := workers.drain(drainTimeout); len(stuck) > 0 {
		// Name them. "did not drain" with no names cannot be acted on, and the
		// bounded wait means shutdown continues regardless — so this line is the
		// only record that a tracked worker was cut short.
		logWarn("shutdown", "background workers did not drain before timeout — their in-flight work was cut short",
			map[string]any{"workers": stuck, "count": len(stuck), "timeout": drainTimeout.String()})
	} else {
		logInfo("shutdown", "tracked background workers drained", map[string]any{"timeout": drainTimeout.String()})
	}
	// Everything else is cancel-only: stopped by the context cancel above, never
	// waited for. Stated explicitly so the drain above is not read as "all
	// background work finished" — it never covered these (see cancelOnlyWorkers).
	if names := cancelOnlyWorkers(); len(names) > 0 {
		logInfo("shutdown", "cancel-only subsystems were signalled but NOT waited for",
			map[string]any{"subsystems": names, "count": len(names)})
	}
	// Ultra 9: the device store persists tombstone hit-recency on a TTL-derived
	// cadence; the shutdown flush drains the last un-persisted window, so a
	// restart never mistakes a continuously-hit suppression for an expired one.
	// After the worker drain above, the pollers that record hits have stopped.
	srv.devStore.Close()
	// F-22: drain queued notifications last. A deploy during an incident used to
	// kill the fan-out goroutines mid-send; the pages simply never arrived.
	if srv.notifier != nil {
		if d := srv.notifier.QueueDepth(); d > 0 {
			logWarn("shutdown", "notifications still queued at shutdown", map[string]any{"queued": d})
		}
		srv.notifier.Close()
	}
	logInfo("shutdown", "goodbye", nil)
}

// runProber runs the active-measurement sidecar: only the probe collectors,
// nothing else. Targets come from env (STAMP_TARGETS / TRACEROUTE_TARGETS), so
// no device inventory / DB is needed.
func runProber() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Same mesh-client seam as the API process: the prober's probe-event
	// forwarders POST to the Vector ingest tier, which SEC-013 moves behind
	// TLS. Fail closed like the API does — a prober that silently downgraded
	// to a bare client would recreate the 2026-08-05 defect on its lane.
	if err := initBackendTransport(); err != nil {
		log.Fatalf("prober backend TLS: %v", err)
	}
	// The prober's collector-sample pushes authenticate to vmauth as
	// svc-prober from a mounted file (tracker 367 layer 1).
	if err := initBackendCredentials(); err != nil {
		log.Fatalf("prober backend credentials: %v", err)
	}
	collectors.SetMeshHTTPClient(backendHTTPClient)

	pool := collectors.NewPool(nil)
	// Path discovery and the STAMP sender follow the Features page: the api
	// publishes the resolved switches and the prober re-checks them every
	// CheckEvery, starting or stopping each collector without a restart. Every
	// doubt (channel unread, nothing published, stale record) reads OFF
	// (internal/probercontrol); with no channel at all the environment decides.
	// Signed records only (P3): an unsigned or badly-signed record, or no key
	// on this side, reads OFF.
	ring := probercontrol.KeyringFromEnv(os.Getenv, log.Printf)
	switches := probercontrol.NewReader(collectors.ControlKV{}, ring, os.LookupEnv, time.Now, log.Printf)
	// Tracker 475: the path sets this prober publishes are signed with the same
	// key; the api refuses an unsigned or badly signed set.
	collectors.Paths.SetSealer(collectors.NewPathSealer(ring))
	for name, sw := range map[string]string{"traceroute": probercontrol.EnvTraceroute, "stamp-sender": probercontrol.EnvActiveProbe} {
		if err := pool.Gate(name, func(ctx context.Context) (bool, string) {
			d := switches.Decide(ctx, sw)
			return d.On, string(d.Reason)
		}, probercontrol.CheckEvery); err != nil {
			log.Fatalf("prober: %v", err)
		}
	}
	pool.Enable("stamp-reflector", os.Getenv("FEATURE_STAMP_REFLECTOR") == "true")
	pool.Enable("synthetics", os.Getenv("FEATURE_SYNTHETICS") == "true")
	pool.Enable("dem", envBool(dem.EnvFeatureFlag))
	pool.Enable("wan-echo", os.Getenv("FEATURE_WAN_ECHO") == "true")
	pool.Start(ctx)
	log.Printf("netops-prober %s started (active measurement only)", version)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Println("prober shutdown requested")
	cancel()
}

// routes wires every HTTP handler onto the supplied mux.
//
// The path layout is stable and matches what nginx routes to
// `/api/*` from the user-facing dashboard at port 8000.
func (s *server) routes(mux *http.ServeMux) {
	mux.HandleFunc("/admin/health", s.handleHealth)
	mux.HandleFunc("/admin/readyz", s.handleReadyz)
	mux.HandleFunc("/admin/version", s.handleVersion)
	// Security v1: read-only posture feed for the Security page (platform admin).
	mux.HandleFunc("/admin/security/posture", s.handleSecurityPosture)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/me", s.handleMe)
	mux.HandleFunc("/api/auth/change-password", s.handleChangePassword)
	mux.HandleFunc("/api/auth/password-policy", s.handlePasswordPolicy)
	mux.HandleFunc("/api/auth/refresh", s.handleRefresh)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/osd-gate", s.handleOSDGate)         // nginx auth_request target for /search + /netbox
	mux.HandleFunc("/api/auth/console-gate", s.handleConsoleGate) // SPA re-mints the embedded-console gate cookie
	// MFA (TOTP) for local accounts. /login completes the password→code challenge
	// (public); the rest are self-service (authed); mfa-reset is admin recovery.
	mux.HandleFunc("/api/auth/mfa/setup", s.handleMFASetup)
	mux.HandleFunc("/api/auth/mfa/activate", s.handleMFAActivate)
	mux.HandleFunc("/api/auth/mfa/disable", s.handleMFADisable)
	mux.HandleFunc("/api/auth/mfa/status", s.handleMFAStatus)
	mux.HandleFunc("/api/auth/mfa/login", s.handleMFALogin)
	mux.HandleFunc("/api/users/mfa-reset", s.handleMFAAdminReset)
	mux.HandleFunc("/api/auth/permissions", s.handlePermissions)
	// SSO (OIDC/SAML/LDAP via Keycloak) — config + Authorization Code flow.
	mux.HandleFunc("/api/auth/sso/config", s.handleSSOConfig)
	mux.HandleFunc("/api/auth/sso/login", s.handleSSOLogin)
	mux.HandleFunc("/api/auth/sso/callback", s.handleSSOCallback)
	mux.HandleFunc("/api/auth/oidc/config", s.handleOIDCConfig)
	mux.HandleFunc("/api/auth/sso/idp", s.handleSSOIdPList)  // platform admin: configured IdPs + Keycloak ping
	mux.HandleFunc("/api/auth/sso/idp/", s.handleSSOIdPItem) // platform admin: {alias} CRUD + {alias}/test probe
	// TENANT-SIGNIN-BEGIN — per-tenant sign-in and SSO URLs (design §6.1, tracker 276).
	// The locator resolver the sign-in page calls (public), the tenant-admin half
	// of the connection store (§3a: own realm only), and the per-tenant SSO URLs
	// /t/{slug}/sso/{alias}/{callback,login} + their immutable /org/ twins. The
	// SPA itself is still served statically at /t/{slug} by nginx's history
	// fallback — only the sso sub-paths reach the api.
	mux.HandleFunc("/api/auth/locator", s.handleAuthLocator)
	mux.HandleFunc("/api/auth/sso/tenant-idp", s.handleTenantIdPList)
	mux.HandleFunc("/api/auth/sso/tenant-idp/", s.handleTenantIdPItem)
	mux.HandleFunc(tenantlocator.TenantPrefix, s.handleTenantSSO)
	mux.HandleFunc(tenantlocator.OrgPrefix, s.handleTenantSSO)
	// TENANT-SIGNIN-END
	mux.HandleFunc("/api/notify/itsm", s.handleITSMConfig) // ServiceNow/Jira config (platform-owner)
	mux.HandleFunc("/api/auth/methods", s.handleAuthMethods)
	mux.HandleFunc("/api/auth/ldap/login", s.handleLDAPLogin)
	// LICENCE-BEGIN — LDAP is in the owner's LOCKED Enterprise set. Only the
	// CONFIGURATION routes are gated, never /api/auth/ldap/login: core
	// authentication must stay reachable at every licence state, and gating a
	// login path would mean a lapsed licence could lock people out. An
	// unlicensed deployment cannot ENABLE or CHANGE LDAP; one that already has
	// it configured keeps signing in while the operator sorts the licence out.
	// Local accounts and OIDC are core and are never gated at all.
	mux.HandleFunc("/api/auth/ldap/config", s.licenceFeature(entitlement.FeatureLDAP, s.handleLDAPConfig))
	mux.HandleFunc("/api/auth/ldap/test", s.licenceFeature(entitlement.FeatureLDAP, s.handleLDAPTest))
	// LICENCE-END
	mux.HandleFunc("/api/auth/tacacs/login", s.handleTACACSLogin)
	mux.HandleFunc("/api/auth/tacacs/config", s.handleTACACSConfig)
	mux.HandleFunc("/api/auth/tacacs/test", s.handleTACACSTest)
	mux.HandleFunc("/api/auth/token-policy", s.handleTokenPolicy)
	// Features page (tracker 348): platform-global switches + restart-to-apply.
	mux.HandleFunc("/api/platform/features", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.featuresAPI().HandleFeatures(w, r)
	}))
	mux.HandleFunc("/api/platform/restart", s.elevatedOnly(func(w http.ResponseWriter, r *http.Request) {
		s.featuresAPI().HandleRestart(w, r)
	}))
	// Platform alerts (owner 2026-11-11): where the stack's OWN alerts go —
	// ntfy and/or Twilio SMS, by tier. Platform-global, requirePlatformAdmin;
	// changes and test sends step up like the Features page.
	mux.HandleFunc("/api/platform/alerting/host-route", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.platformAlertAPI().HandleRoute(w, r)
	}))
	mux.HandleFunc("/api/platform/alerting/host-route/test", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.platformAlertAPI().HandleTest(w, r)
	}))
	// Outbound network (2026-12-03): the proxy and the TLS-inspection CAs
	// every outbound feature uses, Test connection and Trust this CA.
	// Platform-global, requirePlatformAdmin on every route; changes, tests
	// and trusts step up like Features.
	mux.HandleFunc("/api/platform/outbound-network", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.egressAPI().HandleSettings(w, r)
	}))
	mux.HandleFunc("/api/platform/outbound-network/cas", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.egressAPI().HandleCAs(w, r)
	}))
	mux.HandleFunc("/api/platform/outbound-network/test", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.egressAPI().HandleTest(w, r)
	}))
	mux.HandleFunc("/api/platform/outbound-network/trust", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.egressAPI().HandleTrust(w, r)
	}))
	// Cross-origin access (tracker 439): which of a customer's app web
	// addresses may call the API from a browser (the real-user tag).
	// Platform-global, requirePlatformAdmin; a change steps up like Features.
	mux.HandleFunc("/api/platform/cors-origins", s.elevatedOnlyMutations(func(w http.ResponseWriter, r *http.Request) {
		s.corsAPI().Handle(w, r)
	}))
	// Security Policy engine (#24): catalog, effective-policy/simulator, per-scope
	// override editing. Admin-gated; system-scope writes are platform-owner only.
	mux.HandleFunc("/api/policy/catalog", s.handlePolicyCatalog)
	mux.HandleFunc("/api/policy/effective", s.handlePolicyEffective)
	mux.HandleFunc("/api/policy/documents", s.handlePolicyDocuments)
	mux.HandleFunc("/api/policy/document", s.handlePolicyDocument)
	mux.HandleFunc("/api/policy/validate", s.handlePolicyValidate)
	// Identity & access (admin-gated): users, roles, tenants, API keys.
	mux.HandleFunc("/api/users", s.handleUsers)
	mux.HandleFunc("/api/users/", s.handleUserByID)
	mux.HandleFunc("/api/sessions", s.handleSessions)     // admin: list live sessions
	mux.HandleFunc("/api/sessions/", s.handleSessionByID) // admin: revoke a session
	mux.HandleFunc("/api/roles", s.handleRoles)
	mux.HandleFunc("/api/roles/", s.handleRoleByID)
	mux.HandleFunc("/api/tenants", s.handleTenants)
	mux.HandleFunc("/api/tenants/", s.handleTenantByID)
	mux.HandleFunc("/api/orgs", s.handleOrgs)
	mux.HandleFunc("/api/orgs/", s.handleOrgByID)
	mux.HandleFunc("/api/onboard", s.handleOnboard)
	mux.HandleFunc("/api/onboard/snmp-config", s.handleGenerateSNMPConfig) // SNMP config generator // operator: org + first tenant (+SSO) in one audited step
	mux.HandleFunc("/api/regions", s.handleRegions)
	mux.HandleFunc("/api/regions/topology", s.handleRegionTopology)
	// STEP-UP (elevation providers, 2026-09-07): GRANTING a standing binding is
	// an elevated-only action when an elevation IdP is configured; listing and
	// REVOKING are never gated — see elevatedOnlyMutations. With no elevation
	// provider configured the wrapper is a pass-through, so this is additive.
	mux.HandleFunc("/api/bindings", s.elevatedOnlyMutations(s.handleBindings))
	mux.HandleFunc("/api/bindings/", s.handleBindingByID)
	// The caller's OWN elevated-access state (account menu countdown) and the
	// "step down" that ends it. Self-scoped: the principal is the token subject.
	mux.HandleFunc("/api/auth/elevation", s.handleElevation)
	mux.HandleFunc("/api/breakglass", s.handleBreakGlass)
	mux.HandleFunc("/api/breakglass/", s.handleBreakGlassByID)
	mux.HandleFunc("/api/scopes", s.handleMyScopes)
	mux.HandleFunc("/api/security-settings", s.handleSecuritySettings)
	mux.HandleFunc("/api/access/explain", s.handleAccessExplain)
	mux.HandleFunc("/api/apikeys", s.handleAPIKeys)
	mux.HandleFunc("/api/apikeys/", s.handleAPIKeyByID)
	// SNMP credential profiles (v1/v2c/v3) — infrastructure-gated.
	mux.HandleFunc("/api/snmp/options", s.handleSNMPOptions)
	mux.HandleFunc("/api/snmp/credentials", s.handleSNMPCreds)
	mux.HandleFunc("/api/snmp/credentials/", s.handleSNMPCredByID)
	mux.HandleFunc("/api/snmp/profiles", s.handleSNMPProfiles)
	mux.HandleFunc("/api/snmp/profiles/", s.handleSNMPProfileByID)
	mux.HandleFunc("/api/devices", s.handleDevices)
	// BGP Operations (item 10): tenant watchlist + remote-API data spine.
	mux.HandleFunc("/api/bgp/watchlist", s.handleBGPWatchlist)
	mux.HandleFunc("/api/bgp/resource", s.handleBGPResource)
	// BGP-DEPTH-BEGIN — item 10 depth: RPKI, ASPA (honest), geofeed, the AS-path
	// graph and the near-live update feed. Registered individually so each stays
	// visible to the route-isolation ledger; /api/bgp/rpki and /api/bgp/feed are
	// the per-tenant ones (watchlist-driven), the rest are public routing facts.
	mux.HandleFunc("/api/bgp/rpki", s.handleBGPRPKI)
	mux.HandleFunc("/api/bgp/aspa", s.handleBGPASPA)
	mux.HandleFunc("/api/bgp/geofeed", s.handleBGPGeofeed)
	mux.HandleFunc("/api/bgp/aspath-graph", s.handleBGPASPathGraph)
	mux.HandleFunc("/api/bgp/feed", s.handleBGPFeed)
	// BGP-DEPTH-END
	// BGP-WATCH-BEGIN — alerting (#10), the incident classes behind it (#5) and
	// the bogon listing (#1). All three are per-tenant DATA and are registered
	// individually so each stays visible to the route-isolation ledger; a nil
	// bgpWatchAPI (construction refused) answers 404 on all three.
	mux.HandleFunc("/api/bgp/alerts", s.bgpWatchAPI.HandleAlerts)
	mux.HandleFunc("/api/bgp/alerts/config", s.bgpWatchAPI.HandleAlertConfig)
	mux.HandleFunc("/api/bgp/alerts/baselines", s.bgpWatchAPI.HandleBaselines)
	mux.HandleFunc("/api/bgp/bogons", s.bgpWatchAPI.HandleBogons)
	// DEM-BEGIN — Digital Experience Monitoring (S17). Per-tenant data: the
	// module scopes every read and write to ONE concrete tenant and answers 404
	// for another tenant's target id.
	//
	// Registered UNCONDITIONALLY, and through *server methods rather than
	// bound method values on s.demAPI: a bound method value captures the
	// pointer AT REGISTRATION TIME, so a surface assembled after routes() runs
	// (which is what a test harness does) would be permanently unreachable. The
	// module's handlers nil-check their receiver and answer 404, so a
	// construction failure is a 404 and never an unscoped read.
	//
	// Registered as LITERALS, not as the dem.*Path constants: the route
	// isolation ledger's scanner reads these strings out of this file, and a
	// route it cannot see is a route nobody classified.
	// TestDEMRouteLiteralsMatchTheModuleConstants pins that they still agree.
	mux.HandleFunc("/api/dem/targets", s.handleDEMTargets)
	mux.HandleFunc("/api/dem/targets/", s.handleDEMTargetItem) // GET|PUT|DELETE {id}
	mux.HandleFunc("/api/dem/experience", s.handleDEMExperience)
	// The causality surface (internal/dem/experience). Same registration
	// discipline as above: literals so the isolation ledger's scanner can see
	// them, *server methods so a surface assembled after routes() runs is still
	// reachable, and a nil surface answers 404 rather than reading unscoped.
	mux.HandleFunc("/api/dem/overview", s.handleDEMOverview)
	mux.HandleFunc("/api/dem/incidents", s.handleDEMIncidents)
	mux.HandleFunc("/api/dem/incidents/", s.handleDEMIncidentItem) // {id}[/evidence|/timeline|/path]
	mux.HandleFunc("/api/dem/journeys", s.handleDEMJourneys)
	mux.HandleFunc("/api/dem/journeys/", s.handleDEMJourneyItem) // GET|PUT|DELETE {id}
	mux.HandleFunc("/api/dem/synthetics/coverage", s.handleDEMCoverage)
	mux.HandleFunc("/api/dem/changes", s.handleDEMChanges)
	mux.HandleFunc("/api/dem/data-health", s.handleDEMDataHealth)
	// The experience-event INGEST lane (tracker 254). Write-only, and gated by
	// demIngestAuthz rather than the operator write gate: the producer is a
	// first-party RUM snippet whose credential must be assumed public.
	mux.HandleFunc("/api/dem/events", s.handleDEMEvents)
	mux.HandleFunc("/api/dem/business-events", s.handleDEMBusinessEvents)
	// Real-user setup: which apps report real-user events, which went quiet.
	mux.HandleFunc("/api/dem/rum/sources", s.handleDEMRUMSources)
	// DEM-END
	// BGP-WATCH-END
	// Routing-protocol diagnostics (Troubleshooting item 7).
	mux.HandleFunc("/api/troubleshoot/protocol-diagnostics/catalog", s.handleProtocolDiagCatalog)
	mux.HandleFunc("/api/troubleshoot/protocol-diagnostics/analyze", s.handleProtocolDiagAnalyze)
	mux.HandleFunc("/api/troubleshoot/protocol-diagnostics/collect", s.handleProtocolDiagCollect)
	// The "Send to TAC" bundle. The handler, its validation path and its tests
	// have always existed and the file header + openapi.go have always
	// documented the route — it was simply never registered, so a documented
	// endpoint 404'd (QA 2026-09-03, D-12). Registering it is the honest fix:
	// the alternative (deleting the documentation) would take away the only way
	// to export a capture no signature could explain, which is the case the
	// feature exists for.
	mux.HandleFunc("/api/troubleshoot/protocol-diagnostics/export", s.handleProtocolDiagExport)
	// TAC-ROUTES-BEGIN — the TAC escalation pack (protocol_diagnostics.go,
	// internal/tac). Each route is registered INDIVIDUALLY so it stays visible
	// to the route-isolation ledger; a nil tacService (embedded data failed to
	// load) answers 503 on all six. The {id} wildcard is matched ahead of the
	// broader "/api/incidents/" prefix by the mux's own specificity rule.
	mux.HandleFunc("/api/incidents/{id}/tac", s.handleTACState)
	mux.HandleFunc("/api/incidents/{id}/tac/classify", s.handleTACClassify)
	mux.HandleFunc("/api/incidents/{id}/tac/plan", s.handleTACPlan)
	mux.HandleFunc("/api/incidents/{id}/tac/collect", s.handleTACCollect)
	mux.HandleFunc("/api/incidents/{id}/tac/bundle", s.handleTACBundle)
	// One collected command's output, as collected and as the tenant's output
	// views shape it (internal/tac/outputview.go). A read: infrastructure:read,
	// the bundle's own gate, audited with the sensitive tag.
	mux.HandleFunc("/api/incidents/{id}/tac/output", s.handleTACOutput)
	// Opening a vendor case ships a redacted bundle of a customer's diagnostics
	// to a third party — the archetypal action an "extreme secure environment"
	// wants behind a second identity provider, so it is elevated-only.
	mux.HandleFunc("/api/incidents/{id}/tac/case", s.elevatedOnly(s.handleTACCase))
	// The ONE ACTION (owner, 2026-09-06: "open the case with one or two
	// clicks"). Three routes, two of them clicks: escalate starts the whole
	// escalation and sends NOTHING, prepare renders the single confirmation
	// screen and sends NOTHING, confirm is the only one that can cause a case to
	// exist — so it carries the same elevated gate the case route does. refresh
	// is the operator's "Refresh now", floored at 60 s per case so a person
	// cannot be the thing that trips a vendor's rate limit.
	mux.HandleFunc("/api/incidents/{id}/tac/escalate", s.handleTACEscalate)
	mux.HandleFunc("/api/incidents/{id}/tac/escalate/prepare", s.handleTACEscalatePrepare)
	mux.HandleFunc("/api/incidents/{id}/tac/escalate/confirm", s.elevatedOnly(s.handleTACEscalateConfirm))
	// Dry run: authenticate against the configured endpoint with the stored
	// credential and describe the exact request a submit would make, secrets
	// redacted, creating NOTHING. It is what a customer runs the day they bring
	// credentials, instead of finding out during an outage.
	mux.HandleFunc("/api/incidents/{id}/tac/escalate/dry-run", s.handleTACEscalateDryRun)
	mux.HandleFunc("/api/incidents/{id}/tac/case/refresh", s.handleTACCaseRefresh)
	// The vendor-coverage view behind Iris → Knowledge: version-pinned reference
	// data, identical for every tenant, revealing no tenant's devices.
	mux.HandleFunc("/api/troubleshoot/tac/knowledge", s.handleTACKnowledge)
	// The case connectors as the CALLER'S tenant sees them, with no incident:
	// Administration → Ticket delivery reads this to show what each vendor path
	// can do and what it still needs.
	mux.HandleFunc("/api/tac/connectors", s.handleTACConnectors)
	// The tenant's TAC ROUTING record — contact, per-vendor route, per-dialect
	// preferred capture, and the vendor contracts a case is entitled with. It is
	// PER-TENANT DATA (a customer's own support agreement), so the gate is
	// requirePerm + a tenant filter, never requirePlatformAdmin.
	mux.HandleFunc("/api/tac/routing", s.handleTACRouting)
	// And the SETTINGS behind that list: the four routes a customer brings its
	// own Jira / ServiceNow / Cisco / Juniper / SMTP credentials through
	// (internal/ticketing/caseconn_http.go). Until they existed the store had a
	// reader and no writer, so every connector read "Not configured" forever.
	//
	// The adapter is wired HERE, beside the registration, for the same reason
	// the pipeline debugger's UI host is (package_growth_guard_test.go): the
	// escalation adapter block in protocol_diagnostics.go is at its ceiling, and
	// the decisions this surface makes — the per-connector form, the write-only
	// secret merge, the read-only probe — are all in internal/ticketing where
	// they belong. What is left is the gate mapping and the response writers.
	//
	// The gate is the TEMPLATE gate: connector credentials are the same class of
	// per-tenant operator data, so there is one mapping and not two. A TEST is a
	// WRITE gate — it spends the tenant's credential against a vendor.
	if connAPI, cerr := ticketing.NewTACConnectorAPI(ticketing.TACConnectorAPIDeps{
		Authz: func(w http.ResponseWriter, r *http.Request, gate ticketing.ConnectorGate) (ticketing.ConnectorPrincipal, bool) {
			tgate := tac.TemplateGateRead
			if gate == ticketing.ConnectorGateWrite {
				tgate = tac.TemplateGateWrite
			}
			p, ok := s.tacTemplateAuthz(w, r, tgate)
			return ticketing.ConnectorPrincipal{Tenant: p.Tenant, Cross: p.Cross, Subject: p.Subject}, ok
		},
		Store:    func() *ticketing.TACConnectorStore { return s.tacConnectors },
		Registry: ticketing.DefaultCaseConnectorRegistry(),
		Resolve:  s.tacConnectorConfig,
		// Both trails: the package's own structured line (§10) and the platform
		// audit ledger an admin actually reads. A credential change is recorded
		// whether it landed or was refused.
		Audit: ticketing.CaseAuditSinkFunc(func(e ticketing.CaseAuditEvent) {
			ticketing.DefaultCaseAuditSink().RecordCaseAction(e)
			if s.audit == nil {
				return
			}
			// A PROBE always answers, whatever the vendor said: its outcome
			// belongs in the detail, not in an HTTP status the request never
			// carried. Only a refused WRITE is a denial.
			probe := strings.HasPrefix(e.Detail, "test")
			method := http.MethodPut
			switch {
			case e.Detail == "remove":
				method = http.MethodDelete
			case probe:
				method = http.MethodPost
			}
			status, decision := http.StatusOK, "allow"
			if e.Result != "ok" && !probe {
				status, decision = http.StatusBadRequest, "deny"
			}
			detail := map[string]any{"action": "tac_connector_" + e.Detail, "sensitive": true,
				"connector": e.Connector, "vendor": e.Vendor, "result": e.Result}
			if e.Error != "" {
				detail["error"] = e.Error
			}
			s.audit.Record(AuditEvent{
				Actor: e.Actor, Tenant: e.TenantID, Method: method,
				Path: "/api/tac/connectors/" + e.Connector, Status: status, Decision: decision,
				Detail: detail,
			})
		}),
		WriteJSON:  writeJSON,
		WriteError: writeError,
		Now:        func() time.Time { return time.Now().UTC() },
	}); cerr != nil {
		logError("tac", "the case-connector settings surface could not be wired — the routes will answer 404", errf(cerr))
	} else {
		s.tacConnectorAPI = connAPI
	}
	mux.HandleFunc("/api/tac/connectors/{id}", s.tacConnectorAPI.HandleConnectorItem)
	mux.HandleFunc("/api/tac/connectors/{id}/test", s.tacConnectorAPI.HandleConnectorTest)
	// The per-tenant COMMAND TEMPLATES (tracker 250): the sets a NOC admin saves
	// per vendor dialect and loads into the review step. Registered as LITERALS,
	// not as the tac.*Path constants, because the route-isolation ledger's
	// scanner reads these strings out of this file and a route it cannot see is
	// a route nobody classified. The two literal leaves are registered ahead of
	// the {id} pattern for the reader's benefit only — net/http already gives a
	// literal segment precedence over a wildcard.
	mux.HandleFunc("/api/tac/templates", s.handleTACTemplates)
	mux.HandleFunc("/api/tac/templates/defaults", s.handleTACTemplateDefaults)
	mux.HandleFunc("/api/tac/templates/validate", s.handleTACTemplateValidate)
	mux.HandleFunc("/api/tac/templates/", s.handleTACTemplateItem) // GET|PUT|DELETE {id}
	// CAPTURES (docs/design/TAC_CAPTURES_2026-09-06.md): a capture is a named
	// list of commands, and a saved one IS a template — same store, same RLS
	// policy, same isolation model. The subtree serves the `upload` verb and one
	// capture by id; Go dispatches on the prefix, so the parser and the id read
	// share one registration and one place a scoping bug could live.
	mux.HandleFunc("/api/tac/captures", s.handleTACCaptures)
	mux.HandleFunc("/api/tac/captures/", s.handleTACCaptureSubtree) // /upload · GET {id}
	// The LEARNING BACKLOG (tracker 243). Per-tenant data, scoped like the
	// templates: requirePerm(infrastructure) + the tenant filter, never
	// platform admin. The subtree handler routes /candidates, /candidates/{id}
	// and /export; Go dispatches on the prefix, so a second registration would
	// not narrow it.
	mux.HandleFunc("/api/tac/learning", s.handleTACLearning)
	mux.HandleFunc("/api/tac/learning/", s.handleTACLearningSubtree)
	// OUTPUT VIEWS (Iris AI design §5.3, internal/outputshape): how a captured
	// show command's output reads for this tenant. Per-tenant data scoped like
	// the templates (the same gate mapping). The subtree serves one view by id
	// and the `preview` verb, which applies an UNSAVED view to pasted text and
	// stores nothing.
	mux.HandleFunc("/api/tac/output-views", s.handleOutputViews)
	mux.HandleFunc("/api/tac/output-views/", s.handleOutputViewItem) // /preview · GET|PUT|DELETE {id}
	// TAC-ROUTES-END
	// IGP-MONITORING-BEGIN — OSPF/IS-IS advanced monitoring (Project 4 D item
	// 11, internal/igpmon). READ-ONLY over telemetry the platform already
	// collects; every response carries an honest coverage block. Each route is
	// registered individually so it stays visible to the route-isolation ledger;
	// a nil igpAPI (construction refused) answers 404 on all six.
	if api, err := s.buildIGPMon(); err != nil {
		logError("igpmon", "OSPF/IS-IS monitoring could not be wired — the routes will answer 404", errf(err))
	} else {
		s.igpAPI = api
	}
	igp := s.igpAPI.Handler()
	mux.HandleFunc("/api/protocols/ospf/adjacencies", igp)
	mux.HandleFunc("/api/protocols/ospf/summary", igp)
	mux.HandleFunc("/api/protocols/ospf/health", igp)
	mux.HandleFunc("/api/protocols/isis/adjacencies", igp)
	mux.HandleFunc("/api/protocols/isis/summary", igp)
	mux.HandleFunc("/api/protocols/isis/health", igp)
	// IGP-MONITORING-END
	// BMP-BEGIN — the live BGP feed (internal/bmp). Each route is registered
	// individually so it stays visible to the route-isolation ledger; a nil
	// bmpAPI (FEATURE_BMP off, or construction refused) answers 404 on all
	// three, so a flag-off deployment does not even enumerate the feature.
	bmpH := s.bmpAPI.Handler()
	mux.HandleFunc("/api/bgp/bmp/sessions", bmpH)
	mux.HandleFunc("/api/bgp/bmp/updates", bmpH)
	mux.HandleFunc("/api/bgp/bmp/stats", bmpH)
	// BMP-END
	// VMALERT-WEBHOOK-BEGIN — the vmalert delivery path (internal/alertwebhook).
	// SUBTREE pattern: vmalert's -notifier.url is an Alertmanager BASE url and
	// the notifier appends /api/v2/alerts, so the real request is
	// POST /api/internal/vmalert/api/v2/alerts. The handler pins that exact
	// suffix and 404s everything else in the subtree.
	//
	// Registered ONLY when the receiver was built (VMALERT_WEBHOOK_TOKEN set):
	// fail-closed, so an unconfigured stack exposes no unauthenticated fan-out
	// and the mux answers 404 rather than enumerating the feature.
	if s.vmalertWebhook != nil {
		mux.HandleFunc("/api/internal/vmalert/", s.handleVMAlertWebhook)
	}
	// VMALERT-WEBHOOK-END
	// VRF-IFACES-BEGIN — per-device interfaces grouped by routing instance
	// (frontend-wave item 4, internal/ifgroup). READ-ONLY over telemetry the
	// platform already collects, in the DEVICE's own dialect (VRF /
	// routing-instance / VPRN / VPN instance). The route is more specific than
	// the "/api/devices/" subtree above it, so ServeMux prefers it; a failed
	// build leaves the route unregistered and "/api/devices/" answers 404 for
	// the path, which is the same dormant, never-unscoped outcome.
	if api, err := s.buildIfGroup(); err != nil {
		logError("ifgroup", "interfaces-by-routing-instance could not be wired — the route will answer 404", errf(err))
	} else {
		mux.HandleFunc("/api/devices/{id}/interfaces/by-vrf", api.Handler())
	}
	// VRF-IFACES-END
	// Port Intelligence (#94 P5) — enhances the Infrastructure surface (no new nav).
	mux.HandleFunc("/api/infrastructure/interfaces", s.handlePortInterfaces)
	mux.HandleFunc("/api/infrastructure/interfaces/", s.handlePortInterfaceDetail)
	mux.HandleFunc("/api/infrastructure/port-summary", s.handlePortSummary)
	mux.HandleFunc("/api/infrastructure/module-types", s.handleModuleTypes)
	mux.HandleFunc("/api/infrastructure/port-filter-options", s.handlePortFilterOptions)
	mux.HandleFunc("/api/infrastructure/port-signatures", s.handlePortSignatureCatalog)
	mux.HandleFunc("/api/devices/", s.handleDeviceByID)
	mux.HandleFunc("/api/collectors", s.handleCollectors)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/alerts/episodes", s.handleAlertEpisodes)                     // tenant-scoped episode list
	mux.HandleFunc("/api/alerts/episodes/", s.handleAlertEpisodeAction)               // POST {id}/(ack|assign|mute|snooze|notes)
	mux.HandleFunc("/api/alerts/maintenance-windows", s.handleMaintenanceWindows)     // tenant-scoped planned-work windows (item 121)
	mux.HandleFunc("/api/alerts/maintenance-windows/", s.handleMaintenanceWindowByID) // GET|PUT|DELETE {id}
	mux.HandleFunc("/api/pipeline/processors", s.handleProcessors)                    // per-tenant processor rules (item 121)
	mux.HandleFunc("/api/pipeline/processors/", s.handleProcessorByID)                // GET|PUT|DELETE {id} · POST preview
	mux.HandleFunc("/api/quarantine", s.handleQuarantineList)                         // F-11 D5: sealed-quarantine metadata list (platform-owner)
	mux.HandleFunc("/api/quarantine/reattribute", s.handleQuarantineReattribute)      // F-11 D5: unseal + re-inject (platform-owner + sensitive_data:admin)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/credentials", s.handleCredentials)
	// Feature availability only (no credential/integration posture) — any
	// authenticated user, so gating /api/credentials to the platform owner does
	// not silently hide optional UI surfaces. See handleFeatures.
	mux.HandleFunc("/api/features", s.handleFeatures)
	mux.HandleFunc("/api/discovery/refresh", s.handleDiscoveryRefresh)
	mux.HandleFunc("/api/discovery/config", s.handleDiscoveryConfig) // subnet-scan scope (platform-owner)
	// Tenant-owned discovery scans: write = platform owner, read = infra:read + tenant filter.
	mux.HandleFunc("/api/discovery/scopes", s.handleDiscoveryScopes)
	mux.HandleFunc("/api/discovery/scopes/", s.handleDiscoveryScopes)
	mux.HandleFunc("/api/automation/netbox", s.handleNetboxConfig)    // Source-of-Truth config (platform-owner)
	mux.HandleFunc("/api/automation/netbox/sync", s.handleNetboxSync) // GET status / POST reconcile-now
	mux.HandleFunc("/api/logs/search", s.handleLogsSearch)
	mux.HandleFunc("/api/logs/indices", s.handleLogsIndices)
	mux.HandleFunc("/api/logs/retention", s.handleLogsRetention) // retention floor: oldest visible log + exact total (tenant-scoped)
	// Logs summary tiles: severity counts over the search's own logsScope surface (tracker 387).
	mux.HandleFunc("/api/logs/severity-counts", s.handleLogsSeverityCounts)
	mux.HandleFunc("/api/logs/export", s.handleLogsExport)          // Mode B: whole result set (sync/async)
	mux.HandleFunc("/api/logs/export/rows", s.handleLogsExportRows) // Mode A: selected/loaded rows
	mux.HandleFunc("/api/exports/view/", s.handleExportView)        // token-authenticated (public)
	mux.HandleFunc("/api/exports/policy", s.handleExportPolicy)     // runtime export limits (admin/platform-owner)
	mux.HandleFunc("/api/exports/", s.handleExportStatus)           // async export status poll
	mux.HandleFunc("/api/flows/top", s.handleFlowsTopTalkers)
	mux.HandleFunc("/api/flows/topn", s.handleFlowsTopN)
	mux.HandleFunc("/api/probe/paths", s.handleProbePaths)
	mux.HandleFunc("/api/probe/targets/suggested", s.handleProbeTargetSuggestions) // Paths P3: the setup steps' picker
	mux.HandleFunc("/api/geomap", s.handleGeomap)
	mux.HandleFunc("/api/sites", s.handleSites)          // internal SoT sites: GET list / POST upsert
	mux.HandleFunc("/api/sites/", s.handleSiteByID)      // /api/sites/{slug}: PUT / DELETE
	mux.HandleFunc("/api/sot/import", s.handleSoTImport) // external SoT one-way import (sites / device→site)
	// Discovered sites (reported site ids): adoption preview / apply → SoT sites + bindings.
	mux.HandleFunc("/api/discovered-sites", s.handleDiscoveredSites)
	mux.HandleFunc("/api/discovered-sites/adopt", s.handleAdoptDiscoveredSites)
	// WAN circuits (#1): controller-style endpoint registry + topology policy.
	mux.HandleFunc("/api/wan/interfaces", s.handleWanInterfaces)          // per-WAN-interface table: util + circuit SLA + source
	mux.HandleFunc("/api/wan/endpoints", s.handleWanEndpoints)            // derived WAN endpoint registry (read)
	mux.HandleFunc("/api/wan/circuits", s.handleWanCircuits)              // derived circuit mesh (read)
	mux.HandleFunc("/api/wan/marks", s.handleWanMarks)                    // operator per-interface WAN marks: GET / PUT / DELETE
	mux.HandleFunc("/api/wan/policy", s.handleWanPolicy)                  // topology policy: GET / PUT (intent)
	mux.HandleFunc("/api/system/network", s.handleSystemNetwork)          // platform DNS + NTP settings (GET/PUT, platform-admin)
	mux.HandleFunc("/api/system/network/test", s.handleSystemNetworkTest) // resolve + NTP-offset probe
	// RCA auto-ticketing (#78 P3): incident-policy CRUD + simulator, tenant-scoped
	// outbox/audit observability. Per-correlation ticket actions ride the
	// /api/correlations/{id}/{tickets,ticket,ticket/sync} router (correlations.go).
	mux.HandleFunc("/api/incident-policies", s.handleIncidentPolicies)
	mux.HandleFunc("/api/incident-policies/", s.handleIncidentPolicyByID)
	mux.HandleFunc("/api/tickets/outbox", s.handleTicketsOutbox)
	mux.HandleFunc("/api/tickets/audit", s.handleTicketsAudit)
	mux.HandleFunc("/api/tickets/links", s.handleTicketsLinks)
	mux.HandleFunc("/api/flows/flags", s.handleFlowsFlags)
	mux.HandleFunc("/api/flows/coverage", s.handleFlowsCoverage)
	mux.HandleFunc("/api/flows/geo", s.handleFlowsGeo)
	mux.HandleFunc("/api/flows/by-proto", s.handleFlowsByProto)
	mux.HandleFunc("/api/flows/by-type", s.handleFlowsByType)
	mux.HandleFunc("/api/flows/timeseries", s.handleFlowsTimeseries)
	mux.HandleFunc("/api/flows/services", s.handleFlowsServices) // #69 P2: flow traffic per service
	// Tracker 400 (Flows page P2): link-level flow APIs over exact windows.
	mux.HandleFunc("/api/flows/links", s.handleFlowsLinks)
	mux.HandleFunc("/api/flows/links/series", s.handleFlowsLinkSeries)
	mux.HandleFunc("/api/flows/links/movers", s.handleFlowsLinkMovers)
	mux.HandleFunc("/api/flows/capacity", s.handleFlowsCapacity)
	// Tracker 401 (c): the sampling rate an operator declares per exporter.
	mux.HandleFunc("/api/flows/sampling", s.handleFlowsSampling)
	mux.HandleFunc("/api/topology/links", s.handleTopologyLinks) // LLDP-discovered adjacencies
	mux.HandleFunc("/api/topology/view", s.handleTopologyView)   // resolved renderer-agnostic TopologyView
	mux.HandleFunc("/api/topology/graph", s.handleTopologyGraph) // persistent reconciled graph (stable ids + stale)
	mux.HandleFunc("/api/topology/cloud", s.handleCloudTopology) // in-cloud VPC/VNet→subnet→route-table→gateway network
	mux.HandleFunc("/api/tunnels", s.handleTunnels)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/vulns", s.handleVulns) // #13: device OS × advisory feed
	// SECURITY-LANE-BEGIN — Advisories & Exposures: per-tenant vendor-advisory
	// matches (scoped) and the platform-global sync status (platform owner).
	mux.HandleFunc("/api/advisories", s.handleAdvisories)
	mux.HandleFunc("/api/advisories/detail", s.handleAdvisoryDetail)
	mux.HandleFunc("/api/advisories/device", s.handleAdvisoryDevice)
	mux.HandleFunc("/api/platform/advisory-sources", s.handleAdvisorySources)
	// SECURITY-LANE-END
	mux.HandleFunc("/api/compliance", s.handleCompliance) // #14: SoT drift + policy baselines

	// ── Security (CTEM) — Project 3 P3-API ──────────────────────────────────
	// Read surface over the per-tenant findings index plus the small mutable
	// control-plane state. Exact paths are registered BEFORE the /findings/
	// prefix so facets/trend win over the by-id route (net/http's ServeMux
	// prefers the longest registered pattern, and an exact path beats a prefix).
	// Every route is tenant-scoped through secapi's oslog.TenantIndexPattern +
	// oslog.TenantFilter chokepoint pair; see security_findings_isolation_test.go.
	// LICENCE-BEGIN — the findings LANE is the Team capability in the owner's
	// LOCKED commercial set (2026-09-04). Gated at the mux, not inside secapi,
	// for two reasons: the gate is a commercial concern and secapi is a read
	// API that must not learn about licensing, and the tenant-isolation tests
	// call these handlers DIRECTLY — so isolation keeps being tested at full
	// strength, licensed or not.
	//
	// Refusal is the structured 402 the SPA renders as an upgrade card, never a
	// broken page and never an empty list that reads as "you are clean".
	// Everything else on the security surface — posture, exposure stories,
	// hardening rules, frameworks, compliance — is UNGATED: the owner
	// locked "security findings", and the rest of the tiering plan is a
	// proposal, not a decision.
	mux.HandleFunc("/api/security/findings", s.licenceFeature(entitlement.FeatureSecurityFindings, s.secAPI.HandleFindings))
	mux.HandleFunc("/api/security/findings/facets", s.licenceFeature(entitlement.FeatureSecurityFindings, s.secAPI.HandleFacets))
	mux.HandleFunc("/api/security/findings/trend", s.licenceFeature(entitlement.FeatureSecurityFindings, s.secAPI.HandleTrend))
	mux.HandleFunc("/api/security/findings/", s.licenceFeature(entitlement.FeatureSecurityFindings, s.secAPI.HandleFindingByID))
	// LICENCE-END
	mux.HandleFunc("/api/security/posture", s.secAPI.HandlePosture)
	mux.HandleFunc("/api/security/rules", s.secAPI.HandleRules)
	// SEC-FRAMEWORKS-BEGIN
	// Per-tenant compliance framework selection (GET|PUT) and the scorecards
	// that follow from it. Both are per-tenant DATA: the read is scoped by the
	// same index-pattern + tenant-clause chokepoint, and the write takes the
	// per-tenant administration gate with the owner stamped from the token.
	mux.HandleFunc("/api/security/frameworks", s.secAPI.HandleFrameworks)
	mux.HandleFunc("/api/security/compliance", s.secAPI.HandleCompliance)
	// SECURITY OVERVIEW (internal/secoverview): one read-only aggregate over
	// the security read APIs, each read through THIS mux as the caller.
	mux.HandleFunc("/api/security/overview", s.securityOverviewHandler(mux))
	// SECURITY NOTIFICATIONS (N1, internal/secnotify): the policy view and the
	// caller's OWN tenant's notification episodes. Registered individually so
	// the route-isolation ledger sees each.
	mux.HandleFunc("/api/security/notifications/policy", s.handleSecNotifyPolicy)
	mux.HandleFunc("/api/security/notifications/episodes", s.handleSecNotifyEpisodes)
	mux.HandleFunc("/api/security/notifications/episodes/", s.handleSecNotifyEpisode) // GET {id} · POST {id}/ack
	// SEC-FRAMEWORKS-END
	// DEBUG-ROUTES-BEGIN
	// Pipeline debugger (design §4). requirePlatformAdmin on all four — a trace
	// reads one tenant's telemetry out of the shared stores and a log-level
	// change is stack-wide plumbing, so a tenant admin's full
	// administration:admin must NOT reach them (§3a rule 3). Every route is
	// audited by the withAudit chokepoint (all four are mutating or carry an
	// explicit pdAudit-style record) and body-capped inside the handlers.
	mux.HandleFunc("/api/debug/trace", s.debugAPI.HandleTrace)
	mux.HandleFunc("/api/debug/trace/", s.debugAPI.HandleTraceStatus)
	mux.HandleFunc("/api/debug/loglevel", s.debugAPI.HandleLogLevel)
	mux.HandleFunc("/api/debug/parsemarker", s.debugAPI.HandleParseMarker)
	mux.HandleFunc("/api/debug/stage/", s.debugAPI.HandleStage)
	// The session routes (W3, the in-GUI viewer) read the debugger's own output
	// directory: the index, one session, one MODULE LOG FILE and the redacted,
	// checksummed bundle. Same gate and the same audit as the rest of the
	// family, and for the same reason twice over — a module log file can carry
	// a tenant's own log line, so it is platform-admin material and every read
	// of one is recorded.
	mux.HandleFunc("/api/debug/sessions", s.debugAPI.HandleSessions)
	mux.HandleFunc("/api/debug/sessions/", s.debugAPI.HandleSession)
	// DEBUG-ROUTES-END
	// SECURITY-LANE-BEGIN
	s.registerSecurityLaneRoutes(mux)
	// SECURITY-LANE-END
	// DEVICE LOGINS — the read-only SSH login every device-reading feature uses
	// (backup, sync, diagnostics, TAC, packet capture). Routed whatever is
	// switched on: it is a device credential, not a config-backup setting.
	if s.configLoginAPI != nil {
		mux.HandleFunc("/api/config/backup-login", s.configLoginAPI.ServeHTTP)
	}
	// CONFIG-BACKUP-BEGIN
	if s.configDrift != nil {
		mux.HandleFunc("/api/config/drift", s.configDrift.HandleDriftList)
	}
	if s.configSyncSettingsAPI != nil {
		mux.HandleFunc("/api/config/sync-settings", s.configSyncSettingsAPI.ServeHTTP)
	}
	// CONFIG-BACKUP-END
	// Parser coverage (A6). /api/admin/parser/stats is platform-GLOBAL plumbing
	// (whole-process engine counters, not a tenant's rows) and takes the
	// platform-admin gate; the two /api/telemetry routes are per-tenant DATA,
	// read through oslog.TenantIndexPattern + TenantFilter. The propose route
	// APPLIES NOTHING — it returns a drafted catalog row as text.
	mux.HandleFunc("/api/admin/parser/stats", s.parserCov.HandleStats)
	mux.HandleFunc("/api/telemetry/unrecognized", s.parserCov.HandleUnrecognized)
	mux.HandleFunc("/api/telemetry/unrecognized/", s.parserCov.HandlePropose)

	mux.HandleFunc("/api/incidents", s.handleIncidents)     // GET list (tenant-scoped); POST opens one from an operator's own words
	mux.HandleFunc("/api/incidents/", s.handleIncidentByID) // GET {id}; POST {id}/ack|resolve|note|assign|…
	// seam.Seam inventory (#67 build ⑤): suggest→confirm→active lifecycle; the
	// correlation engine pulls ?state=active as its grounding targets.
	// Correlation Engine v2 objects — read-only inspector + replay proxy (#67).
	// Workload OIDC issuer trust material (Wave 4 #13) — anonymous BY DESIGN:
	// AWS/Azure/GCP fetch these to verify minted assertions; public keys +
	// static metadata only, never tenant data. 404 while the issuer is dormant.
	mux.HandleFunc("/.well-known/openid-configuration", s.handleWorkloadOIDCDiscovery)
	mux.HandleFunc("/.well-known/jwks.json", s.handleWorkloadJWKS)
	mux.HandleFunc("/api/correlations", s.handleCorrelations)
	mux.HandleFunc("/api/correlations/stats", s.handleCorrelationStats)                       // exact path wins over the prefix below
	mux.HandleFunc("/api/correlations/summary", s.handleCorrelationsSummary)                  // true window counts (total / tier / state) behind the page's stat chips
	mux.HandleFunc("/api/correlations/rca-reports", s.handleRcaReportsLibrary)                // #113 point 3: the management library — promoted real outages only (exact path wins over the /api/correlations/ prefix)
	mux.HandleFunc("/api/correlations/feedback/summary", s.handleRcaFeedbackSummary)          // Project 2 P7: windowed false-positive rate for the caller's tenant (exact path wins over the /api/correlations/ prefix)
	mux.HandleFunc("/api/correlations/undetermined-frequency", s.handleUndeterminedFrequency) // #80 signature-governance: ranked recurring undetermined gap-shapes
	mux.HandleFunc("/api/correlations/", s.handleCorrelationByID)
	// Service Path Graph (frozen contract §7): GET /api/rca/{correlation_id}/path —
	// the ORDERED spine. The backend decides hop order; the UI never computes it.
	mux.HandleFunc("/api/rca/", s.handleRcaPath)
	mux.HandleFunc("/api/events/feed", s.handleEventsFeed)
	mux.HandleFunc("/api/paths/health", s.handlePathsHealth)
	mux.HandleFunc("/api/reliability/rollups", s.handleReliabilityRollups)                    // RCA Time Intelligence reliability rollups (#84)
	mux.HandleFunc("/api/reliability/trends", s.handleReliabilityTrends)                      // bucketed phase-metric trends (#84)
	mux.HandleFunc("/api/reliability/chronic-offenders", s.handleReliabilityChronicOffenders) // recurring-object ranking (#84)
	mux.HandleFunc("/api/reliability/time-metrics", s.handleReliabilityTimeMetrics)           // persisted phase-metric snapshots: GET (tenant) / POST backfill (platform admin) (#84)
	mux.HandleFunc("/api/health/score", s.handleHealthScore)
	mux.HandleFunc("/api/metrics/forecast", s.handleMetricsForecast)
	mux.HandleFunc("/api/services", s.handleServices)
	mux.HandleFunc("/api/services/", s.handleServiceByID)
	mux.HandleFunc("/api/applications", s.handleApplications)
	mux.HandleFunc("/api/applications/", s.handleApplicationByID)
	// Which backend actually holds each registry's records, and can it serve
	// (tracker 245). The Registries page renders from this instead of assuming.
	mux.HandleFunc("/api/registries/status", s.handleRegistriesStatus)
	mux.HandleFunc("/api/appid/resolve", s.handleAppIDResolve)
	mux.HandleFunc("/api/appid/resolve/batch", s.handleAppIDResolveBatch) // #81 P3G client-side enrichment primitive
	mux.HandleFunc("/api/appid/status", s.handleAppIDStatus)
	mux.HandleFunc("/api/appid/fusion/status", s.handleFusionStatus)
	mux.HandleFunc("/api/appid/catalog", s.handleAppIDCatalog)
	mux.HandleFunc("/api/appid/catalog/", s.handleAppIDCatalogByID)
	mux.HandleFunc("/api/flows/apps", s.handleFlowsApps)
	mux.HandleFunc("/api/cloud/resources", s.handleCloudResources)
	// Wave 6 #20: single-resource read behind the permanent #/resource/cloud/{id}
	// detail page (cross-tenant / unknown id → the same 404).
	mux.HandleFunc("/api/cloud/resources/", s.handleCloudResourceByID)
	mux.HandleFunc("/api/cloud/identity-map", s.handleCloudIdentityMap)
	mux.HandleFunc("/api/cloud/apps", s.handleCloudApps)
	mux.HandleFunc("/api/cloud/attribution/coverage", s.handleCloudCoverage)
	// Cloud Network Overview roll-up (cloud-network-overview P1): provider →
	// region → VPC hierarchy + lateral seams, tenant-scoped.
	mux.HandleFunc("/api/cloud/network/overview", s.handleCloudNetworkOverview)
	// Business Service mapping + manual overrides (Azure optional-tags epic, 0024).
	mux.HandleFunc("/api/cloud/business-services", s.handleBusinessServices)
	mux.HandleFunc("/api/cloud/business-services/", s.handleBusinessServiceByID)
	mux.HandleFunc("/api/cloud/resource-mappings", s.handleResourceMappings)
	mux.HandleFunc("/api/cloud/resource-mappings/", s.handleResourceMappingByID)
	mux.HandleFunc("/api/cloud/ingestion", s.handleCloudIngestion)
	mux.HandleFunc("/api/cloud/app-rca", s.handleCloudAppRca)
	mux.HandleFunc("/api/cloud/health", s.handleCloudHealth)
	mux.HandleFunc("/api/cloud/changes", s.handleCloudChanges)
	mux.HandleFunc("/api/cloud/evidence", s.handleCloudEvidence)
	// Wave 5 #16: security-findings over the fidelity rollups, provider
	// incident/maintenance events, and the hybrid-seam telemetry read.
	mux.HandleFunc("/api/cloud/security", s.handleCloudSecurity)
	mux.HandleFunc("/api/cloud/provider-events", s.handleCloudProviderEvents)
	mux.HandleFunc("/api/cloud/seam-telemetry", s.handleCloudSeamTelemetry)
	mux.HandleFunc("/api/cloud/costs", s.handleCloudCosts)                          // daily provider-billed cost records (Wave 5 #18)
	mux.HandleFunc("/api/cloud/investigations/", s.handleCloudInvestigationChanges) // {id}/changes — change→incident correlation (Wave 4 #12)
	mux.HandleFunc("/api/cloud/service-map", s.handleCloudServiceMap)
	// Cloud metric charts (Wave 5 #14 slice 1): bounded VM query_range over the
	// caller's OWN inventory ids only (cross-tenant id → 404).
	mux.HandleFunc("/api/cloud/metrics/series", s.handleCloudMetricSeries)
	// Per-tenant SLOs / error budgets (Wave 5 #14 slice 2): defs in a tenant-
	// keyed file store, actuals measured from the status-check lane.
	mux.HandleFunc("/api/cloud/slos", s.handleCloudSLOs)
	// Per-tenant cloud monitor authoring (Wave 5 #14 slice 3).
	mux.HandleFunc("/api/cloud/monitors", s.handleCloudMonitors)
	mux.HandleFunc("/api/cloud/monitors/", s.handleCloudMonitorByID)
	// Cloud Connector framework (provider-neutral onboarding + lifecycle).
	mux.HandleFunc("/api/cloud/providers", s.handleCloudProviderCatalog)
	mux.HandleFunc("/api/cloud/connectors", s.handleCloudConnectors)
	mux.HandleFunc("/api/cloud/connectors/", s.handleCloudConnectorByID)
	// Per-tenant ingestion service surface (Wave 1 #2): the cloud-ingest poller
	// authenticates with a platform-realm ingest:cloud API key, discovers WHICH
	// connectors to poll, and obtains short-lived per-connector credentials.
	mux.HandleFunc("/api/cloud/ingest/connectors", s.handleCloudIngestConnectors)
	mux.HandleFunc("/api/cloud/ingest/connectors/", s.handleCloudIngestConnectorByID)
	mux.HandleFunc("/api/cloud/ingest/source-status", s.handleCloudIngestSourceStatus)
	mux.HandleFunc("/api/seams", s.handleSeams)
	mux.HandleFunc("/api/seams/", s.handleSeamByID)
	mux.HandleFunc("/api/seams/groups", s.handleSeamGroups)
	mux.HandleFunc("/api/seams/groups/", s.handleSeamGroupByID)
	mux.HandleFunc("/api/saved", s.handleSaved)
	mux.HandleFunc("/api/saved/", s.handleSavedByID)
	mux.HandleFunc("/api/search/global", s.handleGlobalSearch)
	// Wave 6 #20: the typed, tenant-scoped unified search (devices · cloud
	// resources · apps · accounts · correlation cases) behind the topbar/⌘K.
	mux.HandleFunc("/api/search", s.handleUnifiedSearch)
	mux.HandleFunc("/api/reports/runs", s.handleReportRuns)
	mux.HandleFunc("/api/reports/run", s.handleReportRunNow)
	mux.HandleFunc("/api/reports/channels", s.handleReportChannels)
	mux.HandleFunc("/api/reports/executions", s.handleReportExecutions)
	mux.HandleFunc("/api/reports/executions/", s.handleReportExecutionByID)
	mux.HandleFunc("/api/reports/preview", s.handleReportPreview)
	mux.HandleFunc("/api/reports/view/", s.handleReportView) // token-authenticated (public)
	mux.HandleFunc("/api/notify/smtp", s.handleSMTPConfig)
	mux.HandleFunc("/api/notify/smtp/test", s.handleSMTPTest)
	mux.HandleFunc("/api/notify/twilio", s.handleTwilioConfig)
	mux.HandleFunc("/api/notify/twilio/test", s.handleTwilioTest)
	mux.HandleFunc("/api/notify/ntfy", s.handleNtfyConfig)
	mux.HandleFunc("/api/notify/ntfy/test", s.handleNtfyTest)
	mux.HandleFunc("/api/notify/slack", s.handleSlackConfig)
	mux.HandleFunc("/api/notify/slack/test", s.handleSlackTest)
	mux.HandleFunc("/api/notify/pagerduty", s.handlePagerDutyConfig)
	mux.HandleFunc("/api/notify/pagerduty/test", s.handlePagerDutyTest)
	mux.HandleFunc("/api/notify/teams", s.handleTeamsConfig)
	mux.HandleFunc("/api/notify/teams/test", s.handleTeamsTest)
	mux.HandleFunc("/api/notify/sns", s.handleSNSConfig)
	mux.HandleFunc("/api/notify/sns/test", s.handleSNSTest)
	mux.HandleFunc("/api/notify/contact-points", s.handleContactPoints)
	mux.HandleFunc("/api/notify/contact-points/", s.handleContactPointByID)
	mux.HandleFunc("/api/notify/alert-contacts", s.handleAlertContacts)
	mux.HandleFunc("/api/notify/alert-contacts/", s.handleAlertContact) // GET/PUT/DELETE {id} · POST {id}/test
	mux.HandleFunc("/api/copilot/chat", s.handleCopilot)
	mux.HandleFunc("/api/copilot/config", s.handleCopilotConfig)
	mux.HandleFunc("/api/copilot/config/test", s.handleCopilotConfigTest)
	// Iris AI — application-aware NOC assistant (orchestrator + governed tools).
	mux.HandleFunc("/api/ai/ask", s.handleAIAsk)
	mux.HandleFunc("/api/settings/display", s.handleDisplaySettings)
	mux.HandleFunc("/api/settings/overview-default", s.handleOverviewDefault)  // team-default Overview dashboard (tenant_display.go)
	mux.HandleFunc("/api/settings/verification", s.handleVerificationSettings) // spec #8: active-verification opt-in + read-only SSH credential
	mux.HandleFunc("/api/settings/required-tags", s.handleRequiredTagsSettings)
	mux.HandleFunc("/api/settings/rca-window", s.handleRcaWindowSettings)
	mux.HandleFunc("/api/system/backup", s.dataProtect.HandleConfig)           // platform data-protection config + DR status
	mux.HandleFunc("/api/system/backup/snapshots", s.dataProtect.HandlePolicy) // #150: SM policy view/control (platform admin)
	// DATA-PROTECTION-BEGIN — the enterprise Data Protection surface
	// (internal/dataprotect). All platform-GLOBAL: requirePlatformAdmin,
	// writes audited on BOTH outcomes, category "platform" in
	// route_isolation_test.go.
	//
	// The subtree pattern is load-bearing: "/api/system/backup/snapshots" stays
	// the EXACT policy route above, and the trailing-slash pattern below owns
	// list/create/delete/restore/verify beneath it. ServeMux prefers the exact
	// match, so the #150 policy GET/PUT is untouched.
	mux.HandleFunc("/api/system/backup/coverage", s.dataProtect.HandleCoverage)
	mux.HandleFunc("/api/system/backup/snapshots/", s.dataProtect.HandleSnapshotOps)
	// STORAGE-MEASUREMENT-BEGIN — the literal path, so the route-isolation ledger
	// and the coverage guard can both see it (they scan this file's source).
	// Registered as a CLOSURE, not as the method value `s.storageMeter.
	// HandleMeasured`: a method value binds the receiver at REGISTRATION time,
	// so a meter rebuilt or replaced after the router is assembled (which is
	// exactly what the isolation test does, and what a future re-wire would do)
	// would be silently ignored while the route still answered.
	mux.HandleFunc("/api/system/storage/measured", func(w http.ResponseWriter, r *http.Request) {
		s.storageMeter.HandleMeasured(w, r)
	})
	// STORAGE-MEASUREMENT-END
	mux.HandleFunc("/api/system/backup/operations", s.dataProtect.HandleOperations)
	mux.HandleFunc("/api/system/backup/operations/", s.dataProtect.HandleOperationByID)
	// DATA-PROTECTION-END
	// LICENCE-BEGIN — the platform-admin Licence surface. Platform-GLOBAL:
	// requirePlatformAdmin (a tenant/org admin holds full administration:admin,
	// so a scope-blind requireAdmin here would let any tenant read the
	// customer's commercial terms and install a licence for the whole platform —
	// CLAUDE.md 3a rule 3), writes audited on BOTH outcomes, category "platform"
	// in route_isolation_test.go.
	mux.HandleFunc("/api/system/licence", s.licenceAPI.Handle)
	// LICENCE-END
	// METERING-BEGIN — the Usage surface (tracker 258). Both are per-tenant
	// READS: a tenant/org admin sees their OWN usage, the platform owner sees
	// every tenant plus the installation row, and `?tenant=` may only NARROW —
	// a scoped caller naming another tenant gets 404, never a 403 that would
	// confirm the other tenant exists. Cross-org proof:
	// metering_isolation_test.go.
	mux.HandleFunc("/api/system/licence/usage", s.meteringAPI.HandleUsage)
	mux.HandleFunc("/api/system/licence/usage/report", s.meteringAPI.HandleReport)
	// METERING-END
	mux.HandleFunc("/api/settings/attribution-precedence", s.handleAttributionPrecedenceSettings)
	mux.HandleFunc("/api/settings/seam-owners", s.handleSeamOwnersSettings) // #113: owner class → tenant's actual responsible party
	mux.HandleFunc("/api/settings/governance-audit", s.handleGovernanceAudit)
	mux.HandleFunc("/api/ai/tenant-config", s.handleAITenantConfig)
	mux.HandleFunc("/api/ai/tenant-config/test", s.handleAITenantConfigTest)
	mux.HandleFunc("/api/ai/tenants", s.handleAITenants)
	mux.HandleFunc("/api/ai/tenants/", s.handleAITenants)
	mux.HandleFunc("/api/ai/modules", s.handleAIModules)
	mux.HandleFunc("/api/ai/commands", s.handleAICommands)                             // slash-command registry for the "/" menu
	mux.HandleFunc("/api/ai/commands/suggestions", s.handleAICommands)                 // typed-fragment suggestions
	mux.HandleFunc("/api/ai/feedback", s.handleAIFeedback)                             // thumbs up/down (audited)
	mux.HandleFunc("/api/ai/context", s.handleAIContext)                               // Iris Network context (N-F1): facts, review, history
	mux.HandleFunc("/api/ai/context/", s.handleAIContext)                              // /preview · /{id} · /{id}/{draft,submit,withdraw,approve,reject,rollback,retire}
	mux.HandleFunc("/api/ai/runbooks", s.handleAIRunbooks)                             // Iris tenant runbooks/MOPs (N-F2): list, search, create
	mux.HandleFunc("/api/ai/runbooks/", s.handleAIRunbooks)                            // /{id} · /{id}/{draft,check,submit,withdraw,approve,reject,rollback,retire,reprove,links}
	mux.HandleFunc("/api/chatops/", s.handleChatopsAPI)                                // Iris in Slack/Teams (N-I6): connections, links, link-code, me
	mux.HandleFunc("/api/chatops/slack/", s.handleChatopsInbound)                      // Slack inbound: JWT-exempt, path token + v0 HMAC
	mux.HandleFunc("/api/chatops/teams/", s.handleChatopsInbound)                      // Teams inbound: JWT-exempt, path token + Bot Framework JWT
	mux.HandleFunc("/api/ai/source-authority", s.handleAISourceAuthority)              // Iris: which source wins per device fact (N-F6)
	mux.HandleFunc("/api/ai/aliases", s.handleAIAliases)                               // Iris NL: per-tenant entity aliases (N-C2)
	mux.HandleFunc("/api/ai/aliases/", s.handleAIAliasReview)                          // /approve · /decline — the second administrator (owner O12)
	mux.HandleFunc("/api/ai/mcp", s.handleAIMCP)                                       // Iris read-only MCP gateway (N-I5): JSON-RPC over Streamable HTTP, API key with iris:mcp
	mux.HandleFunc("/api/ai/triage", s.handleAIIrisTriage)                             // Iris: miss triage by class (model-first point 5)
	mux.HandleFunc("/api/ai/triage/", s.handleAIIrisTriage)                            // Iris: review-gated eval candidates
	mux.HandleFunc("/api/ai/eval-consent", s.handleAIEvalConsent)                      // Iris: the caller's own opt-in to pooled eval candidates (N-H3)
	mux.HandleFunc("/api/ai/learning", s.handleAILearning)                             // Iris learning loop (N-F5): proposals a person decides
	mux.HandleFunc("/api/ai/learning/", s.handleAILearning)                            // /refresh · /{id} · /{id}/{adopt,approve,dismiss}
	mux.HandleFunc("/api/ai/investigation-triggers", s.handleAIInvestigationTriggers)  // triggered investigations (N-I2): settings, triggers, runs
	mux.HandleFunc("/api/ai/investigation-triggers/", s.handleAIInvestigationTriggers) // /settings · /runs · /{id}
	mux.HandleFunc("/api/ai/actions", s.handleAIActions)                               // Iris approval-gated writes (N-I4): the workspace's requests + settings
	mux.HandleFunc("/api/ai/actions/", s.handleAIActions)                              // /settings · /{id} · /{id}/{approve,reject} — a different person decides
	mux.HandleFunc("/api/ai/entities/resolve", s.handleAIEntityResolve)                // Iris NL: resolution ladder (N-C2)
	mux.HandleFunc("/api/ai/query/compile", s.handleAIQueryCompile)                    // Iris NL: question → validated query (N-C5)
	mux.HandleFunc("/api/ai/query/execute", s.handleAIQueryExecute)                    // Iris NL: validated query → ResultSet (N-C5)
	mux.HandleFunc("/api/ai/query/", s.handleAIQueryRecord)                            // Iris NL: one query + /explain (N-C5)
	mux.HandleFunc("/api/changes", s.handleChanges)                                    // change ledger (N-D3): list, one, diff
	mux.HandleFunc("/api/changes/", s.handleChanges)                                   // /{id} · /{id}/diff
	mux.HandleFunc("/api/ai/conversations", s.handleAIConversations)                   // Iris NL: start a conversation (N-C7)
	mux.HandleFunc("/api/ai/conversations/", s.handleAIConversation)                   // Iris NL: read one · ask in context (N-C7)
	mux.HandleFunc("/api/ai/queries", s.handleAIQueries)                               // Iris NL: recent questions (N-C8)
	mux.HandleFunc("/api/ai/queries/", s.handleAIQueryCorrection)                      // Iris NL: "that's not what I meant" (N-C8)
	mux.HandleFunc("/api/ai/decisions", s.handleAIDecisions)                           // Iris AI decision ledger (N-A6): admins, own tenant
	mux.HandleFunc("/api/ai/replay/export/", s.handleAIReplayExport)                   // Iris Incident Replay (N-H2): one correlation as a frozen case, own tenant
	mux.HandleFunc("/api/ai/hypotheses/", s.handleAIHypotheses)                        // Iris investigation hypotheses (N-B3): own tenant, by id
	mux.HandleFunc("/api/ai/investigations", s.handleAIInvestigations)                 // Iris read-only investigations (N-I1): own tenant, recent
	mux.HandleFunc("/api/ai/investigations/", s.handleAIInvestigations)                // Iris read-only investigations (N-I1): one trace by id
	mux.HandleFunc("/api/graphql", s.handleGraphQL)
	// Self-describing API + ITSM connector status.
	mux.HandleFunc("/api/openapi.json", s.handleOpenAPI)
	mux.HandleFunc("/api/itsm/servicenow", s.handleITSMServiceNow)
	mux.HandleFunc("/api/itsm/pagerduty-rca", s.handleITSMPagerDutyRCA) // #103 tenant PD paging destination
	mux.HandleFunc("/api/itsm/slack-rca", s.handleITSMSlackRCA)         // #103-E tenant Slack RCA destination
	mux.HandleFunc("/api/itsm/teams-rca", s.handleITSMTeamsRCA)         // tenant Microsoft Teams problem destination
	mux.HandleFunc("/api/itsm/jira", s.handleITSMJira)
	// Integration platform (#43): admin config + UNAUTHENTICATED inbound webhook
	// (the more specific /webhook/ prefix wins over /api/integrations/ in the mux).
	mux.HandleFunc("/api/integrations", s.handleIntegrations)
	mux.HandleFunc("/api/integrations/reconcile", s.handleIntegrationReconcile) // exact path wins over the prefix below
	mux.HandleFunc("/api/integrations/", s.handleIntegrations)
	mux.HandleFunc("/api/integrations/webhook/", s.handleIntegrationWebhook)
	// NMS vendor-controller framework (#95): handlers 404 when the feature is
	// dormant (s.nms == nil), so registration is unconditional (tests included).
	mux.HandleFunc("/api/nms/connectors", s.handleNMSConnectors)
	mux.HandleFunc("/api/nms/integrations", s.handleNMSIntegrations)
	mux.HandleFunc("/api/nms/integrations/", s.handleNMSIntegrationItem)
	mux.HandleFunc("/api/nms/webhook/", s.handleNMSWebhook)
	// Wireless canonical inventory (#128 Phase 1): read-only surface, always
	// registered (empty inventory until a connector runs).
	mux.HandleFunc("/api/wireless/controllers", s.handleWirelessControllers)
	mux.HandleFunc("/api/wireless/controllers/", s.handleWirelessControllers)
	mux.HandleFunc("/api/wireless/aps", s.handleWirelessAPs)
	mux.HandleFunc("/api/wireless/aps/", s.handleWirelessAPs)
	mux.HandleFunc("/api/wireless/wlans", s.handleWirelessWLANs)
	mux.HandleFunc("/api/wireless/bssids", s.handleWirelessBSSIDs)
	// #128 Phase 8 guarded remediation (/api/wireless/actions) was DELETED
	// 2026-12-06 (owner): the platform never writes to devices.
	// TestWirelessActionsRouteDeleted keeps it from quietly returning.
	// Platform-stack self-monitoring (platform-owner only).
	mux.HandleFunc("/api/stack/health", s.handleStackHealth)
	mux.HandleFunc("/api/audit", s.handleAudit)
	// SEC-021.1: read-only transport posture (tenant-scoped; platform rows
	// require the platform identity) + the exportable posture report.
	mux.HandleFunc("/api/security/transport-posture", s.handleTransportPosture)
	mux.HandleFunc("/api/security/transport-posture/export", s.handleTransportPostureExport)
	// Authenticated detailed health (SR-009) — backs the in-app indicator;
	// fleet/collector detail is platform-owner-gated inside the handler.
	mux.HandleFunc("/api/health", s.handleHealthDetail)
	// Dashboard live data
	mux.HandleFunc("/api/metrics", s.handleMetricTiles)
	mux.HandleFunc("/api/metrics/query", s.handleMetricsQuery)
	mux.HandleFunc("/api/metrics/query_range", s.handleMetricsQueryRange)
	mux.HandleFunc("/api/metrics/names", s.handleMetricsNames)
	mux.HandleFunc("/api/events", s.handleEvents)
	// Prometheus scrape endpoint
	mux.HandleFunc("/metrics", s.handlePromMetrics)
	// Sealed Fields edge key delivery (#129). Registered ONLY when sealing is
	// enabled, so a deployment without the feature has no key-serving route at
	// all — not even one that answers 501. Stack-internal credential required;
	// see internal/sealedfields/edgekeys.go for why this is not a public route.
	if s.sealProvider != nil {
		// SEC-018.1: on a TLS deployment only the vector-router's workload
		// identity may fetch keys (sealingEdgeCaller); plaintext baseline
		// keeps the stack-internal token. Every served fetch is audited with
		// tenant + caller identity — never the key.
		mux.HandleFunc(sealedfields.EdgeKeyPath, sealedfields.EdgeKeyHandler(
			func() sealing.CryptoProvider { return s.sealProvider },
			s.sealingEdgeCaller,
			// Only mint an edge DEK for a REAL tenant (canonical id) or one of the
			// engine's reserved scopes — never an arbitrary string.
			s.edgeKeyScopeResolver(),
			func(r *http.Request, tenant string) {
				logInfo("sealing", "edge key served", map[string]any{
					"tenant": tenant, "peer": sealingEdgePeer(r),
				})
			},
		))
	}
}

// handleHealth (`/admin/health`, public) is a minimal liveness probe (SR-009).
// It MUST stay unauthenticated for Docker/LB/watchdog probes, so it reveals
// nothing beyond "the process is up" — no version, uptime, or fleet/collector
// inventory (those were an anonymous recon/fingerprinting surface). The detailed
// view moved to the authenticated handleHealthDetail (`/api/health`).
func (s *server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "healthy"})
}

// handleHealthDetail (`/api/health`, authenticated) backs the in-app health
// indicator. Any authenticated principal gets liveness + version + uptime; the
// fleet/collector/discovery aggregates are platform plumbing that reveal global
// fleet size, so they're gated to the platform owner (SR-009, mirroring the
// REST handleCollectors / GraphQL health gates for SR-010).
func (s *server) handleHealthDetail(w http.ResponseWriter, r *http.Request) {
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("not authenticated"))
		return
	}
	out := map[string]any{
		"status":  "healthy",
		"version": version,
		"uptime":  time.Since(s.startedAt).String(),
	}
	// An IDENTITY question (is this the platform owner?), not a view-scope one —
	// like requireCrossTenant: the owner keeps the stack aggregates while scoped
	// to Provider or a tenant (tracker 365 made Provider a non-cross scope).
	if isPlatformOwner(claims) {
		out["discovery"] = s.discovery.Health()
		out["collectors"] = s.collectors.Health()
		out["alerts"] = s.alerts.Health()
	}
	writeJSON(w, http.StatusOK, out)
}

// handleVersion reports the deployed build, including the git SHA baked in at
// image build time. See build_provenance.go for why that matters.
// ── Security v1: production validator wiring ────────────────────────────────
// The RULES live in internal/secprofile (pure + unit-tested, so CI can evaluate
// a candidate configuration without standing the stack up). What follows is
// only wiring — read the profile, evaluate the real environment, log every
// finding, abort in production — which is what this entrypoint file is for.

// securityProfile resolves SECURITY_PROFILE. An unrecognized value is fatal —
// silently treating "prod" as lab would disable every production check.
func securityProfile() (secprofile.Profile, error) {
	return secprofile.ParseProfile(os.Getenv("SECURITY_PROFILE"))
}

// transportInventoryPath resolves the SEC-001 inventory: the env override,
// else the image-baked copy (Dockerfile.backend), else the repo checkout
// relative to src/backend (developer `go run`). Returning the image path when
// nothing exists keeps the error message pointed at the canonical location.
func transportInventoryPath() string {
	if p := strings.TrimSpace(os.Getenv("TRANSPORT_INVENTORY_PATH")); p != "" {
		return p
	}
	const baked = "/transport-inventory.yaml"
	if _, err := os.Stat(baked); err == nil {
		return baked
	}
	repo := filepath.Join("..", "..", "docs", "security", "transport-inventory.yaml")
	if _, err := os.Stat(repo); err == nil {
		return repo
	}
	return baked
}

// evaluateSecurityPosture runs the rule set against the live environment.
func evaluateSecurityPosture() (secprofile.Report, error) {
	p, err := securityProfile()
	if err != nil {
		return secprofile.Report{}, err
	}
	// A DSN mounted as a file (the chart, tracker 384) is still the DSN the
	// sslmode rule has to see. An unreadable file reads as unset here: the boot
	// fails on it anyway when the store opens, with the reason.
	env := func(key string) string {
		if key == "DATABASE_URL" {
			if dsn, dsnErr := platformdb.ResolveDSN(os.Getenv); dsnErr == nil {
				return dsn
			}
			return ""
		}
		return os.Getenv(key)
	}
	return secprofile.Evaluate(p, env, func(path string) bool {
		_, statErr := os.Stat(path)
		return statErr == nil
	}), nil
}

// runSecurityValidator is called at boot. It returns an error only when the
// deployment must NOT start.
func runSecurityValidator() error {
	rep, err := evaluateSecurityPosture()
	if err != nil {
		return err
	}
	for _, f := range rep.Findings {
		fields := map[string]any{
			"rule": f.Rule, "control": f.Control, "component": f.Component,
			"source": f.Source, "observed": f.Observed, "required": f.Required,
			"remedy": f.Remedy, "profile": string(rep.Profile),
		}
		switch f.Severity {
		case secprofile.Fatal:
			// Fatal-class findings are logged as errors in EVERY profile: a lab
			// operator should be able to see exactly what production will refuse.
			logError("security", "security control not satisfied", fields)
		case secprofile.Warn:
			logWarn("security", "security control not satisfied", fields)
		default:
			logInfo("security", "declared security exception", fields)
		}
	}
	logInfo("security", "security posture evaluated", map[string]any{
		"profile": string(rep.Profile), "fatal": rep.Fatal, "warn": rep.Warn, "info": rep.Info,
		"blocking": rep.Blocking(),
	})
	if rep.Blocking() {
		return &securityRefusal{rep: rep}
	}
	return nil
}

// securityRefusal renders the operator-facing boot refusal.
type securityRefusal struct{ rep secprofile.Report }

func (e *securityRefusal) Error() string { return e.rep.Error() }

// handleSecurityPosture (GET /admin/security/posture) is the read-only feed for
// the security posture page. Platform-admin gated: it enumerates which controls
// are NOT satisfied, which is operational intelligence, not tenant data.
//
// It reports what the validator ACTUALLY EVALUATED — the UI must never compute
// "secure" on its own, and anything unverifiable is reported as such rather
// than assumed green.
func (s *server) handleSecurityPosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	if _, ok := s.requirePlatformAdmin(w, r); !ok {
		return
	}
	rep, err := evaluateSecurityPosture()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// probeObservations maps the SEC-019.1 prober snapshot into the posture
// package's injected shape. nil when the mesh is on the plaintext baseline.
func (s *server) probeObservations() map[string]secobs.ProbeObservation {
	if s.tlsPeerProber == nil {
		return nil
	}
	res := s.tlsPeerProber.Results()
	out := make(map[string]secobs.ProbeObservation, len(res))
	for name, r := range res {
		out[name] = secobs.ProbeObservation{OK: r.OK, NotAfter: r.NotAfter, CheckedAt: r.CheckedAt}
	}
	return out
}

// transportPostureRows builds the posture table and stamps each destination's
// SPIFFE identity from the workload registry (the trust domain is config, so
// the stamping lives here, not in the pure package).
func (s *server) transportPostureRows() []secobs.PostureRow {
	rows := secobs.BuildPosture(s.transportInv, s.probeObservations(), nil)
	td := envOr("TLS_TRUST_DOMAIN", "netops")
	registered := make(map[string]bool, len(workloadid.Registry))
	for _, e := range workloadid.Registry {
		registered[e.Service] = true
	}
	for i := range rows {
		if registered[rows[i].Destination] {
			rows[i].Identity = "spiffe://" + td + "/ns/default/sa/" + rows[i].Destination
		}
	}
	return rows
}

// handleTransportPosture (GET /api/security/transport-posture) — SEC-021.1
// read-only posture view. Two scopes, default-closed:
//   - platform owner: every hop (declared vs observed vs drift) + the boot
//     validator report. Platform-global operational intelligence, so the gate
//     is the platform identity, not tenant-scoped administration:admin
//     (CLAUDE.md §3a.3 — a tenant admin holds administration:admin too).
//   - tenant admin: ONLY the device trust-domain lanes their fleet rides, plus
//     their own device count. No workload/operator/public hops, no validator
//     internals — those enumerate platform attack surface.
func (s *server) handleTransportPosture(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	claims, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if s.transportInv == nil {
		// Inventory failed to load at boot (already logged). An empty table
		// pretending to be posture is worse than a loud 503.
		writeError(w, http.StatusServiceUnavailable, errors.New("transport inventory unavailable on this deployment"))
		return
	}
	rows := s.transportPostureRows()
	if isPlatformOwner(claims) {
		rep, err := evaluateSecurityPosture()
		if err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"scope":     "platform",
			"generated": time.Now().UTC(),
			"rows":      rows,
			"validator": rep,
		})
		return
	}
	// Tenant view. visibleDevices applies the caller's tenant scope (and
	// ignores as_tenant for non-owners via claims), so the count is the
	// caller's fleet, never another tenant's.
	devices := visibleDevices(s.discovery.Devices(), claims)
	writeJSON(w, http.StatusOK, map[string]any{
		"scope":        "tenant",
		"generated":    time.Now().UTC(),
		"device_lanes": secobs.DeviceLaneRows(rows),
		"device_count": len(devices),
	})
}

// handleTransportPostureExport (GET /api/security/transport-posture/export)
// renders the customer-facing posture report (SEC-021.1): every Correlix-owned
// path with its declared/observed transport and peer identity, then a clearly
// separated section for device lanes that are NOT authenticated, with the
// declared reason. Platform-admin only — the full table enumerates internal
// attack surface. Reuses the report renderers (html/xlsx; pdf arrives with the
// report pipeline's sidecar when configured).
func (s *server) handleTransportPostureExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, errors.New("GET only"))
		return
	}
	claims, ok := s.requirePlatformAdmin(w, r)
	if !ok {
		return
	}
	if s.transportInv == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("transport inventory unavailable on this deployment"))
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "html"
	}
	rend := previewRenderer(format)
	if rend == nil {
		writeError(w, http.StatusBadRequest, errors.New("unknown export format"))
		return
	}
	rows := s.transportPostureRows()
	var owned, deviceLanes []secobs.PostureRow
	for _, row := range rows {
		if row.TrustDomain == "device" {
			deviceLanes = append(deviceLanes, row)
		} else {
			owned = append(owned, row)
		}
	}
	ownedHeader, ownedCells := secobs.PostureTable(owned, nil)
	devHeader, devCells := secobs.PostureTable(deviceLanes, nil)
	now := time.Now().UTC()
	vm := reports.ViewModel{
		ReportID:    "transport-posture",
		ReportName:  "Transport Security Posture",
		Kind:        "security-posture",
		TenantID:    TenantGlobal,
		GeneratedAt: now,
		Description: "Declared vs observed transport for every platform path (SEC-021.1). Observation source: the served-certificate probe; 'not probed' means exactly that, never 'assumed secure'.",
		Summary:     fmt.Sprintf("%d paths declared; %d device lanes carry declared exceptions or protocol-native security", len(owned), len(deviceLanes)),
		Sections: []reports.Section{
			{Title: "Correlix-owned paths", Header: ownedHeader, Rows: ownedCells},
			{Title: "Device lanes (NOT cryptographically authenticated unless protocol-native)", Header: devHeader, Rows: devCells,
				Note: "Device-facing lanes carry the transport the device protocol supports. A lane listed with a declared exception is plaintext by explicit, owner-accepted decision — the reason and age are in the table. No claim of cryptographic authenticity is made for any device lane (HLD §6.6)."},
		},
	}
	art, err := rend.Render(r.Context(), vm)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if s.audit != nil {
		tenant, cross := principalTenant(claims)
		s.audit.Record(AuditEvent{
			Actor: claims.Sub, Tenant: tenant, Cross: cross,
			Method: "EXPORT", Path: "/api/security/transport-posture/export",
			Status: http.StatusOK, Decision: "allow", Remote: auditClientIP(r),
			Detail: map[string]any{
				secobs.SecEventKey: secobs.SecEventPostureExport,
				"format":           format, "edges": len(rows),
			},
		})
	}
	w.Header().Set("Content-Type", art.ContentType)
	if format != "html" {
		w.Header().Set("Content-Disposition", `attachment; filename="transport-posture.`+format+`"`)
	}
	_, _ = w.Write(art.Bytes) // best-effort: status committed; a failed write means the client is gone
}

func (s *server) handleVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.currentBuildInfo())
}

// handleReadyz is the readiness probe (#18 phase 4). When serving TLS it returns
// 503 if the served certificate is missing/expired/within its renewal margin, so
// a load balancer pulls this instance BEFORE it would serve a dead cert (rather
// than after clients see handshake failures). 200 otherwise.
func (s *server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if s.tlsSrv != nil {
		// Renewal margin: a cert this close to expiry should already have been
		// re-issued; if not, fail readiness loudly.
		if ok, reason := s.tlsSrv.certValid(5 * time.Minute); !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready", "tls": reason})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

func (s *server) handleDevices(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		// SR-003: read requires infrastructure:read (the middleware chain only
		// authenticates; RBAC is per-handler). Tenant isolation: scoped principals
		// only see their tenant's (and shared/global) devices.
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
		if !ok {
			return
		}
		// F-61: this endpoint used to parse NOTHING and return the whole table —
		// `?limit=1`, `?limit=1&offset=0` and `?page_size=1` all produced the
		// byte-identical 218 KB / 512-row body. Parameters are now applied or
		// rejected by name, the page is bounded, and the TRUE fleet total rides
		// on every response (headers; ?envelope=1 for the JSON form) so a client
		// can tell a page from the whole fleet. See pagination.go.
		if err := httppage.RejectUnknownQuery(r); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		page, err := httppage.Parse(r, deviceDefaultPage, deviceMaxPage)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// ONE resolved visibility for the whole response: the tenant scope plus
		// the operator-visibility restriction. This list is what the Devices tile
		// is the headline number for, and the tile already counts through the
		// same object (dashboard.go) — reading the registry through it here is
		// what keeps the list and its count from disagreeing.
		vis := s.deviceVisibilityFor(claims)
		all := s.withCredActive(withDeviceType(vis.filter(s.discovery.Devices())))
		// Wireless WLCs + APs are fleet citizens too (one LAN domain). The ones
		// an enabled integration polls are already in `all` — the registry holds
		// them (wireless.DeviceSource) so the licence counts them; this adds the
		// REMAINDER, the inventory nothing is polling, marked not monitored with
		// its reason rather than dropped from the fleet (tracker 256).
		//
		// They carry their owning tenant (wireless.ControllerDevice/APDevice
		// stamp TenantID), so the SAME filter applies: a restricted tenant's APs
		// are inventory rows naming its access points and their addresses, and
		// hiding the wired half while leaving the wireless half in the table
		// would hide nothing at all.
		all = append(all, vis.filter(s.wirelessDeviceRows(r.Context(), claims, all))...)
		// Stable order: without one, paging over a map-backed aggregator can
		// show the same device twice and never show another at all.
		sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
		rows := s.stampDeviceReadFields(r.Context(), claims, httppage.SliceOf(all, page))
		httppage.LogTruncated("/api/devices", page, len(rows), len(all))
		httppage.Write(w, "devices", rows, page, len(rows), len(all))
	case http.MethodPost:
		// SR-003: creating a device is a write — gate it. Previously any
		// authenticated principal (incl. read-only) could create/overwrite devices.
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelWrite)
		if !ok {
			return
		}
		var d models.Device
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		// A scoped principal can only create devices inside its own tenant; it
		// may not assign a device to another tenant. Cross-tenant principals may
		// set any tenant_id explicitly.
		if tenant, cross := principalTenant(claims); !cross {
			d.TenantID = tenant
		}
		// F-8: an id-less create used to persist a device keyed "" — the API
		// returned 201 and DELETE /api/devices/{id} can never express the empty
		// id, so the row was unaddressable forever. Derive the id server-side
		// (the ScanDeviceID convention every discovered device already follows)
		// and refuse a device that offers nothing to derive from.
		if strings.TrimSpace(d.ID) == "" {
			d.ID = discovery.ScanDeviceID(d.Name, d.Address)
		}
		if d.ID == "" {
			writeError(w, http.StatusBadRequest,
				errors.New("device requires an id, name, or address"))
			return
		}
		// TRACKER 181: RESOLVE BEFORE PERSISTING. This used to Upsert first and
		// only then ask what became of the record, so a create that dedupe
		// absorbed still wrote its own row — a SHADOW: invisible to
		// GET /api/devices (which shows the merged survivor), still addressable
		// by DELETE, and it resurfaced the moment the absorber was deleted. Two
		// overlapping scale runs left 1,000 of them, unlistable by any
		// prefix-scoped cleanup. CreateOrResolve does the check and the write
		// under one lock and declines to write an absorbed create, so GET and
		// DELETE agree about what exists.
		//
		// 201 still means the device survives a restart (it is persisted before
		// we answer) — before that store existed it lived only in RAM and
		// vanished on the next deploy.
		//
		// TRACKER 161: 201 must also mean the REQUESTED identity actually
		// exists. Cross-source dedupe merges records that share an identity
		// token (management IP, serial, or normalized name), so a create can be
		// absorbed into an existing device and stop existing as its own row.
		// This handler used to answer 201 and echo the caller's own object back
		// regardless, which is a false success: the device is not retrievable
		// under the name the caller chose, and — because the tenant-enrichment
		// export writes the SURVIVOR's name — every event bearing the absorbed
		// name is unattributable forever. Measured 2026-08-19: 73 devices
		// re-provisioned onto addresses held by stale records lost the merge,
		// and 22% of a qualification burst went unattributed while the API had
		// reported 1000 successful creates.
		//
		// The merge itself is right (same IP usually is the same device). What
		// changes is that the caller is TOLD, and always receives the identity
		// that actually survived.
		// MONITORING — a create is NEVER refused by the licence (owner decision
		// 2026-10-03). The device joins the inventory and the first-seen line;
		// past the ceiling it is returned marked over the licence limit
		// (monitor_state "over_limit"), so the caller is told the truth about
		// what will be collected.
		canonical, kept, err := s.discovery.CreateOrResolve(d)
		if err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("device was not saved"))
			return
		}
		if !kept {
			log.Printf("device create absorbed by dedupe: requested=%s canonical=%s "+
				"(shared identity token) — no row written, caller told 200, not 201",
				d.ID, canonical.ID)
			w.Header().Set("X-Device-Requested-Id", d.ID)
			w.Header().Set("X-Device-Canonical-Id", canonical.ID)
			// 200, not 201: nothing was created under the requested identity.
			writeJSON(w, http.StatusOK, canonical)
			return
		}
		w.Header().Set("X-Device-Canonical-Id", canonical.ID)
		writeJSON(w, http.StatusCreated, canonical)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *server) handleDeviceByID(w http.ResponseWriter, r *http.Request) {
	// SSH gateway lives under the device path: /api/devices/{id}/ssh (opt-in,
	// dormant unless FEATURE_DEVICE_SSH). Delegate before the id parse below.
	// STEP-UP (elevation providers): an interactive shell on a customer device
	// is elevated-only. BOTH halves are gated — the ticket mint, which is the
	// ordinary authenticated request whose named 403 the SPA can render, and
	// the socket itself, so a ticket minted a moment before the grant expired
	// cannot still be spent. A pass-through when no elevation IdP is configured.
	if strings.HasSuffix(r.URL.Path, "/ssh-ticket") {
		s.elevatedOnly(s.handleDeviceSSHTicket)(w, r)
		return
	}
	// The HTTPS-streaming transport (the WebSocket fallback). Opening a session
	// is elevation-gated inside the handler, like the ticket mint.
	if isDeviceSSHSessionsPath(r.URL.Path) {
		s.handleDeviceSSHSessions(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/ssh") {
		s.elevatedOnly(s.handleDeviceSSH)(w, r)
		return
	}
	// Location annotation layer: /api/devices/locations (editor list) and
	// /api/devices/{id}/location (per-device get/set/clear).
	if r.URL.Path == "/api/devices/locations" {
		s.handleDeviceLocations(w, r)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/location") {
		s.handleDeviceLocation(w, r)
		return
	}
	// Operator device→site binding: /api/devices/{id}/site (get/set/clear).
	if strings.HasSuffix(r.URL.Path, "/site") {
		s.handleDeviceSite(w, r)
		return
	}
	// DEVICE-BASELINE-BEGIN — before/after change baselines
	// (/api/devices/{id}/baselines…, internal/devbaseline). Dispatched here so
	// it inherits the /api/devices/ tenant classification; read-only device
	// reads only.
	if s.baselineAPI().ServeDeviceSubroute(w, r) {
		return
	}
	// DEVICE-BASELINE-END
	// MONITORING-BEGIN — read-only monitoring status:
	// /api/devices/{id}/monitoring (GET). Dispatched here rather than registered on the mux for the same
	// reason the config-backup subtree is: it lives under /api/devices/ and
	// inherits that route's tenant classification.
	if _, ok := devmon.Path(r.URL.Path); ok {
		s.devmonAPI.Handle(w, r)
		return
	}
	// MONITORING-END
	// CONFIG-BACKUP-BEGIN
	if s.configAPI != nil && s.configAPI.ServeDeviceSubroute(w, r) {
		return
	}
	// CONFIG-BACKUP-END
	// PACKET-CAPTURE-BEGIN
	if s.pcapAPI != nil && s.pcapAPI.ServeDeviceSubroute(w, r) {
		return
	}
	// PACKET-CAPTURE-END
	id := r.URL.Path[len("/api/devices/"):]
	if id == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		// SR-003: read requires infrastructure:read.
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
		if !ok {
			return
		}
		tenant, cross := principalTenant(claims)
		d, ok := s.discovery.Get(id)
		// 404 (not 403) for out-of-tenant devices: don't reveal that the id
		// exists in another tenant.
		if !ok || !canSeeDevice(d, tenant, cross) {
			http.NotFound(w, r)
			return
		}
		if d.Type == "" {
			d.Type = inferDeviceType(d)
		}
		d = s.stampDeviceReadFields(r.Context(), claims, []models.Device{d})[0]
		writeJSON(w, http.StatusOK, d)
	case http.MethodDelete:
		// SR-003: deleting a device is a write — gate it.
		claims, ok := s.requirePerm(w, r, "infrastructure", LevelWrite)
		if !ok {
			return
		}
		tenant, cross := principalTenant(claims)
		// A scoped principal may only delete a device owned by its own tenant
		// (not shared/global ones, which belong to no single tenant).
		if !cross {
			d, ok := s.discovery.Get(id)
			if !ok || deviceTenant(d) != tenant {
				http.NotFound(w, r)
				return
			}
		}
		// 204 must mean the device stays deleted — see F-69: this used to return
		// 204 while the owning source re-added the device within 60s.
		owner := ""
		if d, found := s.discovery.Get(id); found {
			owner = deviceTenant(d)
		}
		if err := s.discovery.Delete(id); err != nil {
			writeError(w, http.StatusInternalServerError, errors.New("device was not deleted"))
			return
		}
		// CONFIG-BACKUP-BEGIN — a removed device's sealed observed configuration
		// (kept only while it was drifted) goes with it.
		if s.configDrift != nil {
			s.configDrift.ForgetDevice(r.Context(), owner, id)
		}
		// CONFIG-BACKUP-END
		changeledger.SetTarget(r.Context(), "device", id) // the change ledger's target (N-D2)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *server) handleCollectors(w http.ResponseWriter, r *http.Request) {
	// Collector status is a fleet-wide aggregate (shared poller engines, no
	// per-tenant breakdown), so it's platform-owner only — a tenant-scoped user
	// would otherwise learn the global fleet size. See requireCrossTenant.
	if _, ok := s.requireCrossTenant(w, r); !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.collectors.Status())
}

func (s *server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	claims, _ := userFrom(r.Context())
	active := s.alerts.Active()
	// Tenant isolation: alertVisibility is the one rule (own devices, plus
	// device-less alerts that nothing owns), and it carries the operator-
	// visibility restriction. The filter now runs for EVERY principal, not only
	// a scoped one: the cross-tenant path is exactly where a restricted tenant's
	// alerts used to come back.
	vis := s.alertVisibilityFor(claims)
	filtered := make([]models.Alert, 0, len(active))
	for _, a := range active {
		if vis.visible(a) {
			filtered = append(filtered, a)
		}
	}
	writeJSON(w, http.StatusOK, filtered)
}

// collectedDirectly reports whether Correlix's own collectors (SNMP, gNMI,
// NETCONF, …) may poll a device. A controller-sourced device is collected
// THROUGH its controller's API (its address is the controller's key for it,
// e.g. a vManage system-ip) and is never polled directly. A merged twin that
// SNMP also found keeps Source=snmp and is still polled.
func collectedDirectly(d models.Device) bool {
	return d.Source != devmon.SourceController
}

// handleFeatures reports which OPTIONAL UI SURFACES are switched on. It carries
// no credential presence, no integration inventory and no tenant data — only
// "is this feature compiled in and enabled", which every authenticated user
// needs in order to know whether to render a button.
//
// It exists because /api/credentials used to answer this question while ALSO
// reporting the platform's integration posture; gating that endpoint to the
// platform owner (correctly, §3a rule 3) silently removed the SSH console and
// the assistant panel for everyone else. A 403 rendering as "this feature does
// not exist" is the same silent-failure class this release is fixing, so the
// answer is to split the surfaces rather than to widen the gate back.
func (s *server) handleFeatures(w http.ResponseWriter, r *http.Request) {
	claims, ok := userFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, errors.New("authentication required"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		// N-A7: the CALLER's AI entitlements (tier mapping ∩ deployment flags ∩
		// the caller's own tenant switches), so the SPA hides what this caller
		// cannot use. Cosmetic only — every AI route gates server-side. It
		// reads nothing about any tenant but the caller's own.
		"ai_entitlements": s.aiEntitlementsFor(claims),
		// The Iris panel is available whenever the Iris switch is on —
		// evidence-only Iris needs no provider (owner 2026-11-12/13).
		// FEATURE_COPILOT keeps only its legacy role inside that switch.
		"copilot": aientitlement.IrisOn(os.Getenv),
		// Model-backed Iris: the AI add-on and the console switch, platform-
		// level, for the panel's banner (unlicensed | off | on).
		"ai_models":  s.aiModelsView(),
		"device_ssh": os.Getenv("FEATURE_DEVICE_SSH") == "true",
		// Configuration backup + drift (the inventory's Sync / Backup columns).
		"config_backup":       os.Getenv("FEATURE_CONFIG_BACKUP") == "true",
		"active_verification": os.Getenv("FEATURE_ACTIVE_VERIFICATION") == "true",
		// item 121: the per-tenant pipeline processor editor. The API itself is
		// always up (rules persist regardless); the flag gates UI visibility and
		// signals that the router is actually consuming the generated config.
		"processors": os.Getenv("FEATURE_PROCESSORS") == "true",
		// Neighbor discovery (pool.Enable at start, so the RUNNING value): the
		// device page's Neighbors tab says which switch to turn on instead of
		// showing an empty list as if the device had no neighbors.
		"lldp_discovery": os.Getenv("ENABLE_LLDP_DISCOVERY") == "true",
		"cdp_discovery":  os.Getenv("ENABLE_CDP_DISCOVERY") == "true",
	})
}

func (s *server) handleCredentials(w http.ResponseWriter, r *http.Request) {
	// This reports the PLATFORM-GLOBAL integration/plumbing posture (which
	// provider credentials and feature flags the stack was started with) — not
	// per-tenant data. Per CLAUDE.md §3a rule 3 that is platform-owner surface:
	// a tenant/org admin holds administration:admin, so a scope-blind requireAdmin
	// would leak the platform's integration inventory to every tenant admin. The
	// same notify config is already requirePlatformAdmin-gated in notify_config.go.
	if _, ok := s.requirePlatformAdmin(w, r); !ok {
		return
	}
	// Scaffold: credentials live in env / external vault. Never echo secrets back.
	writeJSON(w, http.StatusOK, map[string]any{
		"netbox":     os.Getenv("NETBOX_TOKEN") != "",
		"slack":      s.notifyCfg.publicSlack().WebhookSet,
		"pagerduty":  s.notifyCfg.publicPagerDuty().RoutingSet,
		"smtp":       os.Getenv("SMTP_HOST") != "",
		"twilio":     os.Getenv("TWILIO_ACCOUNT_SID") != "",
		"aws_sns":    os.Getenv("AWS_ACCESS_KEY_ID") != "" && os.Getenv("AWS_REGION") != "",
		"opensearch": os.Getenv("OPENSEARCH_URL") != "",
		"clickhouse": os.Getenv("CLICKHOUSE_URL") != "",
		// Feature availability only — the assistant UI renders whenever the feature
		// is on, then prompts in-panel for an API key (env or UI-stored) if missing.
		"copilot":    aientitlement.IrisOn(os.Getenv),
		"device_ssh": os.Getenv("FEATURE_DEVICE_SSH") == "true",
		// Global gate only — the per-tenant opt-in rides GET /api/settings/verification.
		"active_verification": os.Getenv("FEATURE_ACTIVE_VERIFICATION") == "true",
	})
}

func (s *server) handleDiscoveryRefresh(w http.ResponseWriter, r *http.Request) {
	// SR-003: triggering a discovery scan (against the configured CIDR/Netbox) is
	// an infrastructure write; previously it had no authz at all.
	if _, ok := s.requirePerm(w, r, "infrastructure", LevelWrite); !ok {
		return
	}
	s.discovery.RefreshNow()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "refresh scheduled"})
}

func (s *server) handlePromMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# HELP netops_devices_total Number of known devices.\n")
	fmt.Fprintf(w, "# TYPE netops_devices_total gauge\n")
	fmt.Fprintf(w, "netops_devices_total %d\n", len(s.discovery.Devices()))
	// MONITORING-BEGIN — the LICENSED unit beside the inventory total, so a
	// dashboard can show both and an operator can see the gap between what has
	// been discovered and what is being collected from. Emitted every
	// scrape, including as a zero: a series that vanishes is indistinguishable
	// from a scrape failure.
	fmt.Fprintf(w, "# HELP netops_monitored_devices_total Devices Correlix collects from (addressable, within the license) — the unit the license device ceiling counts.\n")
	fmt.Fprintf(w, "# TYPE netops_monitored_devices_total gauge\n")
	fmt.Fprintf(w, "netops_monitored_devices_total %d\n", s.discovery.MonitoredCount())
	fmt.Fprintf(w, "# HELP netops_monitoring_withheld_devices_total Addressable inventory devices not collected from because they are past the license limit in first-seen order.\n")
	fmt.Fprintf(w, "# TYPE netops_monitoring_withheld_devices_total gauge\n")
	fmt.Fprintf(w, "netops_monitoring_withheld_devices_total %d\n", s.discovery.MonitoringWithheldCount())
	// MONITORING-END
	fmt.Fprintf(w, "# HELP netops_alerts_active Currently active alerts.\n")
	fmt.Fprintf(w, "# TYPE netops_alerts_active gauge\n")
	fmt.Fprintf(w, "netops_alerts_active %d\n", len(s.alerts.Active()))

	// Tracker 367 layer 1: legacy URL-userinfo credentials still in use, and
	// whether each file-backed backend credential holds a value.
	writeBackendCredentialMetrics(w)
	s.writeSeasonalRollupMetrics(w)

	// Registry storage posture (tracker 245). A registry whose storage cannot
	// serve is invisible from the outside — the API answers honestly, but only
	// to whoever asks. Emitted EVERY scrape, including as a zero, so "storage
	// unavailable" is alertable and a vanished series still means a scrape
	// failure rather than health. One cheap pool ping per scrape.
	storageOK, _ := platformdb.Health(r.Context())
	fmt.Fprintf(w, "# HELP netops_registry_storage_available Whether the configured storage for a registry can serve (1) or not (0).\n")
	fmt.Fprintf(w, "# TYPE netops_registry_storage_available gauge\n")
	for _, st := range registrystatus.Build(registrySpecs(), platformdb.Kind(), storageOK, "").Registries {
		v := 0
		if st.Available {
			v = 1
		}
		fmt.Fprintf(w, "netops_registry_storage_available{registry=%q,configured_backend=%q,persistence=%q} %d\n",
			st.Registry, st.ConfiguredBackend, st.Persistence, v)
	}

	// ClickHouse write outcomes (Phase 8): the per-outcome visibility F-38/F-56
	// lacked. committed/rejected/unknown is the COMMIT-STATE axis a dashboard
	// alerts on; the by-class series names WHY (too_many_parts, schema, auth, …).
	chm := chhttp.Snapshot()
	fmt.Fprintf(w, "# HELP netops_clickhouse_write_outcomes_total ClickHouse writes by commit outcome.\n")
	fmt.Fprintf(w, "# TYPE netops_clickhouse_write_outcomes_total counter\n")
	fmt.Fprintf(w, "netops_clickhouse_write_outcomes_total{outcome=\"committed\"} %d\n", chm.Committed)
	fmt.Fprintf(w, "netops_clickhouse_write_outcomes_total{outcome=\"rejected\"} %d\n", chm.Rejected)
	fmt.Fprintf(w, "netops_clickhouse_write_outcomes_total{outcome=\"unknown\"} %d\n", chm.Unknown)
	if len(chm.ByClass) > 0 {
		fmt.Fprintf(w, "# HELP netops_clickhouse_failures_total ClickHouse failures by classification.\n")
		fmt.Fprintf(w, "# TYPE netops_clickhouse_failures_total counter\n")
		for class, n := range chm.ByClass {
			fmt.Fprintf(w, "netops_clickhouse_failures_total{class=%q} %d\n", class, n)
		}
	}
	if s.reportPipeline != nil {
		s.reportPipeline.writeMetrics(w)
	}
	if s.sealMetrics != nil {
		s.sealMetrics.write(w)
	}
	s.ifaceNames.WriteMetrics(w)
	// SECURITY-LANE-BEGIN
	s.writeAdvisoryMetrics(w)
	// SECURITY-LANE-END
	s.ifBridgeMetrics.WriteMetrics(w)
	s.invFacts.WriteMetrics(w)
	s.devIdentityMetrics.WriteMetrics(w)
	if s.gnmiTargets != nil {
		if err := s.gnmiTargets.WriteProm(w); err != nil {
			log.Printf("metrics: gnmi target gauges: %v", err)
		}
	}
	probercontrol.WriteResultMetrics(w, s.probePaths, s.demRunVerifier)
	s.flowDatasets.WriteMetrics(w)
	if s.nmsResolver != nil {
		s.nmsResolver.WriteMetrics(w)
	}
	// Tracker 368: device → site membership for SiteCollectionLost (rules.yaml).
	s.siteCollect.WriteMetrics(w)
	if s.nms != nil {
		// Connector health (nms/health.go): on THIS scrape, never the
		// /api/v1/import push, so an api death makes the series go stale
		// (NMSIngestSilent / NMSIntegrationDown read them).
		s.nms.WriteMetrics(w)
	}
	if s.quarMetrics != nil {
		s.quarMetrics.Write(w)
	}
	if s.incMetrics != nil {
		s.incMetrics.write(w)
	}
	if s.rcaFeedbackMetrics != nil {
		s.rcaFeedbackMetrics.Write(w)
	}
	if s.sshGW != nil {
		s.sshGW.Metrics.Write(w) // netops_device_ssh_* (sessions by transport, fallbacks, reconnects, closes)
	}
	if s.secFindMetrics != nil {
		s.secFindMetrics.Write(w)
	}
	// SNAPSHOT-RESTORABILITY-BEGIN — the DR proof series. Rendered from CACHED
	// state only: the metrics handler never makes a blocking OpenSearch call
	// (the nightly probe worker refreshes the cache). 0 on
	// netops_opensearch_snapshot_restorable means NOT PROVEN restorable, and
	// "never probed" is deliberately the same 0 as "the probe failed" — an
	// unproven backup and a disproven one are the same operational state, which
	// is the whole lesson of 2026-08-27.
	s.dataProtect.Metrics().Write(w)
	// SNAPSHOT-RESTORABILITY-END
	// STORAGE-MEASUREMENT-BEGIN — netops_storage_bytes_measured{store,tenant},
	// the per-store measured/not-measured gauge and the staleness gauge, all
	// rendered from the sampler's cache. A store that was NOT measured emits no
	// bytes series at all: a zero-byte gauge and an unmeasured store must not
	// look the same, which is the presentation bug this was filed about.
	s.storageMeter.Metrics().Write(w)
	// STORAGE-MEASUREMENT-END
	// Tracker 410: the routine-syslog roll-up (nil-safe; cached state only).
	s.routineRollupMetrics.Write(w)
	// AI-SCORECARD-BEGIN
	s.aiScore.Write(w)
	s.nlqQueryLogMetrics.Write(w)                                // Iris query capture + corrections (N-C8); nil-safe
	s.aiDecisionMetrics.Write(w)                                 // Iris AI decision ledger appends (N-A6); nil-safe
	_ = s.irisStreamMetrics.Write(w)                             // best-effort: nil-safe; a failed scrape write surfaces to the scraper
	_ = s.aiProvCalls.Write(w)                                   // provider call latency/outcome + breaker state; nil-safe, best-effort
	_ = s.orgContextMetrics.Write(w)                             // Network context reads (N-F1); nil-safe, best-effort like the line above
	_ = s.tenantRunbookMetrics.Write(w)                          // tenant runbook harness runs + store ops (N-F2); nil-safe, best-effort like the line above
	_ = s.srcAuthorityMetrics.Write(w)                           // source-authority resolutions (N-F6); nil-safe, best-effort like the line above
	_ = iriscache.Write(w, s.irisAliasCache, s.irisContextCache) // Iris per-tenant caches (N-H4); best-effort like the lines above
	if s.aiToolGateway != nil {
		_ = s.aiToolGateway.Metrics.Write(w) // best-effort: a failed scrape write surfaces to the scraper, not here
	}
	// AI-SCORECARD-END
	// SECURITY-LANE-BEGIN
	if s.securityLane != nil {
		s.securityLane.Metrics().Write(w)
	}
	// SECURITY-LANE-END
	// CONFIG-BACKUP-BEGIN
	if s.configBackup != nil {
		s.configBackup.Metrics().Write(w)
	}
	if s.configDrift != nil {
		s.configDrift.Metrics().Write(w)
	}
	if s.configSync != nil {
		s.configSync.Metrics().Write(w)
	}
	// CONFIG-BACKUP-END
	// PACKET-CAPTURE-BEGIN
	if s.packetCapture != nil {
		s.packetCapture.Metrics().Write(w)
	}
	// PACKET-CAPTURE-END
	// OS-VERSION LADDER — how many version probes ran, by rung and outcome. It
	// is the only place an operator can see that (say) every gnmi rung is
	// reporting itself unavailable, which is the difference between "these
	// devices have no version source" and "we never wired one".
	if s.discovery != nil {
		s.discovery.WriteOSVersionMetrics(w)
	}
	// SNMP scan memory (tracker 366): failed writes, whether it was restored,
	// and how many remembered devices are stale. Nil-safe.
	s.snmpScan.WriteMetrics(w)
	// The registry's cross-owner overwrite guard (tenant scan scopes). Nil-safe.
	s.discovery.WriteMetrics(w)
	// LICENCE-BEGIN — emitted on every deployment including Community, so
	// "no licence" is a VALUE (the 36500-day sentinel) and never a gap in the
	// series. A vanished series must mean a scrape failure, not a state change.
	s.entitlements.WriteMetrics(w, time.Now().UTC())
	// The ceiling/usage/soft/overage families the 80/90/100 % soft-overage rules
	// divide. This call is ALSO what records the overage episode's start time,
	// so the number on a dashboard and the `overage_since` on the Licence page
	// come from one observation and cannot disagree.
	// licenceUsageScrape, NOT licenceUsage: the watched-prefix half is a pool
	// read, and a scrape may not wait on it for longer than its own budget. A
	// ceiling that misses the budget is emitted as not-measured (no usage
	// series) and its overage_since is carried from the durable register — the
	// heartbeat and liveness lines below keep flowing either way.
	s.entitlements.WriteUsageMetrics(w, s.licenceUsageScrape(r.Context()), time.Now().UTC())
	// LICENCE-END
	// METERING-BEGIN — the usage-metering series. Rendered from atomics the
	// hourly recorder already updated, so the scrape never blocks on a store,
	// and emitted even when nothing is wired (as zeros) so a vanished series
	// means a scrape failure rather than "we are fine".
	s.meteringRecorder.WriteMetrics(w)
	// METERING-END
	// IGP-MONITORING-BEGIN
	s.igpAPI.Metrics().Write(w) // nil-safe on both the API and the counter set
	// IGP-MONITORING-END
	// BMP-BEGIN
	s.bmpAPI.Metrics().Write(w) // nil-safe on both the API and the counter set
	// BMP-END
	// VMALERT-WEBHOOK-BEGIN — always written, even when the receiver is off, so
	// netops_alert_webhook_enabled distinguishes "nothing fired" from "the
	// delivery path was never wired".
	s.vmalertWebhookMetrics.Write(w) // nil-safe
	// The route CONFIGURATION's health: store readable, pages routed, SMS cap.
	platformalert.WriteMetrics(w, s.platformAlerts, s.platformAlertRouter) // nil-safe
	// VMALERT-WEBHOOK-END
	// DEBUG-ROUTES-BEGIN — ALWAYS written, with zeros when nothing is raised.
	// scripts/stack-watchdog.sh's DEBUG_LEVEL_STUCK class is the only layer that
	// survives this process being wedged, and it can see nothing but /metrics.
	// If these gauges were omitted while nothing was raised, "the check could
	// not run" and "the check passed" would look identical to it — the exact
	// inversion the 2026-09-02 post-mortem is about.
	if s.debugAPILevel != nil {
		fmt.Fprint(w, pipedebug.RenderMetrics(
			map[pipedebug.Module]pipedebug.LevelReader{pipedebug.ModuleAPI: s.debugAPILevel},
			s.debugParseFilter, s.debugRing))
	}
	// DEBUG-ROUTES-END
	// BGP-WATCH-BEGIN
	if s.bgpWatchEval != nil {
		s.bgpWatchEval.Metrics().Write(w)
	}
	// The feed's PROCESS-WIDE counters belong here and only here: the per-tenant
	// API body carries the caller's own ring/poll tally instead (§3a — an
	// aggregate over every tenant is other tenants' activity).
	if s.bgpFeed != nil {
		s.bgpFeed.WriteMetrics(w)
	}
	// BGP-WATCH-END
	if s.parserCovMetrics != nil {
		s.parserCovMetrics.Write(w)
	}
	if s.intMetrics != nil {
		s.intMetrics.write(w)
	}
	if s.tlsSrv != nil {
		s.tlsSrv.writeTLSMetrics(w)
	}
	if s.tlsPeerProber != nil {
		s.tlsPeerProber.WriteMetrics(w)
	}
	s.corrReconcile.WriteMetrics(w)
	// SNMP column walks that hit their row bound before the column ended
	// (collectors.snmpWalkColumn). Non-zero means some table was read partially.
	fmt.Fprint(w, "# HELP collector_snmp_walk_truncated_total SNMP column walks stopped by the row bound before the column ended (rows past it were not read).\n")
	fmt.Fprint(w, "# TYPE collector_snmp_walk_truncated_total counter\n")
	fmt.Fprintf(w, "collector_snmp_walk_truncated_total %d\n", collectors.SNMPWalkTruncatedTotal())
	if s.demMetrics != nil {
		s.demMetrics.Write(w)
	}
	if s.demExperienceMetrics != nil {
		// The experience module's own counters. They were incremented from the
		// first day of the lane and rendered nowhere: nothing called Write, so
		// a DEM ingest that started refusing every event was invisible here.
		s.demExperienceMetrics.Write(w)
	}
	if s.changeLedger != nil {
		s.changeLedger.Metrics().Write(w)
	}
	if s.changeLedgerBridge != nil {
		s.changeLedgerBridge.Metrics().Write(w)
	}
	if s.secMetrics != nil {
		s.secMetrics.Write(w)
	}
	if s.cloudBroker != nil {
		s.cloudBroker.Metrics().Write(w)
	}
	if s.hub != nil {
		fmt.Fprintf(w, "# HELP netops_ws_clients Currently connected WebSocket event clients.\n")
		fmt.Fprintf(w, "# TYPE netops_ws_clients gauge\n")
		fmt.Fprintf(w, "netops_ws_clients %d\n", s.hub.Count())
		fmt.Fprintf(w, "# HELP netops_ws_frames_dropped_total Event frames discarded because a client's send buffer was full.\n")
		fmt.Fprintf(w, "# TYPE netops_ws_frames_dropped_total counter\n")
		fmt.Fprintf(w, "netops_ws_frames_dropped_total %d\n", s.hub.Dropped())
	}
	fmt.Fprintf(w, "# HELP netops_ticketing_policy_conflicts_total Policy enables rejected because another policy is enabled for the tenant+system.\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_policy_conflicts_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_policy_conflicts_total %d\n", s.tktPolicyConflicts.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_policy_multi_enabled_total Fail-closed holds because multiple enabled policies were found for one tenant+system (invariant violation).\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_policy_multi_enabled_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_policy_multi_enabled_total %d\n", s.tktPolicyMultiEnabled.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_merged_redirects_total Manual ticket actions refused with the canonical id because the object was merged.\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_merged_redirects_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_merged_redirects_total %d\n", s.tktMergedRedirects.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_close_actions_enqueued_total Close actions (one close note, or a page resolve) queued after a root cause stayed closed through its settle window.\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_close_actions_enqueued_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_close_actions_enqueued_total %d\n", s.tktClose.Enqueued.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_close_already_tried_total Closed root causes whose ticket already had its close action delivered or given up (not re-sent).\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_close_already_tried_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_close_already_tried_total %d\n", s.tktClose.AlreadyTried.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_close_tenant_mismatch_total Close actions refused because a ticket link and its correlation object belong to different tenants (invariant violation).\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_close_tenant_mismatch_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_close_tenant_mismatch_total %d\n", s.tktClose.TenantMismatch.Load())
	fmt.Fprintf(w, "# HELP netops_ticketing_close_failures_total Close sweep passes, audit reads or enqueues that failed.\n")
	fmt.Fprintf(w, "# TYPE netops_ticketing_close_failures_total counter\n")
	fmt.Fprintf(w, "netops_ticketing_close_failures_total %d\n", s.tktClose.Failures.Load())
	// Backfill pass integrity (ultra 3/5). invalid_rows > 0 means the pick
	// returned rows that can never be folded — the watermark advanced past them
	// and this counter is their only trace. rescan_failures > 0 means a phase-1
	// re-scan died without blocking the forward phase; rescan_skips climbing
	// means a region behind the mark is being skipped as deterministically
	// unreadable and reconcile-repaired rows there may go unsnapshotted.
	fmt.Fprintf(w, "# HELP netops_timeintel_invalid_rows_total Backfill pick rows that failed validation — permanently unprocessable; the watermark advanced past them.\n")
	fmt.Fprintf(w, "# TYPE netops_timeintel_invalid_rows_total counter\n")
	fmt.Fprintf(w, "netops_timeintel_invalid_rows_total %d\n", s.timeIntelInvalidRows.Load())
	fmt.Fprintf(w, "# HELP netops_timeintel_rescan_failures_total Backfill phase-1 re-scans that failed; the forward (mark-advancing) phase still ran.\n")
	fmt.Fprintf(w, "# TYPE netops_timeintel_rescan_failures_total counter\n")
	fmt.Fprintf(w, "netops_timeintel_rescan_failures_total %d\n", s.timeIntelRescanFailures.Load())
	fmt.Fprintf(w, "# HELP netops_timeintel_rescan_skips_total Bounded forward moves of the re-scan floor past a ClickHouse-refused region behind the watermark.\n")
	fmt.Fprintf(w, "# TYPE netops_timeintel_rescan_skips_total counter\n")
	fmt.Fprintf(w, "netops_timeintel_rescan_skips_total %d\n", s.timeIntelRescanSkips.Load())
	// F-25: the brute-force throttle's pressure was entirely invisible — it went
	// fail-open at its cap with no log and no metric, so "lockout: enabled" in
	// Security Settings could be a lie for months. Saturation > 0 means sign-ins
	// are being refused; evictions climbing means a spray is in progress.
	if s.loginThrottle != nil {
		fmt.Fprintf(w, "# HELP netops_login_throttle_accounts Accounts currently tracked by the failed-login throttle.\n")
		fmt.Fprintf(w, "# TYPE netops_login_throttle_accounts gauge\n")
		fmt.Fprintf(w, "netops_login_throttle_accounts %d\n", s.loginThrottle.Size())
		fmt.Fprintf(w, "# HELP netops_login_throttle_evictions_total Unlocked failure records evicted (LRU) to make room at the cap — a username spray in progress.\n")
		fmt.Fprintf(w, "# TYPE netops_login_throttle_evictions_total counter\n")
		fmt.Fprintf(w, "netops_login_throttle_evictions_total %d\n", s.loginThrottle.Evictions())
		fmt.Fprintf(w, "# HELP netops_login_throttle_swept_total Stale failed-login records reclaimed by the janitor.\n")
		fmt.Fprintf(w, "# TYPE netops_login_throttle_swept_total counter\n")
		fmt.Fprintf(w, "netops_login_throttle_swept_total %d\n", s.loginThrottle.Sweeps())
		fmt.Fprintf(w, "# HELP netops_login_throttle_saturated_total Sign-ins refused because every throttle slot held a live lock (fail-closed).\n")
		fmt.Fprintf(w, "# TYPE netops_login_throttle_saturated_total counter\n")
		fmt.Fprintf(w, "netops_login_throttle_saturated_total %d\n", s.loginThrottle.Saturations())
	}
	// Tracker 322: sign-ins the SERVER refused because a session-path store
	// write could not finish under pressure. Distinct from the throttle
	// counters above, which count what CALLERS did wrong. Emitted every scrape,
	// including as a zero, so a vanished series still means a scrape failure.
	fmt.Fprintf(w, "# HELP netops_login_store_pressure_refusals_total Sign-ins refused with a retryable 503 because a session-path store write could not complete under pressure.\n")
	fmt.Fprintf(w, "# TYPE netops_login_store_pressure_refusals_total counter\n")
	fmt.Fprintf(w, "netops_login_store_pressure_refusals_total %d\n", loginStorePressureRefusals.Load())
	// Tracker 300 §2.6: the legacy lazy bind is the ONE place username equality
	// is ever consulted, and it is flagged for the owner's veto — so it is
	// counted. A converged estate never increments this again.
	fmt.Fprintf(w, "# HELP netops_identity_legacy_bound_total Pre-migration federated accounts adopted by the bounded §2.6 legacy identity bind since boot.\n")
	fmt.Fprintf(w, "# TYPE netops_identity_legacy_bound_total counter\n")
	fmt.Fprintf(w, "netops_identity_legacy_bound_total %d\n", s.identityLegacyBinds.Load())
	// Owner Decision 2 (2026-09-13): the migration must be MEASURABLE — how much of
	// the estate was migrated deterministically, how much is waiting in an explicit
	// unresolved state, and how much needs a human. The four states partition the
	// accounts, so the four gauges sum to the account count.
	fmt.Fprintf(w, "# HELP netops_identity_migration_accounts Accounts by identity-migration state (bound-deterministic|bound-legacy-lazy|unresolved|ambiguous).\n")
	fmt.Fprintf(w, "# TYPE netops_identity_migration_accounts gauge\n")
	fmt.Fprintf(w, "netops_identity_migration_accounts{state=%q} %d\n", "bound-deterministic", s.identityBoundDeterministic.Load())
	fmt.Fprintf(w, "netops_identity_migration_accounts{state=%q} %d\n", "bound-legacy-lazy", s.identityBoundLegacyLazy.Load())
	fmt.Fprintf(w, "netops_identity_migration_accounts{state=%q} %d\n", "unresolved", s.identityUnresolved.Load())
	fmt.Fprintf(w, "netops_identity_migration_accounts{state=%q} %d\n", "ambiguous", s.identityAmbiguous.Load())
	fmt.Fprintf(w, "# HELP netops_identity_legacy_bind_total Outcomes of the constrained legacy identity bind since boot.\n")
	fmt.Fprintf(w, "# TYPE netops_identity_legacy_bind_total counter\n")
	fmt.Fprintf(w, "netops_identity_legacy_bind_total{result=%q} %d\n", "bound", s.identityLegacyBinds.Load())
	fmt.Fprintf(w, "netops_identity_legacy_bind_total{result=%q} %d\n", "ambiguous", s.identityLegacyBindAmbiguous.Load())
	fmt.Fprintf(w, "netops_identity_legacy_bind_total{result=%q} %d\n", "refused", s.identityLegacyBindRefused.Load())
	// F-21: a response body that failed to encode used to be a 200 with zero
	// bytes and no trace anywhere. This counter is that trace.
	fmt.Fprintf(w, "# HELP netops_json_encode_failures_total Responses that failed to JSON-encode and were answered 500 instead of an empty 200.\n")
	fmt.Fprintf(w, "# TYPE netops_json_encode_failures_total counter\n")
	fmt.Fprintf(w, "netops_json_encode_failures_total %d\n", jsonEncodeFailures.Load())
	fmt.Fprintf(w, "# HELP netops_json_write_failures_total Response bodies that encoded but could not be written (client disconnected mid-response).\n")
	fmt.Fprintf(w, "# TYPE netops_json_write_failures_total counter\n")
	fmt.Fprintf(w, "netops_json_write_failures_total %d\n", jsonWriteFailures.Load())
	// Tracker 282(f): a parser that panics on device output no longer kills the
	// api. The recovery marks that device failed, but a failed device looks like
	// an unreachable device from the outside — this counter is the only place a
	// PARSER BUG reached by real device bytes is distinguishable from a router
	// that did not answer. Always written, including as a zero, so a vanished
	// series means a scrape failure rather than "the parsers got healthy".
	fmt.Fprintf(w, "# HELP netops_protocoldiag_collector_panics_total Device collections that ended in a recovered parser panic. Any non-zero value is a bug in a show-output parser.\n")
	fmt.Fprintf(w, "# TYPE netops_protocoldiag_collector_panics_total counter\n")
	fmt.Fprintf(w, "netops_protocoldiag_collector_panics_total %d\n", protocoldiag.CollectorPanics())
	fmt.Fprintf(w, "# HELP netops_metric_nonfinite_total Metric samples dropped because the store returned NaN/±Inf.\n")
	fmt.Fprintf(w, "# TYPE netops_metric_nonfinite_total counter\n")
	fmt.Fprintf(w, "netops_metric_nonfinite_total %d\n", metricval.NonFinite())
	// F-22: alert delivery had no counter at all — a page lost to a transient
	// 502 during an incident was invisible.
	if s.notifier != nil {
		s.notifier.WriteMetrics(w)
	}
	// N1: the security notifier's decisions (nil-safe).
	s.secNotify.Metrics().Write(w)
	// The Security Overview's reads and unreadable sources (nil-safe).
	s.secOverview.Metrics().Write(w)
	// Tracker 359: routing outcomes of tenant watch alerts (nil-safe).
	s.tenantWatch.WriteMetrics(w)
}

// ---- helpers ----------------------------------------------------------------

// jsonEncodeFailures / jsonWriteFailures make the two ways a response can fail
// to reach the client countable (§10). Package-level because writeJSON is a free
// function called from ~400 sites and threading a server through all of them
// would be a far larger change than the defect warrants; they are write-only
// atomics with no configuration, so there is no mutable global state to race on.
var (
	jsonEncodeFailures atomic.Uint64
	jsonWriteFailures  atomic.Uint64
	// loginStorePressureRefusals counts sign-ins refused with a retryable 503
	// because a session-path store write could not complete under pressure
	// (tracker 322). Same reasoning as the two above: a write-only atomic, set
	// from a free-standing refusal helper, with no configuration to race on.
	// Without it, "nobody could log in for an hour" stays anecdotal.
	loginStorePressureRefusals atomic.Uint64
)

// writeJSON encodes body as the response.
//
// F-21: this used to be `w.WriteHeader(status)` followed by
// `_ = json.NewEncoder(w).Encode(body)`. Encode marshals into an internal
// buffer BEFORE writing anything, so a body containing a NaN or ±Inf float
// (json: unsupported value: NaN) produced a 200 OK with
// Content-Type: application/json and ZERO BYTES — no log, no metric, at any of
// ~400 call sites. NaN reaches response structs from unguarded ParseFloat on
// VictoriaMetrics/ClickHouse values ("NaN" parses successfully), so a metric
// that goes NaN turns an endpoint into a silent empty-200 generator and the UI
// renders "no data" for a live fault.
//
// Marshalling FIRST is the whole fix: the status line is committed only once
// there is a body to send, so an encode failure can still be answered honestly
// with a 500 the caller can see.
func writeJSON(w http.ResponseWriter, status int, body any) {
	buf, err := json.Marshal(body)
	if err != nil {
		jsonEncodeFailures.Add(1)
		logError("http", "response body failed to encode — answering 500 instead of an empty 200", map[string]any{
			"err":             err.Error(),
			"body_type":       fmt.Sprintf("%T", body),
			"intended_status": status,
		})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"error\":\"response encoding failed\",\"code\":\"RESPONSE_ENCODE_FAILED\"}\n")) // last-resort constant payload; the client is gone if this fails
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// Trailing newline keeps the bytes identical to the previous Encoder path.
	if _, err := w.Write(append(buf, '\n')); err != nil {
		// The status line is already committed and the connection is gone, so
		// there is nothing to report to the client — but a rising counter still
		// distinguishes "clients disconnect mid-response" from "all is well".
		jsonWriteFailures.Add(1)
	}
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

// writeJSONError is writeError plus a stable, machine-readable code the SPA can
// branch on (e.g. SESSION_IDLE_TIMEOUT → clear tokens + redirect to login).
func writeJSONError(w http.ResponseWriter, status int, msg, code string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// oidcProvider returns the current live SSO provider. It is swapped atomically
// when an operator saves OIDC config, so readers always see a consistent,
// fully-built provider without locking.
func (s *server) oidcProvider() *oidcProvider { return s.oidc.Load() }

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string) bool { return os.Getenv(key) == "true" }

// featuresAPI binds the Features page (internal/featureflags) to this server:
// requirePlatformAdmin for every route, the strict audit trail, and the
// restart gate Run waits on.
func (s *server) featuresAPI() *featureflags.API {
	return featureflags.NewAPI(s.features, s.restart, featureflags.Deps{
		Authz: func(w http.ResponseWriter, r *http.Request) (featureflags.Caller, bool) {
			claims, ok := s.requirePlatformAdmin(w, r)
			return featureflags.Caller{Subject: claims.Sub, APIKey: strings.HasPrefix(claims.Sub, "apikey:")}, ok
		},
		AuditStrict: func(e featureflags.AuditEntry) error { return s.audit.RecordStrict(featureAudit(e)) },
		Audit:       func(e featureflags.AuditEntry) { s.audit.Record(featureAudit(e)) },
		WriteJSON:   writeJSON,
		WriteErr:    writeError,
		LogInfo:     func(msg string, f map[string]any) { logInfo("features", msg, f) },
		Supervised:  func() bool { return featureflags.Supervised(os.LookupEnv) },
		Now:         time.Now,
	})
}

func featureAudit(e featureflags.AuditEntry) AuditEvent {
	return AuditEvent{Actor: e.Subject, Cross: true, Method: e.Method, Path: e.Path, Status: e.Status, Decision: e.Outcome, Detail: e.Detail}
}

// ---------------------------------------------------------------------------
// Package-wide helpers (Phase-2 Wave 0b consolidation, 2026-07-29).
//
// Each of these used to live in the file that first needed it — which pinned
// that file in the root, because a file cannot be extracted while it hosts
// helpers the whole package calls. They live with the composition root now;
// per the §2 no-utils-package rule they stay in main rather than forming a
// shared package.
// ---------------------------------------------------------------------------

func envInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// secEnvDuration reads a positive integer-seconds env var, clamped to [min,max].
func secEnvDuration(key string, def, lo, hi int) time.Duration {
	v := def
	if s := strings.TrimSpace(os.Getenv(key)); s != "" {
		if n, err := parseIntStrict(s); err == nil {
			v = n
		}
	}
	if v < lo {
		v = lo
	}
	if v > hi {
		v = hi
	}
	return time.Duration(v) * time.Second
}

// orDefault returns s unless blank, else def.
func orDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// corr builds the correlation fields stamped on every pipeline log line so a
// single `grep execution_id` reconstructs a report's whole lifecycle.
func corr(execID, tenant, scheduleID, jobID, workerID string) map[string]any {
	m := map[string]any{"execution_id": execID, "tenant_id": tenant, "schedule_id": scheduleID}
	if jobID != "" {
		m["job_id"] = jobID
	}
	if workerID != "" {
		m["worker_id"] = workerID
	}
	return m
}

func merge(a, b map[string]any) map[string]any {
	out := make(map[string]any, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func errf(err error) map[string]any { return map[string]any{"error": err.Error()} }

// ---- small JSON/value helpers (ClickHouse FORMAT JSON yields any-typed cells) ----

func asStr(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", x)
	}
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		// ClickHouse can hand back a non-finite float directly (nan/inf in a
		// JSON number position); sanitise it here too, not just the string form.
		return metricval.Sanitize(x)
	case string:
		// F-21: ParseFloat("NaN") succeeds and the NaN lands in a health-score
		// response field, where it (a) fails the JSON encode for the entire
		// response and (b) compares false against every threshold above.
		return metricval.FiniteOrZero(x)
	}
	return 0
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x == "1" || x == "true"
	}
	return false
}

// affectedDevices extracts device names from the affected field, which is a
// {"devices":[...],"paths":[...]} object (string-encoded or already parsed).
func affectedDevices(v any) []string {
	parse := func(m map[string]any) []string {
		var out []string
		if ds, ok := m["devices"].([]any); ok {
			for _, e := range ds {
				if s := asStr(e); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	}
	switch x := v.(type) {
	case map[string]any:
		return parse(x)
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		var m map[string]any
		if json.Unmarshal([]byte(x), &m) == nil {
			return parse(m)
		}
	}
	return nil
}

// The cross-origin allowlist (SR-005, tracker 439). The SPA is served
// same-origin behind nginx on :8000, so by DEFAULT no CORS headers are emitted
// (the previous wildcard `*` let any site read API JSON if it held a token, and
// broadcast the full method surface). Only the origins on the list — the
// platform administrator's saved list (Platform → Configuration → Cross-origin
// access), else the install value CORS_ALLOWED_ORIGINS — may call the API from
// a browser; the real-user tag on a customer's pages is the reason it exists.

// buildCORSAllowlist loads the saved list over the install value. A store that
// cannot be read keeps the install value in force — loudly (§10).
func buildCORSAllowlist() *corsallow.Allowlist {
	a := corsallow.New(corsallow.KVStore{Key: corsallow.DefaultKey, LoadFn: platformdb.Load, SaveFn: platformdb.Save},
		os.Getenv("CORS_ALLOWED_ORIGINS"))
	for _, d := range a.EnvDropped() {
		logWarn("cors", "CORS_ALLOWED_ORIGINS entry refused — it is not a browser origin, so it allows nothing", map[string]any{"why": d})
	}
	if err := a.Load(); err != nil {
		logError("cors", "the saved cross-origin allowlist could not be used — the install value (CORS_ALLOWED_ORIGINS) is in force until it can", errf(err))
	}
	return a
}

// corsAllowed reports whether a browser Origin is on the list in force.
func (s *server) corsAllowed(origin string) bool { return s.corsAllow.Allowed(origin) } // nil-safe

// corsAPI binds the Cross-origin access setting (internal/corsallow):
// requirePlatformAdmin (platform-GLOBAL plumbing, CLAUDE.md §3a rule 3 — never
// requireAdmin, which a tenant admin passes), the strict audit trail first.
func (s *server) corsAPI() *corsallow.API {
	return corsallow.NewAPI(s.corsAllow, corsallow.Deps{
		Authz: func(w http.ResponseWriter, r *http.Request) (corsallow.Caller, bool) {
			claims, ok := s.requirePlatformAdmin(w, r)
			return corsallow.Caller{Subject: claims.Sub, APIKey: strings.HasPrefix(claims.Sub, "apikey:")}, ok
		},
		AuditStrict: func(e corsallow.AuditEntry) error { return s.audit.RecordStrict(corsAudit(e)) },
		Audit:       func(e corsallow.AuditEntry) { s.audit.Record(corsAudit(e)) },
		WriteJSON:   writeJSON,
		WriteErr:    writeError,
		LogInfo:     func(msg string, f map[string]any) { logInfo("cors", msg, f) },
		Now:         time.Now,
	})
}

func corsAudit(e corsallow.AuditEntry) AuditEvent {
	return AuditEvent{Actor: e.Subject, Cross: true, Method: e.Method, Path: e.Path, Status: e.Status, Decision: e.Outcome, Detail: e.Detail}
}

// withCORS reflects an allowlisted Origin. `allowed` is consulted on EVERY
// request, so a change saved on the settings page applies at once — no restart.
func withCORS(allowed func(origin string) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		// Reflect ONLY an explicitly-allowlisted origin — never a wildcard.
		if origin != "" && allowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// maxRequestBodyBytes is the global per-request body backstop. nginx caps ingress
// at 50m, but in TLS/mTLS mode the Go server is reachable directly (bypassing
// nginx), and most handlers decode JSON without their own MaxBytesReader (SR-012).
// This wraps every request body so an oversized payload is refused at the reader
// rather than fully buffered into a struct. Tighter per-handler caps (copilot
// 256 KiB, login 64 KiB, the 1 MiB config handlers) still apply on top — the
// inner, smaller limit wins. Override with MAX_REQUEST_BODY_BYTES.
func maxRequestBodyBytes() int64 {
	if v := os.Getenv("MAX_REQUEST_BODY_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 50 << 20 // 50 MiB, matching nginx client_max_body_size
}

// preAuthMaxBodyBytes caps the request body on every UNAUTHENTICATED route
// (F-32).
//
// The global 50 MiB backstop is correctly placed and nothing is truly
// unbounded — but 50 MiB decoded into Go structs amplifies 3-5×, and the routes
// that can be hit with no credentials at all are the ones where that matters:
// /api/auth/refresh, /logout, /change-password, /api/auth/ldap/login and
// /api/auth/tacacs/login all decoded a body with no cap of their own, while
// /api/auth/login right next to them was correctly capped at 64 KiB. That is a
// sibling inconsistency, and closing it per-handler would only close today's
// five: capping by ROUTE CLASS means the next public route inherits the bound
// whether or not its author remembers.
//
// 256 KiB rather than 64 KiB because /api/auth/sso/callback carries a signed
// SAML/OIDC assertion, which is legitimately tens of kilobytes. Still ~200×
// tighter than the global cap.
const preAuthMaxBodyBytes int64 = 256 << 10

// isPublicPath reports whether a path is reachable without a Bearer token.
// Shares the single publicPaths list with withAuth, so the two can never drift.
func isPublicPath(p string) bool {
	for _, pub := range publicPaths {
		if p == pub {
			return true
		}
	}
	// TENANT-SIGNIN-BEGIN — the per-tenant SSO URLs (tracker 276) run BEFORE any
	// session exists, exactly like /api/auth/sso/callback next to them, so they
	// are public by the same reasoning. They are also PRE-AUTH, so they inherit
	// the 256 KiB pre-auth body cap through this same predicate rather than
	// needing a cap of their own. Prefix rather than exact match because the
	// tenant slug is part of the path; the handler resolves it fail-closed and
	// refuses anything that is not exactly …/sso/{alias}/{callback,login}.
	if _, _, _, _, ok := tenantlocator.ParseCallbackPath(p); ok {
		return true
	}
	// TENANT-SIGNIN-END
	return false
}

// VMALERT-WEBHOOK-BEGIN — the vmalert delivery path (internal/alertwebhook).

// alertWebhookLog adapts the package's injected LogFunc onto the structured
// app log (§10). The receiver NEVER passes a credential in these fields.
func alertWebhookLog(level, msg string, fields map[string]any) {
	applog.Log(level, "alertwebhook", msg, fields)
}

// buildPlatformAlertRoute wires the PLATFORM self-health route's settings
// (owner decision 2026-11-11, binding: "configured from the GUI and not via
// env. Block that option."). The record lives in the platform kv (app_kv on
// Postgres, a 0600 file otherwise) with its secrets sealed under the platform
// DEK; the router resolves it per push for the vmalert receiver.
//
// THE ENV PATH IS BLOCKED: PLATFORM_ALERTS_NTFY_* is not read at all, and
// WATCHDOG_NTFY_TOPIC is no longer a fallback destination (it stays in the
// environment for the product channel's refusal only). A value left set is
// named in ONE boot WARN and on the admin page, so nobody believes it still
// does something. There is deliberately no import of it into the store.
func (s *server) buildPlatformAlertRoute() (*platformalert.Store, *platformalert.Router, []string) {
	log := func(level, msg string, f map[string]any) { applog.Log(level, "platformalert", msg, f) }
	store := platformalert.NewStore(platformalert.StoreDeps{
		Key:  platformalert.DefaultKey,
		Load: platformdb.Load,
		Save: platformdb.Save,
		Seal: func(field, v string) (string, error) { return sealFn(s.vault)("", field, v) },
		Open: func(field, v string) (string, error) { return openFn(s.vault)("", field, v) },
		Log:  log,
		// The sealed last-good copy on the data volume, used only when the
		// store cannot be read at boot (Postgres flapping, an unreadable
		// record) — so pages keep reaching the configured channels instead of
		// nobody. Opening it still needs the vault; see StoreDeps.CachePath.
		CachePath:  filepath.Join(envOr("DATA_DIR", "/data"), "platform_alert_route.lastgood.json"),
		ReadCache:  os.ReadFile,
		WriteCache: func(p string, b []byte) error { return platformdb.WriteFileAtomic(p, b, 0o600) },
	})
	router := platformalert.NewRouter(platformalert.RouterDeps{Store: store, Budgets: s.pushBudgets})
	ignored := platformalert.RetiredEnvSet(os.LookupEnv)
	if len(ignored) > 0 {
		logWarn("platformalert", "IGNORED: "+strings.Join(ignored, ", ")+" — platform alert destinations are no longer read from the environment; "+
			"configure them in "+alertwebhook.GUILocation+" (remove these from .env)", map[string]any{"ignored": ignored, "where": alertwebhook.GUILocation})
	}
	cur := store.Current()
	if platformalert.WatchdogFallbackIgnored(os.LookupEnv, cur) {
		ignored = append(ignored, platformalert.WatchdogTopicEnv+" (as the platform alert destination)")
		logWarn("platformalert", platformalert.WatchdogTopicEnv+" is set but is no longer where platform alerts go: it only stops product channels from reusing the watchdog's topic. "+
			"Set the platform alert destination in "+alertwebhook.GUILocation, map[string]any{"where": alertwebhook.GUILocation})
	}
	if !cur.PageRouted() {
		// LOUD at boot too (§10); the receiver adds its own once-only line at
		// the first undelivered alert, and the gauge stays at 0 until fixed.
		logWarn("platformalert", "platform self-health alerts reach NOBODY: no channel is configured for pages — set one up in "+alertwebhook.GUILocation,
			map[string]any{"where": alertwebhook.GUILocation})
	}
	return store, router, ignored
}

// platformAlertAPI binds the Platform alerts page (internal/platformalert):
// requirePlatformAdmin for every route (platform-GLOBAL config, CLAUDE.md
// §3a rule 3 — never requireAdmin, which a tenant admin passes), the strict
// audit trail, and the structured log.
func (s *server) platformAlertAPI() *platformalert.API {
	return platformalert.NewAPI(s.platformAlerts, s.platformAlertRouter, platformalert.Deps{
		Authz: func(w http.ResponseWriter, r *http.Request) (platformalert.Caller, bool) {
			claims, ok := s.requirePlatformAdmin(w, r)
			return platformalert.Caller{Subject: claims.Sub, APIKey: strings.HasPrefix(claims.Sub, "apikey:")}, ok
		},
		AuditStrict: func(e platformalert.AuditEntry) error { return s.audit.RecordStrict(platformAlertAudit(e)) },
		Audit:       func(e platformalert.AuditEntry) { s.audit.Record(platformAlertAudit(e)) },
		WriteJSON:   writeJSON,
		WriteErr:    writeError,
		Log:         func(level, msg string, f map[string]any) { applog.Log(level, "platformalert", msg, f) },
		IgnoredEnv:  s.platformAlertIgnoredEnv,
		Now:         time.Now,
	})
}

// ── Outbound network (internal/egress) ─────────────────────────────────────

// buildEgressManager builds the shared outbound layer over the installation
// settings (EGRESS_HTTPS_PROXY / HTTPS_PROXY / NO_PROXY, OUTBOUND_HTTPS_CA_FILE)
// and installs it into every outbound seam: the SSRF-guarded safehttp clients
// (notification channels, ITSM/ticketing adapters, TAC case connectors, chat
// ops, the vendor advisory sync), the Iris model providers, the cloud
// credential exchanges and probes, and SMTP TLS. The NMS controller client and
// the BGP fetchers are wired where they are built.
func buildEgressManager() *egress.Manager {
	m := egress.NewManager(egress.Options{
		Env: egress.EnvFrom(os.LookupEnv),
		Log: func(level, msg string, f map[string]any) { applog.Log(level, "egress", msg, f) },
	})
	installEgressSeams(m)
	return m
}

func installEgressSeams(m *egress.Manager) {
	safehttp.SetEgress(m.RoundTripper(egress.Guarded()))
	ai.SetProviderTransport(m.RoundTripper(egress.Open("model-providers")))
	cloudconn.SetEgressTransport(m.RoundTripper(egress.Open("cloud-connectors")))
	notify.SetOutboundRoots(m.RootCAs)
}

// buildEgressStore loads the platform-global Outbound network record (sealed
// proxy password) and applies it — and every later change — to s.egress live.
func (s *server) buildEgressStore() *egress.Store {
	if s.egress == nil {
		return nil
	}
	return egress.NewStore(egress.StoreDeps{
		Key:      egress.DefaultKey,
		Load:     platformdb.Load,
		Save:     platformdb.Save,
		Seal:     func(field, v string) (string, error) { return sealFn(s.vault)("", field, v) },
		Open:     func(field, v string) (string, error) { return openFn(s.vault)("", field, v) },
		Log:      func(level, msg string, f map[string]any) { applog.Log(level, "egress", msg, f) },
		OnChange: s.egress.Apply,
	})
}

// egressAPI binds the Outbound network page: requirePlatformAdmin on every
// route (platform-GLOBAL plumbing, CLAUDE.md §3a rule 3 — never requireAdmin,
// which a tenant admin passes), the strict audit trail first, the SSRF dial
// guard on Test connection, and the advisory sources as extra test targets.
func (s *server) egressAPI() *egress.API {
	return egress.NewAPI(s.egressStore, s.egress, egress.Deps{
		Authz: func(w http.ResponseWriter, r *http.Request) (egress.Caller, bool) {
			claims, ok := s.requirePlatformAdmin(w, r)
			return egress.Caller{Subject: claims.Sub, APIKey: strings.HasPrefix(claims.Sub, "apikey:")}, ok
		},
		AuditStrict: func(e egress.AuditEntry) error { return s.audit.RecordStrict(egressAudit(e)) },
		Audit:       func(e egress.AuditEntry) { s.audit.Record(egressAudit(e)) },
		WriteJSON:   writeJSON,
		WriteErr:    writeError,
		Log:         func(level, msg string, f map[string]any) { applog.Log(level, "egress", msg, f) },
		Now:         time.Now,
		Extra:       s.advisoryDestinations,
		Prober:      &egress.Prober{M: s.egress, DialGuard: egress.Guarded().DialGuard},
	})
}

func egressAudit(e egress.AuditEntry) AuditEvent {
	return AuditEvent{Actor: e.Subject, Cross: true, Method: e.Method, Path: e.Path, Status: e.Status, Decision: e.Outcome, Detail: e.Detail}
}

// advisoryDestinations lists the vendor advisory sources the running profiles
// name, as Test connection targets (and allowlist entries).
func (s *server) advisoryDestinations() []egress.Destination {
	if s.advSync == nil {
		return nil
	}
	var out []egress.Destination
	for _, src := range s.advSync.Sources() {
		out = append(out, egress.Destination{ID: "advisory-" + src.ID, Feature: egress.FeatureAdvisories,
			Label: "Advisory source " + src.ID, URL: src.URL, Public: true})
	}
	return out
}

// egressAnnotated adds the shared Outbound network sentence to an outbound
// test failure the platform administrator fixes there (an untrusted
// TLS-inspection certificate, a proxy refusal); other errors pass unchanged.
func egressAnnotated(err error) error {
	if hint := egress.Explain(err); hint != "" {
		return fmt.Errorf("%w — %s", err, hint)
	}
	return err
}

func platformAlertAudit(e platformalert.AuditEntry) AuditEvent {
	return AuditEvent{Actor: e.Subject, Cross: true, Method: e.Method, Path: e.Path, Status: e.Status, Decision: e.Outcome, Detail: e.Detail}
}

// handleVMAlertWebhook serves the Alertmanager-v2 receiver vmalert POSTs to.
//
// The route is registered only when the receiver was built, so a nil handler
// here should be unreachable; it answers 404 anyway rather than panicking —
// fail-closed is cheaper than a nil deref in the process that is supposed to
// notice outages.
func (s *server) handleVMAlertWebhook(w http.ResponseWriter, r *http.Request) {
	if s.vmalertWebhook == nil {
		http.NotFound(w, r)
		return
	}
	s.vmalertWebhook(w, r)
}

// VMALERT-WEBHOOK-END

// requestBodyLimit picks the byte cap for a request: the tight pre-auth cap for
// unauthenticated routes, the global backstop for everything else.
func requestBodyLimit(path string, global int64) int64 {
	if isPublicPath(path) && preAuthMaxBodyBytes < global {
		return preAuthMaxBodyBytes
	}
	return global
}

func withBodyLimit(limit int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, requestBodyLimit(r.URL.Path, limit))
		}
		next.ServeHTTP(w, r)
	})
}

// decodeJSONBody decodes the request body into dst under a PER-HANDLER byte cap
// (F-32). Defence in depth behind the route-class cap above: a handler that
// knows its payload is small (a token, a credential pair) should say so, so the
// bound survives the handler being reused on a non-public route.
func decodeJSONBody(w http.ResponseWriter, r *http.Request, max int64, dst any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, max)).Decode(dst)
}

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		logInfo("http", "request", map[string]any{
			"method": r.Method,
			// PIPE-HIGH-2: every line this writes is shipped to OpenSearch and
			// kept for the retention window, so a capability token in the path
			// would become a searchable, replayable bearer credential. Mask it
			// here — the route survives, the credential does not.
			"path":        maskCapabilityTokenPath(r.URL.Path),
			"status":      rw.status,
			"duration_ms": time.Since(start).Milliseconds(),
			"remote":      r.RemoteAddr,
		})
	})
}

// statusRecorder captures the response status code without altering the
// rest of the http.ResponseWriter contract.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap exposes the wrapped writer to http.ResponseController (Go 1.20+), so
// Flush and SetWriteDeadline reach the connection through the logging and
// audit wrappers. Without it a streamed response (Iris progress events,
// tracker 337 N-E2) is silently buffered until the handler returns.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Hijack lets the wrapped writer pass through to the underlying connection so
// the WebSocket endpoint (/api/events) can take over the socket. Without this
// the logging wrapper hides http.Hijacker and the upgrade fails with
// "server doesn't support connection hijack".
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

// ── Parser coverage wiring (programme A6) ───────────────────────────────────
//
// parsercov holds no ambient authority: which permission each abstract gate
// maps onto, which transports it gets and where the replicas are all arrive
// here, explicitly (the secapi precedent).

// parserCovAuthz maps parsercov's abstract gates onto this platform's RBAC and
// resolves the caller's tenant scope.
//
// GATE CHOICE (§3a rule 3 — "pick the right gate"):
//   - STATS is requirePlatformAdmin. Parser counters are process-wide facts
//     about the whole fleet's parser, not one tenant's rows. A scope-blind
//     requireAdmin would be satisfied by a tenant admin's full
//     administration:admin — a privilege leak, not a convenience.
//   - WRITE (drafting a catalog proposal) is alerts:write: a proposal is
//     detection-content working state, and it APPLIES NOTHING.
//   - READ is infrastructure:read, the same gate every other log surface uses;
//     the tenant filter is applied on top.
//
// It also resolves the OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted)
// and hands it to the module on the Principal. This lane samples RAW, UNPARSED
// log lines verbatim, which is substantially the data the interactive log search
// serves — and logs.go already honours the restriction, so a second door onto it
// that did not would make the switch decorative. It is resolved with the SAME
// primitive logs.go uses (operatorTelemetryRestriction, the tenant_id form)
// rather than a second implementation, because the documents already carry the
// owning tenant id.
//
// STATS is left alone on purpose: those counters are the parser process's own
// totals across the fleet, not any tenant's rows, so there is nothing there for
// the restriction to hide.
func (s *server) parserCovAuthz(w http.ResponseWriter, r *http.Request, gate parsercov.Gate) (parsercov.Principal, bool) {
	var claims jwtClaims
	var ok bool
	switch gate {
	case parsercov.GateStats:
		claims, ok = s.requirePlatformAdmin(w, r)
	case parsercov.GateWrite:
		claims, ok = s.requirePerm(w, r, "alerts", LevelWrite)
	default:
		claims, ok = s.requirePerm(w, r, "infrastructure", LevelRead)
	}
	if !ok {
		return parsercov.Principal{}, false
	}
	// The read and propose lanes hand back raw log lines and templates that keep
	// any word with no digit in it, a username included (D7), so they need log
	// access as well. The stats gate is engine counters, not lines.
	if gate != parsercov.GateStats && !s.roles.Allows(claims.Role, logsReadModule, LevelRead) {
		writeError(w, http.StatusForbidden, errors.New(logsReadModule+" read permission required"))
		return parsercov.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	claim, _ := s.untaggedClaimFor(claims) // unambiguous identities only (tracker 370)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return parsercov.Principal{
		Tenant: tenant, Cross: cross, Subject: claims.Sub,
		DeviceKeys: claim.Keys, DeviceAddrs: claim.Addrs,
		Deny: deny, ExcludeTenants: exclude,
	}, true
}

// parserCovDeps assembles the injected collaborators. Called AFTER
// parserCovMetrics is set, so the API never captures a nil counter set.
func (s *server) parserCovDeps() parsercov.Deps {
	return parsercov.Deps{
		Authz:  s.parserCovAuthz,
		Search: openSearch,
		// The fetcher carries the internal-mTLS transport and its own response
		// cap; the 10s client timeout is the outer bound on a slow replica.
		Fetch: parsercov.NewFetcher(backendHTTPClient(10 * time.Second)),
		// Replica topology is CONFIGURATION, not discovery: the endpoints are
		// TLS-verified by name on the hardened deployment, so an unset
		// CORRELATION_REPLICA_URLS correctly falls back to the single
		// CORRELATION_URL rather than fanning out over resolved IPs.
		Replicas: func(context.Context) []string {
			return parsercov.ReplicaList(
				envOr("CORRELATION_URL", "http://correlation:8000"),
				os.Getenv(parsercov.EnvReplicaURLs))
		},
		// Vendor-level counters only; the router's labels are closed sets.
		QueryByVendor: func(ctx context.Context, q string) map[string]float64 { return vmQueryBy(ctx, q, "vendor") },
		Metrics:       s.parserCovMetrics,
		Audit:         s.securityAudit,
		WriteJSON:     writeJSON,
		WriteError:    writeError,
		LogWarn:       func(msg string, f map[string]any) { logWarn("parsercov", msg, f) },
		MaxLines:      envInt(parsercov.EnvMaxLines, parsercov.DefaultMaxLines),
		Mask:          func(tenant string, cross bool, text string) string { return s.credScrub.For(tenant, cross).Mask(text) },
	}
}

// DEBUG-ROUTES-BEGIN
// ── Pipeline debugger wiring (design PIPELINE_DEBUGGER_2026-09-04 §4) ───────
//
// internal/pipedebug holds NO ambient authority: the gate, the store clients,
// the injection sockets, the sidecar transport and the clock all arrive here,
// explicitly (the secapi/parsercov precedent). Deleting this function, the four
// other DEBUG-ROUTES marker blocks in this file and the internal/pipedebug
// package removes the debugger without touching anything else.

// debugAuthz is the ONE gate for every debug route.
//
// GATE CHOICE (§3a rule 3). requirePlatformAdmin, never requireAdmin: a trace
// reads a tenant's telemetry back out of the SHARED stores, and a log-level
// change is stack-wide plumbing that affects every tenant's service. A tenant
// or org admin holds full administration:admin, so a scope-blind requireAdmin
// here would be a privilege leak, not a convenience.
func (s *server) debugAuthz(w http.ResponseWriter, r *http.Request) (pipedebug.Principal, bool) {
	claims, ok := s.requirePlatformAdmin(w, r)
	if !ok {
		return pipedebug.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	// The ClickHouse scope is derived HERE, at the one chokepoint, and carried on
	// the principal. This closure used to be a Deps hook that wrote the
	// tenant/cross rule out again from (Tenant, Cross) — which is the pure rule
	// with no compliance overlay, so a platform admin who scoped INTO a tenant
	// that switched the operator-visibility restriction on read that tenant's
	// corr_evidence and flow rows anyway. s.chTenantScopeFor folds the
	// restriction in; a hand-rolled copy of it cannot.
	return pipedebug.Principal{
		Subject: claims.Sub, Tenant: tenant, Cross: cross,
		CHScope: s.chTenantScopeFor(claims),
		// The metric-store boundary comes from the SAME chokepoint every other
		// VictoriaMetrics lane uses (metrics_query.go), folded once and carried
		// whole. The passive gNMI stage reads by DEVICE NAME, so without this a
		// restricted tenant's series — or another tenant's, for an operator
		// scoped in with the switcher — came back to whoever could name the
		// device (review 3.9-07).
		Metrics: pipedebug.MetricsScope{Derived: true, Filters: s.metricsScopeFiltersFor(claims)},
	}, true
}

// debugVictoriaExport is Deps.VictoriaExport: the export transport, refusing a
// scoped read it cannot enforce.
//
// extra_filters[] is a VictoriaMetrics extension. Against a Prometheus upstream
// it is IGNORED, which would turn a scoped debug read into an unscoped one with
// no error anywhere — so a caller carrying a boundary is refused instead, the
// same rule igpmonVMQuery and the forecast lane apply.
func (s *server) debugVictoriaExport(client *http.Client) func(context.Context, string, []string, time.Time, time.Time) ([]byte, error) {
	base := envOr("VICTORIA_URL", envOr("METRICS_URL", "http://victoria:8428"))
	export := pipedebug.NewVictoriaExport(client, base)
	return func(ctx context.Context, match string, filters []string, start, end time.Time) ([]byte, error) {
		if len(filters) > 0 && !metricsUpstreamIsVictoria(base) {
			return nil, errors.New("metrics scoping requires a VictoriaMetrics backend; refusing an unscopable read")
		}
		return export(ctx, match, filters, start, end)
	}
}

// parseTraceSink is the collectors' parse-decision sink: one decision line into
// the debug ring for the trace that owns it, and into the structured log so it
// survives whether the reader is `correlix-debug` or `docker logs api`.
//
// TWO KINDS OF MARKER ARRIVE HERE, and only one of them is trustworthy. An
// ARMED-FILTER match carries the operator's own needle, which is not
// marker-shaped: arming is an authenticated act and those lines are kept. A
// MARKER-shaped value came off the RECORD, and the records reaching the parse
// hook include unauthenticated ones — a trap whose community does not match
// loses device attribution but is still parsed — so a marker this process never
// minted belongs to somebody else. Writing its lines would let whoever can
// reach a collector port spend an operator's trace memory and fill the
// application log during the incident the trace was opened for (review 3.3-13).
// The ring refuses such a line on its own; this skips the log line too.
//
// What does NOT change is when a record is TRACED: a marked record still traces
// with no arm, which is the design's reason 1.
func (s *server) parseTraceSink(marker, component, msg string, fields map[string]any) {
	if pipedebug.ValidMarker(marker) && !s.debugRing.Admitted(marker) {
		return
	}
	s.debugRing.Append(marker, pipedebug.RingLine{
		Level: "debug", Component: component, Msg: msg, Fields: fields,
	})
	applog.Debug(component, msg, fields)
}

// debugUIHost adapts *server to pipedebug.UIQueryHost — the seam stage 10 runs
// the SPA's own queries over.
//
// It is an ADAPTER, not logic: every method forwards to the api surface the SPA
// itself calls, so the tenant clause, the visibility policy and the ClickHouse
// row policy exercised by a trace are the production ones. Re-implementing any
// of them here is the drift this seam exists to prevent.
type debugUIHost struct{ s *server }

func (h debugUIHost) LogsScope(r *http.Request, signal string) (string, []any, []any, bool, bool) {
	return h.s.logsScope(r, signal)
}

func (h debugUIHost) SyntheticExclusion() map[string]any { return syntheticDebugExclusion() }

func (h debugUIHost) SearchOpenSearch(method, path string, body any) (*http.Response, error) {
	return openSearch(method, path, body)
}

func (h debugUIHost) IndexPatternFor(signal, tenant string, cross bool) string {
	return oslog.TenantIndexPattern(signal, tenant, cross)
}

func (h debugUIHost) ServeFlowsTopTalkers(w http.ResponseWriter, r *http.Request) {
	h.s.handleFlowsTopTalkers(w, r)
}

func (h debugUIHost) ServeMetricsQueryRange(w http.ResponseWriter, r *http.Request) {
	h.s.handleMetricsQueryRange(w, r)
}

// debugDeps assembles the injected collaborators.
func (s *server) debugDeps() pipedebug.Deps {
	client := backendHTTPClient(20 * time.Second)
	corrURL := envOr("CORRELATION_URL", "http://correlation:8000")
	sidecar, err := pipedebug.SidecarBase(
		os.Getenv(pipedebug.EnvSidecarURL), corrURL,
		envInt(pipedebug.EnvSidecarPort, pipedebug.DefaultSidecarPort))
	if err != nil {
		// MISCONFIGURED is not the same as NOT CONFIGURED (§10): an unusable
		// CORRELATION_URL is an operator mistake, and it must be named at boot
		// rather than surfacing later as "the bus stage is not observable".
		logError("pipedebug", "cannot derive the correlation debug sidecar URL — the Kafka peek and the correlation log-level control will report as unavailable", map[string]any{"err": err.Error()})
	}
	// UNSET IS THE SHIPPED DEFAULT: with no token the bus peek and the
	// correlation log-level control report "not observable / not switchable"
	// WITH THE REASON, rather than being silently open on the internal network
	// (§3 — no implicit trust between services).
	token := os.Getenv(pipedebug.EnvSidecarToken)

	return pipedebug.Deps{
		Authz:          s.debugAuthz,
		Search:         openSearch,
		OSIndexPattern: oslog.TenantIndexPattern,
		CHSelect:       chSelect,
		VictoriaExport: s.debugVictoriaExport(client),
		KafkaPeek:      pipedebug.NewKafkaPeek(client, sidecar, token),
		CorrLogLevel:   pipedebug.NewCorrLogLevel(client, sidecar, token),
		CorrHealth:     pipedebug.NewCorrHealth(client, strings.TrimRight(corrURL, "/")),
		SetAPILevel:    s.debugAPILevel.Set,
		// Vector is deliberately NOT wired: it reads VECTOR_LOG at process start
		// and exposes no log-level mutation on its API, so there is nothing
		// honest to call. The handler answers with pipedebug.VectorLevelReason,
		// which names the substitute (`vector tap`) instead of faking a switch.
		VectorLogLevel: nil,
		InjectSyslog: func(ctx context.Context, frame string) error {
			return pipedebug.NewUDPInjector(
				envOr(pipedebug.EnvSyslogTarget, pipedebug.DefaultSyslogTarget),
				5*time.Second)(ctx, []byte(frame))
		},
		InjectTrap: pipedebug.NewUDPInjector(
			envOr(pipedebug.EnvTrapTarget, pipedebug.DefaultTrapTarget), 5*time.Second),
		// The flow probe goes to the STACK's own goflow2 listener, exactly as
		// the syslog and trap probes go to the stack's own receivers. There is
		// deliberately no gNMI counterpart: a gNMI update originates on the
		// device, so the seam that would be needed to fake one does not exist.
		InjectFlow: pipedebug.NewUDPInjector(
			envOr(pipedebug.EnvFlowTarget, pipedebug.DefaultFlowTarget), 5*time.Second),
		ParseFilter: s.debugParseFilter,
		UIQueryRun:  pipedebug.NewUIQueryRun(debugUIHost{s: s}),
		Ring:        s.debugRing,
		// Where a GUI-started trace writes its §3 session directory, and where
		// the session routes read from. Inside the api's OWN data volume by
		// default: it is the one directory this container is guaranteed to be
		// able to create 0700 and write. The host-side CLI keeps writing its
		// own data/debug on the host — an operator who wants both in one place
		// mounts that directory and sets DEBUG_SESSION_ROOT to the mount.
		SessionRoot: envOr(pipedebug.EnvSessionRoot, filepath.Join(envOr("DATA_DIR", "/data"), "debug")),
		// The read side of /api/debug/loglevel reports a LIVE reading only for
		// the switch this process owns. Every other module is reported as the
		// last change requested through this api, labelled as such — a guessed
		// level is how a module left at debug goes unnoticed.
		LevelReaders: map[pipedebug.Module]pipedebug.LevelReader{pipedebug.ModuleAPI: s.debugAPILevel},
		Audit:        s.debugAudit,
		WriteJSON:    writeJSON,
		WriteError:   writeError,
		Now:          func() time.Time { return time.Now().UTC() },
		MaskValue:    func(tenant string, cross bool, v any) (any, bool) { return s.credScrub.For(tenant, cross).MaskValue(v) },
	}
}

// debugAudit records a debug action into the immutable trail with the
// `sensitive` tag — the pdAudit shape, so the two operator-initiated features
// that touch tenant telemetry read identically in the compliance view.
func (s *server) debugAudit(r *http.Request, tenant, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	claims, _ := userFrom(r.Context())
	_, cross := principalTenant(claims)
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	detail["sensitive"] = true
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: detail,
	})
}

// DEBUG-ROUTES-END

// ── Security (CTEM) API wiring — Project 3 P3-API ───────────────────────────
//
// The handlers live in package secapi (a real compiler-enforced boundary, §2);
// what belongs HERE is the wiring: which permission each of its abstract gates
// maps onto, which transports it gets, and how one route delegates to an
// existing handler. secapi holds no ambient authority of its own — everything
// below is handed to it explicitly.

// newSecurityControlPlaneStore selects the Postgres register under the Postgres
// backend (migration 0037, tenant_iso FORCE-RLS), else the tenant-keyed file
// store so the default build works unchanged (the rcafeedback precedent).
func newSecurityControlPlaneStore() secapi.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return secapi.NewPGStore(ps.DB())
	}
	fs := secapi.NewFileStore(envOr("SECURITY_CONTROL_PLANE_FILE", "/data/security_control_plane.json"))
	if err := fs.LoadErr(); err != nil {
		// The store still SERVES (the shipped catalog defaults + no saved
		// views) rather than refusing to boot over a preferences file — but a
		// tenant whose disabled rules did not load must not silently see the
		// full catalog as if it had configured nothing (§10).
		logError("security", "security control-plane state could not be read — serving the SHIPPED rule defaults and NO saved views; a tenant's stored rule state is NOT applied",
			map[string]any{"err": err.Error()})
	}
	return fs
}

// SEC-FRAMEWORKS-BEGIN
// newSecurityFrameworkStore selects the Postgres register under the Postgres
// backend (migration 0042, tenant_iso FORCE-RLS), else the tenant-keyed file
// store so the default build works unchanged (the secStore precedent).
func newSecurityFrameworkStore() secapi.FrameworkStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return secapi.NewFrameworkPGStore(ps.DB())
	}
	fs := secapi.NewFrameworkFileStore(envOr("SECURITY_FRAMEWORK_STATE_FILE", "/data/security_frameworks.json"))
	if err := fs.LoadErr(); err != nil {
		// The store still SERVES (the shipped default framework set) rather
		// than refusing to boot over a preferences file — but a tenant whose
		// HIPAA/PCI selection did not load must not be shown the defaults as
		// though it had chosen them (§10 no silent failures).
		logError("security", "security framework selection could not be read — serving the SHIPPED default framework set; a tenant's stored selection is NOT applied",
			map[string]any{"err": err.Error()})
	}
	return fs
}

// SEC-FRAMEWORKS-END

// securityAuthz maps secapi's abstract gates onto this platform's RBAC modules
// and resolves the caller's tenant scope.
//
// GATE CHOICE (§3a rule 3 — "pick the right gate"):
//   - READ is infrastructure:read, the SAME gate /api/compliance and
//     /api/correlations already use. Security findings are per-tenant OPERATOR
//     data about the tenant's own devices, not platform plumbing.
//   - WRITE (saved views) is infrastructure:write: a saved filter set is
//     operator working state, not administration.
//   - ADMIN (rule enablement) is administration:write — the per-tenant config
//     gate ticketing/contact points already use. It is deliberately NOT
//     requirePlatformAdmin/requireCrossTenant: which detections a tenant runs
//     is that TENANT's configuration, and a platform-global gate would put it
//     out of the tenant's own reach while a scope-blind admin gate would put it
//     in every other tenant's. The tenant filter is applied on top either way.
//
// It also resolves the OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted)
// and hands it to the API on the Principal. A security finding is the customer's
// own exposure — which of its devices fail which control, and how many — and a
// count is a disclosure just as a row is. It is resolved with the SAME primitive
// the logs path uses (operatorTelemetryRestriction, the tenant_id form) rather
// than a second implementation, because a findings document already carries the
// owning tenant id: no device-keyed translation is needed.
//
// It is resolved for EVERY gate, not for GateRead alone. The read gate is where
// the leak that matters lives, but on this platform the gate records what a
// route COSTS in permission, not whether it discloses, and two routes prove the
// difference:
//   - seclane.Lane.HandleStatus is a pure READ of a tenant's scan row and it
//     sits behind GateAdmin, because the lane is per-tenant configuration. A
//     GateRead-only resolution would hand it an unrestricted principal and the
//     status row would leak.
//   - secapi's own GateAdmin routes, putRules and putFrameworks, are
//     read-modify-write: both read the tenant's current control-plane state
//     back and return it, so a no-op PUT would report which detections and
//     which frameworks a restricted tenant has turned on.
//
// This is the packet-capture lesson in another shape: there the DOWNLOAD, the
// rawest route on the subtree, sat behind the write gate, so a read-only
// resolution left it open.
//
// Resolving Deny on a write gate does NOT mean answering a write under an empty
// scope — that really would create rows no tenant could ever see. The module
// decides what its half means: secapi.API.authz refuses a denied non-read with
// 403, and seclane refuses a denied scan the same way, while a denied READ is
// still answered 200-with-nothing so a refusal never confirms the tenant has
// data. The 403 discloses nothing new either: only the platform operator is
// ever denied, and the operator is the one who sets operator_restricted on the
// tenant in the first place.
func (s *server) securityAuthz(w http.ResponseWriter, r *http.Request, gate secapi.Gate) (secapi.Principal, bool) {
	module, level := "infrastructure", LevelRead
	switch gate {
	case secapi.GateAdmin:
		module, level = "administration", LevelWrite
	case secapi.GateRead:
		// the default above
	}
	claims, ok := s.requirePerm(w, r, module, level)
	if !ok {
		return secapi.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	claim, _ := s.untaggedClaimFor(claims) // unambiguous identities only (tracker 370)
	// The OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted), resolved
	// with the SAME primitive the logs path uses rather than a second copy of the
	// rule. The composition root resolves it because it owns the tenant store;
	// each surface built on this principal obeys it in the one place that owns
	// its read rule (secapi.API.authz, seclane.Lane.StatusFor).
	//
	// Resolved for EVERY gate, never only for GateRead. See the note above the
	// function: this principal is shared, and the gate says what permission a
	// route costs, not whether it discloses.
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return secapi.Principal{
		Tenant: tenant, Cross: cross, Subject: claims.Sub,
		DeviceKeys: claim.Keys, DeviceAddrs: claim.Addrs,
		Deny: deny, ExcludeTenants: exclude,
	}, true
}

// securityRegistryDevices is the CTEM funnel's `scope`: how many devices the
// caller's tenant actually OWNS, from the same visibility rule every inventory
// surface uses. It is the registry, not the set of devices that happen to carry
// findings — that distinction is the whole point of reporting `unassessed`.
//
// It honours the OPERATOR-VISIBILITY restriction, because this number IS a
// disclosure: "this tenant has 412 devices" is the customer's fleet size, and it
// is the denominator the CTEM funnel prints. The API refuses to ask for it on a
// denied read; this is the storage-side half of the same rule, and the only
// place the cross-tenant exclusion can be applied at all.
func (s *server) securityRegistryDevices(r *http.Request) int {
	claims, ok := userFrom(r.Context())
	if !ok || s.discovery == nil {
		return 0
	}
	// The rule is the registry chokepoint's, not a second copy of it here. This
	// function used to re-derive the restriction by hand — resolve, lower-case,
	// compare — and got the same answer, which is exactly how the codebase
	// shipped its last leak: a hand-transcribed rule agrees with the chokepoint
	// only until one of the two is changed.
	return len(s.visibleDevicesFor(claims))
}

// securityAudit records an accepted security control-plane write (the
// auditManualEdit shape: deny-by-default writes are audited, reads are not).
func (s *server) securityAudit(r *http.Request, tenant, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	claims, _ := userFrom(r.Context())
	_, cross := principalTenant(claims)
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: detail,
	})
}

// securityAPIDeps assembles the injected collaborators. Called AFTER secStore /
// secFindMetrics are set, so the API never captures a nil store.
func (s *server) securityAPIDeps() secapi.Deps {
	return secapi.Deps{
		Authz:           s.securityAuthz,
		Search:          openSearch,
		RegistryDevices: s.securityRegistryDevices,
		Store:           s.secStore,
		// SEC-FRAMEWORKS-BEGIN
		FrameworkStore: s.secFrameworks,
		// SEC-FRAMEWORKS-END
		// SECURITY-LANE-BEGIN
		// The ONLY producer-derived input the compliance view takes. It sits in
		// the SECURITY-LANE markers (not the SEC-FRAMEWORKS ones) because it is
		// the one line that goes when internal/hardening does: with it removed
		// the field is nil, secapi falls back to the seed catalog, and the
		// framework selection + scorecards keep answering.
		ComplianceInputs: securityComplianceInputs,
		// SECURITY-LANE-END
		// ENTERPRISE-ASSEMBLY-BEGIN (security_dialects)
		// The crosswalks for the frameworks beyond the default two are a
		// commercial add-on module (enterprise/frameworks). This is the ONLY
		// place that names it: secapi takes the packs as data and never learns
		// about licensing, exactly as the security lane takes the dialect packs.
		FrameworkCrosswalks: s.licensedFrameworkCrosswalks,
		// ENTERPRISE-ASSEMBLY-END
		Metrics:    s.secFindMetrics,
		Audit:      s.securityAudit,
		WriteJSON:  writeJSON,
		WriteError: writeError,
	}
}

// ENTERPRISE-ASSEMBLY-BEGIN (security_dialects)
// licensedFrameworkCrosswalks is the compliance-framework half of the
// `security_dialects` entitlement, whose locked scope is "device-hardening
// dialects beyond the default set, AND compliance frameworks beyond the default
// two". NIST SP 800-53 Rev5 and CIS Controls v8.1 are CORE and are not gated
// here — their crosswalks live in Apache-2.0 internal/compliancemodel and this
// function never sees them.
//
// It is a FUNCTION, not a slice computed once at start-up, because entitlement
// is live state: installing or letting a licence lapse must change what the
// next request is scored against without a restart — the same reason
// licenceDialectAllowed is a predicate.
//
// Degradation is honest and is the projection's job, not this function's: an
// enabled framework whose crosswalk this deployment does not carry gets a
// scorecard with a NULL score and a sentence saying so
// (compliancemodel.NotLicensedCoverage), never a silent disappearance from the
// page and never a 0 % that would read as total failure.
func (s *server) licensedFrameworkCrosswalks() []compliancemodel.FrameworkPack {
	if !entitlement.Entitled(s.entitlements, entitlement.FeatureSecurityDialects) {
		return nil
	}
	return frameworks.Packs()
}

// ENTERPRISE-ASSEMBLY-END

// SECURITY-LANE-BEGIN
// securityComplianceInputs adapts the shipped hardening catalogue into the
// producer-derived half of the compliance view: the rule→control mapping the
// framework projection composes onto the owned control catalog, and the
// published CIS device benchmarks with the section each rule cites.
//
// It lives HERE, in the wiring, because internal/hardening is a removable module
// and secapi is a read API that must survive its deletion
// (security_lane_removability_test.go). Deleting the SECURITY-LANE block that
// carries it leaves secapi.Deps.ComplianceInputs nil, which is a SUPPORTED
// state: the frameworks endpoint then serves the catalogue with no benchmark
// list and says so, and the scorecards project the legacy compliance checks
// only.
//
// A rule contributes at the honest "supports" strength (§5d): one config-audit
// check evidences a control without fully demonstrating it.
func securityComplianceInputs() secapi.ComplianceInputs {
	// No DialectPacks, deliberately: this projects the rule CONCEPTS and their
	// control/benchmark provenance, all of which are Apache-2.0 core and the
	// same whichever dialects are installed. Only the per-vendor detection
	// differs, and nothing here reads it.
	hc := hardening.DefaultCatalog()

	labels := map[string]string{}
	benchmarks := make([]secapi.BenchmarkView, 0, 8)
	for _, b := range hardening.Benchmarks() {
		labels[b.ID] = b.Label()
		benchmarks = append(benchmarks, secapi.BenchmarkView{
			ID: b.ID, Title: b.Title, Version: b.Version, Platform: b.Platform,
			SectionsVerified: b.SectionsVerified, Note: b.Note,
		})
	}

	mappings := make([]compliancemodel.ControlMapping, 0, 64)
	controls := map[string][]string{}
	ids := make([]string, 0, 64)
	add := func(id string, tags []string) {
		ids = append(ids, id)
		controls[id] = tags
		if len(tags) > 0 {
			mappings = append(mappings, compliancemodel.ControlMapping{
				Check: id, Controls: secapi.SupportsControls(tags),
			})
		}
	}
	for _, r := range hc.Rules() {
		add(r.ID, r.Controls)
	}
	for _, p := range hc.Probes() {
		add(p.ID, p.Controls)
	}
	sort.Strings(ids)

	citations := make([]secapi.BenchmarkCitation, 0, 64)
	for _, id := range ids {
		for _, ref := range hardening.BenchmarkSections(id) {
			citations = append(citations, secapi.BenchmarkCitation{
				RuleID: id, BenchmarkID: ref.BenchmarkID, Section: ref.Section, Title: ref.Title,
				Label:    labels[ref.BenchmarkID] + " §" + ref.Section + " " + ref.Title,
				Controls: append([]string(nil), controls[id]...),
			})
		}
	}
	return secapi.ComplianceInputs{Mappings: mappings, Benchmarks: benchmarks, Citations: citations}
}

// registerSecurityLaneRoutes registers the producer lane's two operator
// surfaces — ONLY when the lane is on. A flag-off deployment answers 404 rather
// than advertising a dormant surface (and a 404 is also what a would-be prober
// gets, so the feature's presence is not enumerable).
func (s *server) registerSecurityLaneRoutes(mux *http.ServeMux) {
	if s.securityLane == nil {
		return
	}
	mux.HandleFunc("/api/security/lane/status", s.securityLane.HandleStatus)
	mux.HandleFunc("/api/security/scan", s.securityLane.HandleScan)
}

// securityLaneDeps assembles the P3-EMIT producer lane's injected collaborators
// (internal/seclane holds NO ambient authority — everything below is handed to
// it explicitly, the secapi precedent). Deleting this function, the four other
// SECURITY-LANE marker blocks in this file and internal/seclane removes the
// security PRODUCER without touching anything else; see the seclane package doc.
func (s *server) securityLaneDeps() seclane.Deps {
	return seclane.Deps{
		Now:          func() time.Time { return time.Now().UTC() },
		Interval:     durationOr(seclane.EnvScanInterval, seclane.DefaultScanInterval),
		MaxFindings:  envInt(seclane.EnvMaxFindings, seclane.DefaultMaxFindings),
		GlobalTenant: TenantGlobal,

		Tenants: s.securityLaneTenants,
		Devices: s.securityLaneDevices,
		// The untagged-syslog claim: identities no other owner holds (tracker 370).
		// LICENCE-BEGIN — the hardening dialect gate (§4 "dialect registry").
		// The lane forwards it to the engine and knows nothing about licensing.
		DialectAllowed: s.licenceDialectAllowed,
		// LICENCE-END
		// ENTERPRISE-ASSEMBLY-BEGIN (security_dialects)
		// The dialects beyond the core one are a commercial add-on module
		// (enterprise/dialects). This is the ONLY place that names it: the lane
		// takes the packs as data, and internal/hardening never learns where
		// they came from. Deleting enterprise/ means deleting this line and the
		// import — the lane then evaluates the core dialect and reports every
		// other platform NotApplicable, never a false Pass.
		Dialects: dialects.Packs(),
		// ENTERPRISE-ASSEMBLY-END
		RuleStates: func(ctx context.Context, tenant string) (map[string]bool, error) {
			if s.secStore == nil {
				return nil, errors.New("security control-plane store unavailable")
			}
			// Cross is false ALWAYS: a worker pass is scoped to one tenant, and a
			// cross-tenant read here would let one tenant's stored state reach
			// another tenant's scan (§3a). The operator-visibility restriction
			// is deliberately NOT applied: this is the PRODUCER reading the
			// tenant's own configuration to scan the tenant's own devices, not
			// an operator reading the tenant's data. A restricted tenant keeps
			// running the detections it chose.
			return s.secStore.RuleStates(ctx, secapi.Principal{Tenant: tenant})
		},
		Seams: s.securityLaneSeams,

		// Transport: the same Vector bus-bridge produce path every other Go
		// producer uses (no Kafka client in the backend, §6 allowlist).
		Publish: func(ctx context.Context, topic string, recs []seclane.Record) (int, error) {
			out := make([]proxyRecord, 0, len(recs))
			for _, r := range recs {
				out = append(out, proxyRecord{Key: r.Key, Value: r.Value})
			}
			return produceJSON(ctx, topic, out)
		},
		Search: openSearch,

		// Vendor advisories: the synced vendor-PSIRT corpus is the provider and
		// the OFFLINE CSV feed (§5g air-gap path) its fallback for a device the
		// corpus cannot assess; with the sync unavailable, the feed alone.
		// ConfigSource is the sealed config store when FEATURE_CONFIG_BACKUP is on; nil while it is off — the hardening
		// lane then reports every rule UNASSESSED rather than falsely clear.
		AdvisoryFeed: s.vulns,
		Advisory:     s.advisoryLaneProvider(),
		ConfigSource: s.configHardeningSource(), // P3-CFG: sealed config store (nil while FEATURE_CONFIG_BACKUP is off)
		ParseSoftware: func(vendor, osStr, osVersion string) (string, string) {
			osi := collectors.ResolveDeviceOS(vendor, osStr, osVersion)
			return osi.Product, osi.Version
		},

		Authz:      s.securityAuthz,
		Audit:      s.securityAudit,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogWarn:    func(msg string, f map[string]any) { logWarn("security.lane", msg, f) },
		LogError:   func(msg string, f map[string]any) { logError("security.lane", msg, f) },
		Scrub:      scrubLogValue,
		TenantSeg:  seclane.TenantSeg,
		Spool: seclane.NewFileSpool(
			envOr(seclane.EnvDeadLetterFile, seclane.DefaultDeadLetterFile),
			seclane.DeadLetterMaxBytes,
			func() time.Time { return time.Now().UTC() },
			seclane.TenantSeg, scrubLogValue),
		// Findings-on-change (owner D2): the per-tenant finding-episode state
		// (appear / change / clear), durable across a restart; the security
		// notifier (N1) taps its transitions.
		Episodes: s.secNotifyEpisodeTap(securityLaneEpisodeStore()),
	}
}

// secNotifyEpisodeTap wraps the lane's episode store so every COMMITTED
// hardening transition reaches the security notifier (N1). Nothing about the
// lane changes: the inner store decides, the tap only observes what was
// committed. Vendor-advisory episodes are left to the PSIRT producer.
func (s *server) secNotifyEpisodeTap(inner seclane.EpisodeStore) seclane.EpisodeStore {
	if s.secNotify == nil {
		return inner
	}
	return secNotifyTap{inner: inner, s: s}
}

type secNotifyTap struct {
	inner seclane.EpisodeStore
	s     *server
}

func (t secNotifyTap) Load(ctx context.Context, tenant string) (seclane.TenantEpisodes, error) {
	return t.inner.Load(ctx, tenant)
}

// hardeningEpisode reports a failing network-rule episode (what the notifier
// is told about).
func hardeningEpisode(ep seclane.Episode) bool {
	sub := ep.Subject
	if sub.ProviderSource != secfindings.SourceNetRule {
		return false
	}
	if sub.EvidenceClass != secfindings.EvidencePosture && sub.EvidenceClass != secfindings.EvidenceExposure {
		return false
	}
	id := secfindings.StatusID(sub.StatusID)
	return id == secfindings.StatusFail || id == secfindings.StatusWarning
}

func (t secNotifyTap) Commit(ctx context.Context, tenant string, c seclane.EpisodeCommit) error {
	seeding := c.SeedSource != ""
	var before seclane.TenantEpisodes
	readBefore := false
	if !seeding && len(c.Deletes) > 0 {
		b, err := t.inner.Load(ctx, tenant)
		if err != nil {
			logWarn("security.notify", "the security lane's episodes could not be read before a commit — its clears will not be announced", map[string]any{
				"tenant": tenant, "error": err.Error()})
		} else {
			before, readBefore = b, true
		}
	}
	if err := t.inner.Commit(ctx, tenant, c); err != nil {
		return err
	}
	if seeding {
		return nil // an upgrade's seed is the standing state, not transitions
	}
	n := t.s.secNotify
	for _, ep := range c.Upserts {
		if !hardeningEpisode(ep) {
			continue
		}
		if err := n.HardeningFailing(ctx, secnotify.HardeningFinding{Tenant: tenant, EntityID: ep.Subject.EntityID,
			ControlID: ep.Subject.ControlID, RuleID: ep.Subject.RawRuleID, Severity: ep.Subject.Severity, At: ep.FirstSeen}); err != nil {
			logWarn("security.notify", "a hardening transition could not be recorded for notification", map[string]any{"tenant": tenant, "error": err.Error()})
		}
	}
	if !readBefore {
		return nil
	}
	for _, nid := range c.Deletes {
		ep, ok := before.Open[nid]
		if !ok || !hardeningEpisode(ep) {
			continue
		}
		f := secnotify.HardeningFinding{Tenant: tenant, EntityID: ep.Subject.EntityID, ControlID: ep.Subject.ControlID,
			RuleID: ep.Subject.RawRuleID, At: time.Now().UTC()}
		var err error
		if _, owned := t.s.configDeviceOwner(ep.Subject.EntityID); owned {
			err = n.HardeningCleared(ctx, f)
		} else {
			// The lane prunes an episode whose device left the inventory: that
			// is not "fixed", so it is closed without a resolve message.
			err = n.HardeningRetired(ctx, f)
		}
		if err != nil {
			logWarn("security.notify", "a hardening clear could not be recorded for notification", map[string]any{"tenant": tenant, "error": err.Error()})
		}
	}
	return nil
}

// securityLaneEpisodeStore selects the Postgres episode register under the
// Postgres backend (migration 0069, tenant_iso FORCE-RLS), else the per-tenant
// file store so the default build works unchanged (the secStore precedent).
func securityLaneEpisodeStore() seclane.EpisodeStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return seclane.NewPGEpisodes(ps.DB())
	}
	return seclane.NewFileEpisodes(envOr(seclane.EnvEpisodeDir, seclane.DefaultEpisodeDir), seclane.TenantSeg)
}

// securityLaneTenants lists the tenant ids the producer scans. Untagged/global
// devices are deliberately NOT scanned: a finding with no owning tenant has no
// one to attribute it to, and stamping one would be inventing provenance (§10).
func (s *server) securityLaneTenants() []string {
	if s.tenants == nil {
		return nil
	}
	out := make([]string, 0, 8)
	for _, t := range s.tenants.List() {
		id := normTenant(t.ID)
		if id == "" || id == TenantGlobal || t.Status == TenantStatusSuspended {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// securityLaneDevices returns ONE tenant's own devices (§3a: the inventory row's
// tenant is the authority — this path has no request body at all).
func (s *server) securityLaneDevices(tenant string) []seclane.Device {
	if s.discovery == nil {
		return nil
	}
	want := normTenant(tenant)
	all := s.discovery.Devices()
	out := make([]seclane.Device, 0, len(all))
	for _, d := range all {
		if deviceTenant(d) != want {
			continue
		}
		// MONITORING-BEGIN — assess only MONITORED devices: the security
		// lane's evidence comes from the same collection the licence counts,
		// so a device past the licence limit has nothing to assess FROM.
		if !d.Monitored {
			continue
		}
		// MONITORING-END
		out = append(out, seclane.Device{
			ID: d.ID, Name: d.Name, Address: d.Address,
			Vendor: d.Vendor, OS: d.OS, OSVersion: d.OSVersion, Model: d.Model,
			TenantID: deviceTenant(d),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// securityLaneSeams projects ONE tenant's ACTIVE seam inventory for the
// seam-aware exposure probes. An error propagates so the evaluator fails CLOSED
// (StatusUnknown) — it must never read an unreadable seam model as "not
// exposed". A deployment with no seam store (file backend) has no seam data,
// which is the same honest non-verdict.
func (s *server) securityLaneSeams(ctx context.Context, tenant string) ([]seclane.SeamRow, error) {
	if s.seams == nil {
		return nil, nil
	}
	list, err := s.seams.List(ctx, normTenant(tenant), false, "active", "")
	if err != nil {
		return nil, err
	}
	out := make([]seclane.SeamRow, 0, len(list))
	for _, sm := range list {
		out = append(out, seclane.SeamRow{
			SeamID: sm.SeamID, SeamType: sm.SeamType,
			OnPrem: sm.Endpoints["on_prem"], Interface: sm.Endpoints["interface"],
		})
	}
	return out, nil
}

// SECURITY-LANE-END

// DATA-PROTECTION-BEGIN — the internal/dataprotect wiring.
//
// The module owns the whole domain; what stays here is the Deps assembly plus
// the four adapters that need the *server receiver to reach platform plumbing:
// the platform-admin gate, the audit repo, the shared OpenSearch client and the
// structured loggers. Every concrete value the module needs is resolved from
// the environment HERE, once, so nothing inside the package reads os.Getenv
// (and the documented-env-switch guard still sees every literal).

// dataProtectDeps assembles the Data Protection module's dependencies.
func (s *server) dataProtectDeps(cfg dataprotect.ConfigStore) dataprotect.Deps {
	return dataprotect.Deps{
		Search:    dataProtectSearch{s: s},
		Audit:     dataProtectAudit{s: s},
		Authz:     s.dataProtectGate,
		Log:       dataProtectLog{},
		Config:    cfg,
		WriteJSON: writeJSON,
		Go:        safeGo,
		// Read lazily through the *server: the config-backup module is built
		// AFTER newServer returns (main() gates it on FEATURE_CONFIG_BACKUP),
		// so a value captured here would always report the module off.
		DeviceConfigs: dataProtectDeviceConfigs{s: s},

		Repository:             dataprotect.DefaultRepository,
		OpsFile:                envOr("SNAPSHOT_OPS_FILE", "/data/snapshot_operations.json"),
		VerifyFile:             envOr("SNAPSHOT_VERIFY_FILE", "/data/snapshot_verify.json"),
		BackupReportPath:       envOr("BACKUP_REPORT", "/data/backup-report.json"),
		RestoreDrillReportPath: envOr("RESTORE_DRILL_REPORT", "/data/restore-drill.report.json"),
		// The BUNDLE drill's report (scripts/backup-drill.sh). Distinct from the
		// live-store canary drill above: this one proves an actual bundle
		// ARTIFACT restores, which is what an operator holds after losing the
		// host. The host dir data/api is the api's /data mount, so the script's
		// default and this default name the same file from the two sides.
		BackupDrillReportPath: envOr("BACKUP_DRILL_REPORT", "/data/backup-drill.report.json"),
		// Optional second `fs` snapshot repository on a separately mounted path
		// (tracker 225a). Empty = not configured, which is the shipped default
		// and is reported as a deployment fact rather than as a fault.
		SecondaryRepository: strings.TrimSpace(os.Getenv("OPENSEARCH_SNAPSHOT_REPO2")),
		// Default ON: a platform that silently stops proving its backups is the
		// failure the probe closes, so only an explicit "false" disables it.
		ProbeEnabled:  envOr("SNAPSHOT_PROBE_ENABLED", "true") == "true",
		ProbeInterval: snapshotProbeInterval(),
	}
}

// storageMeterDatabase is the ClickHouse database whose `system.parts` rows are
// measured. The literal 'netops' is what every other SQL string in this
// codebase already names (internal/chschema); it is a const here so the size
// query and the schema queries cannot drift apart silently.
const storageMeterDatabase = "netops"

// storageMeterLog adapts the package's variadic key/value logger onto this
// platform's structured logger. Odd trailing keys are kept (as a key with an
// empty value) rather than dropped — a log line that silently loses a field is
// the observability failure §10 forbids.
func storageMeterLog(msg string, kv ...any) {
	fields := make(map[string]any, len(kv)/2+1)
	for i := 0; i < len(kv); i += 2 {
		key := fmt.Sprint(kv[i])
		if i+1 < len(kv) {
			fields[key] = kv[i+1]
		} else {
			fields[key] = ""
		}
	}
	logInfo("storage.measure", msg, fields)
}

// STORAGE-MEASUREMENT-BEGIN — the Deps assembly for internal/storagemeter
// (tracker 204). Every seam is bound to the client the rest of the api ALREADY
// uses, never a second one: the package holds no URL, no credential and no TLS
// config, and it reads no environment at all. Each env switch below is resolved
// here, once, and travels as a value.
func (s *server) storageMeterDeps() storagemeter.Deps {
	return storagemeter.Deps{
		Now:  func() time.Time { return time.Now().UTC() },
		Log:  storageMeterLog,
		Gate: s.storageMeterGate,

		// The SAME OpenSearch request path the log search and Data Protection
		// use (backend_client.go), so a transport or credential change lands in
		// one place. `_cat/indices` needs `indices:monitor/stats`, which the
		// api's service role gained with this change — an installation whose
		// security config has not been re-applied gets the node-level fallback
		// and is TOLD that it did.
		OpenSearch: func(ctx context.Context, path string, out any) error {
			return s.osDo(ctx, http.MethodGet, path, nil, out, 20*time.Second)
		},
		// The SAME index-pattern algebra the log search uses (§3a.4: one
		// derivation of what a caller may name, not two).
		CatPattern:  oslog.TenantCatPattern,
		IndexTenant: indexTenantSegment,

		// The cross-tenant WORKER lane: system.parts is cluster metadata with no
		// tenant column, so no row policy can scope it and the narrowing lives
		// in the SQL storagemeter builds (and is pinned by its own test).
		ClickHouse: func(ctx context.Context, sql string) ([]map[string]any, error) {
			return chWorkerQueryTuned(ctx, chWorkerRead{SQL: sql, Tag: "worker:storage-measure"})
		},
		Database: storageMeterDatabase,

		// UNSCOPED on purpose: vm_data_size_bytes is VictoriaMetrics' own
		// self-metric and carries no tenant label. storagemeter calls this only
		// on the platform path and refuses to derive a per-tenant share.
		Victoria: func(ctx context.Context, promql string) ([]storagemeter.VMSample, error) {
			samples, err := s.vmInstantUnscoped(ctx, promql)
			if err != nil {
				return nil, err
			}
			out := make([]storagemeter.VMSample, 0, len(samples))
			for _, sm := range samples {
				out = append(out, storagemeter.VMSample{Labels: sm.Labels, Value: sm.Value})
			}
			return out, nil
		},

		Postgres: storageMeterPGSize,

		Dir:      storagemeter.WalkDir,
		DataRoot: envOr("DATA_DIR", "/data"),
	}
}

// storageMeterGate binds the READ gate (§3a rule 1 — scope by the principal,
// default-closed). Deliberately requireAdmin + principalTenant rather than
// requirePlatformAdmin: a tenant admin may see ITS OWN bytes (that is its own
// data), and the cross-tenant grant is what widens the view to every tenant.
// The tenant is taken from the token and from nowhere else — this route reads
// no tenant selector at all, so there is no `as_tenant` to ignore.
func (s *server) storageMeterGate(w http.ResponseWriter, r *http.Request) (storagemeter.Principal, bool) {
	claims, ok := s.requireAdmin(w, r)
	if !ok {
		return storagemeter.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	if cross {
		// The platform owner's tenant is the GLOBAL pseudo-tenant, which is not
		// a storage scope. A cross-tenant read carries no tenant at all, so the
		// value can never be mistaken for a narrowing.
		tenant = ""
	}
	return storagemeter.Principal{Subject: claims.Sub, Tenant: tenant, CrossTenant: cross}, true
}

// indexTenantSegment recovers the tenant segment from a per-tenant OpenSearch
// index name. It is the INVERSE of the naming vector-router writes and
// oslog.TenantIndexPattern reads: netops-<signal>-<tenant>-<date>. A name that
// does not match is reported as platform-owned rather than attributed to a
// guess — bytes belonging to nobody is a fact; bytes attributed to the wrong
// tenant is a §3a leak.
func indexTenantSegment(index string) (string, bool) {
	rest, ok := strings.CutPrefix(index, "netops-")
	if !ok {
		return "", false
	}
	// <signal>-<tenant>-<date>: the date is the last segment, the signal the
	// first, and everything between them is the tenant segment (which may
	// itself contain hyphens, since IndexTenantSeg maps illegal characters to
	// "-").
	parts := strings.Split(rest, "-")
	if len(parts) < 3 {
		return "", false
	}
	seg := strings.Join(parts[1:len(parts)-1], "-")
	if seg == "" {
		return "", false
	}
	return seg, true
}

// storageMeterPGSize measures the application database, or says why it cannot.
// "This installation runs the file backend" is a DEPLOYMENT FACT, not a
// failure, and the two must not render alike.
func storageMeterPGSize(ctx context.Context) (int64, []storagemeter.Component, bool, string, error) {
	ps, active := platformdb.ActivePG()
	if !active {
		return 0, nil, false,
			"this installation does not use the PostgreSQL app-state backend (STORE_BACKEND is not `postgres`), so there is no application database to size",
			nil
	}
	total, rels, err := ps.DB().DatabaseSize(ctx)
	if err != nil {
		if errors.Is(err, platformdb.ErrNoPool) {
			return 0, nil, false,
				"the PostgreSQL backend is selected but no pool is open, so no size could be read",
				nil
		}
		if errors.Is(err, platformdb.ErrBreakdownUnavailable) {
			// The total is REAL — pg_database_size answered — and only the
			// itemisation failed. storagemeter has exactly two renderings, a
			// measured number WITH its breakdown or a not-measured sentence,
			// and no third "partly measured" state; showing the total beside an
			// empty component list would assert "these are all the relations",
			// which is the precise falsehood this branch used to publish. So
			// the total is reported in the sentence, where it can be qualified,
			// rather than on the gauge, where it cannot.
			logWarn("storage.measure", "the application database total was measured but the per-relation breakdown was not",
				map[string]any{"total_bytes": total, "error": err.Error()})
			return 0, nil, false, fmt.Sprintf(
				"PostgreSQL reported the database at %d byte(s) in total, but the per-relation breakdown could not be read (%v), "+
					"so this is shown as not measured rather than as a database with no relations",
				total, err), nil
		}
		return 0, nil, false, "", err
	}
	comps := make([]storagemeter.Component, 0, len(rels))
	for _, r := range rels {
		comps = append(comps, storagemeter.Component{Name: r.Name, BytesOnDisk: r.Bytes})
	}
	return total, comps, true, "", nil
}

// STORAGE-MEASUREMENT-END

// snapshotProbeInterval is the minimum spacing between restorability probes.
// An unparseable value falls back to the shipped 24h and SAYS SO — a silently
// ignored cadence is the class of switch the env-docs guard exists to catch.
func snapshotProbeInterval() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SNAPSHOT_PROBE_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
		logWarn("backup.probe", "SNAPSHOT_PROBE_INTERVAL unparseable — falling back to 24h",
			map[string]any{"value": v})
	}
	return dataprotect.DefaultProbeInterval
}

// dataProtectGate binds the PLATFORM-admin gate (§3a rule 3): a tenant/org
// admin holds full administration:admin, so a scope-blind requireAdmin here
// would hand every tenant the platform's backup posture and the ability to
// delete its restore points.
func (s *server) dataProtectGate(w http.ResponseWriter, r *http.Request) (dataprotect.Principal, bool) {
	claims, ok := s.requirePlatformAdmin(w, r)
	if !ok {
		return dataprotect.Principal{}, false
	}
	return dataprotect.Principal{Subject: claims.Sub}, true
}

// dataProtectSearch adapts the shared OpenSearch client (backend_client.go) to
// dataprotect.OpenSearch — the module's ONLY route to the cluster.
type dataProtectSearch struct{ s *server }

func (a dataProtectSearch) Do(ctx context.Context, method, path string, body []byte, out any, timeout time.Duration) error {
	return a.s.osDo(ctx, method, path, body, out, timeout)
}

// dataProtectAudit adapts the platform audit repo. The request envelope
// (method, path, client IP) is filled HERE so the module never has to know how
// this platform derives a client address behind its proxy.
type dataProtectAudit struct{ s *server }

func (a dataProtectAudit) Record(r *http.Request, ev dataprotect.AuditRecord) {
	a.s.audit.Record(AuditEvent{
		Actor: ev.Actor, Method: r.Method, Path: r.URL.Path,
		Status: ev.Status, Decision: ev.Decision, Remote: auditClientIP(r),
		Detail: ev.Detail,
	})
}

// dataProtectLog adapts the structured loggers (§10).
type dataProtectLog struct{}

func (dataProtectLog) Info(component, msg string, fields map[string]any) {
	logInfo(component, msg, fields)
}
func (dataProtectLog) Warn(component, msg string, fields map[string]any) {
	logWarn(component, msg, fields)
}
func (dataProtectLog) Error(component, msg string, fields map[string]any) {
	logError(component, msg, fields)
}

// dataProtectDeviceConfigs reports the config-backup module's coverage facts.
// ok=false means the module is OFF, which the coverage table renders as
// "not_applicable" with a reason — never as a measurement failure.
type dataProtectDeviceConfigs struct{ s *server }

func (a dataProtectDeviceConfigs) Facts() (dataprotect.DeviceConfigFacts, bool) {
	facts := dataprotect.DeviceConfigFacts{
		FeatureFlagEnv:  configstore.EnvFeatureFlag,
		IntervalEnv:     configstore.EnvInterval,
		KeepVersionsEnv: configstore.EnvKeepVersions,
		KeepVersions:    configBackupKeepVersions(),
	}
	if a.s == nil || a.s.configBackup == nil {
		return facts, false
	}
	facts.Interval = a.s.configBackup.Interval()
	if m := a.s.configBackup.Metrics(); m != nil {
		snap := m.Snapshot()
		facts.Versions, facts.Failed, facts.Pruned = snap["versions_total"], snap["runs_failed"], snap["pruned_total"]
		facts.HasCounters = true
	}
	return facts, true
}

// configBackupKeepVersions mirrors the config-backup module's own clamp so the
// number the coverage table shows is the number that applies.
func configBackupKeepVersions() int {
	keep := configstore.DefaultKeepVersions
	if v := strings.TrimSpace(os.Getenv(configstore.EnvKeepVersions)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			keep = n
		}
	}
	switch {
	case keep < 2:
		keep = 2
	case keep > 500:
		keep = 500
	}
	return keep
}

// DATA-PROTECTION-END

// LICENCE-BEGIN — the internal/licence + internal/entitlement wiring.
//
// Deleting this block, the other LICENCE marker blocks in this file and in
// bgp_ops.go / identity_handlers.go / oidc_config.go / org_handlers.go, and the
// two packages, removes the licence mechanism entirely. That is a SUPPORTED
// state, and a deliberately boring one: every gate then answers Community —
// 25 devices, 5 watched prefixes, no commercial feature — because the gates
// are nil-safe and fail CLOSED. Nothing breaks, nothing opens up.
//
// Nothing here is reachable from a safety control. Isolation, RLS,
// authorization, integrity and core authentication (OIDC included) do not
// consult the entitlement service, and a test asserts they cannot
// (internal/entitlement/safety_invariant_test.go). The worst outcome of a bug
// in this wiring is a customer who paid for a capability not getting it — a
// support ticket, never a breach.

// licenceDeps assembles the platform-admin Licence route's injected
// collaborators. internal/licence holds NO ambient authority: it reads no
// environment and reaches nothing it was not handed (the internal/dataprotect
// precedent).
func (s *server) licenceDeps() licence.Deps {
	return licence.Deps{
		Store:       s.licenceStore,
		Service:     s.entitlements,
		Gate:        s.licenceGate,
		ReadGate:    s.licenceReadGate,
		Audit:       licenceAudit{s},
		Usage:       s.licenceUsage,
		UsageNotes:  s.licenceUsageNotes,
		TenantUsage: s.licenceTenantUsage,
		// The over-ceiling device list — the "which devices are over" half of
		// the honest-degradation rule. Provider view only (the module drops it
		// from the tenant projection).
		OverCeilingDevices: s.licenceOverCeilingDevices,
		Now:                func() time.Time { return time.Now().UTC() },
		WriteJSON:          writeJSON,
		WriteError:         writeError,
	}
}

// MONITORING-BEGIN

// devmonDeps assembles the monitoring status surface's injected collaborators.
//
// One function, shared by the composition root and by the tests, so what the
// tests exercise IS the wiring the process runs — a second, test-only Deps
// literal is how a gate ends up proven in a fixture and missing in production.
// internal/devmon holds no ambient authority: it reads no environment and
// reaches nothing it was not handed (the internal/licence precedent).
func (s *server) devmonDeps() devmon.Deps {
	return devmon.Deps{
		Registry: s.discovery,
		ReadGate: s.devmonGate,
		CanSee:   canSeeDevice,
		// The pool's own enablement: a device whose methods have no running
		// collector is reported as monitored but NOT collecting.
		CollectorEnabled: collectorEnabledFor(s.collectors),
		WriteJSON:        writeJSON,
		WriteError:       writeError,
	}
}

// MONITORING-END

// licenceGate binds the PLATFORM-admin gate (§3a rule 3) for every WRITE.
// Installing or replacing the licence is platform-global commercial plumbing:
// a tenant/org admin holds full administration:admin, so a scope-blind
// requireAdmin here would let any tenant license the whole platform.
//
// requirePlatformAdmin resolves the platform owner, who is cross-tenant by
// construction, so the principal it returns carries Cross=true — which is also
// what makes the module's fail-closed ReadGate fallback serve the PROVIDER view
// rather than an empty tenant projection.
func (s *server) licenceGate(w http.ResponseWriter, r *http.Request) (licence.Principal, bool) {
	claims, ok := s.requirePlatformAdmin(w, r)
	if !ok {
		return licence.Principal{}, false
	}
	return licence.Principal{Subject: claims.Sub, Tenant: TenantGlobal, CrossTenant: true}, true
}

// licenceReadGate binds the READ gate: administration:admin, at whatever scope
// the caller holds it (§3a rule 1 — scope by the principal, default-closed).
//
// A tenant/org admin is ADMITTED here and gets their own tenant's projection;
// the platform owner is cross-tenant and gets the provider view. The narrowing
// selector (`as_tenant` / X-Acting-Tenant) is already applied to the claims by
// the auth middleware and can only NARROW, so a scoped caller cannot use it to
// read another tenant's usage — principalTenant ignores it for a non-owner.
func (s *server) licenceReadGate(w http.ResponseWriter, r *http.Request) (licence.Principal, bool) {
	claims, ok := s.requireAdmin(w, r)
	if !ok {
		return licence.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	return licence.Principal{Subject: claims.Sub, Tenant: tenant, CrossTenant: cross}, true
}

// licenceAudit adapts the platform audit repo. The request envelope (method,
// path, client IP) is filled HERE so the module never has to know how this
// platform derives a client address behind its proxy.
type licenceAudit struct{ s *server }

func (a licenceAudit) Record(r *http.Request, ev licence.AuditRecord) {
	if a.s == nil || a.s.audit == nil {
		return
	}
	a.s.audit.Record(AuditEvent{
		Actor: ev.Actor, Method: r.Method, Path: r.URL.Path,
		Status: ev.Status, Decision: ev.Decision, Remote: auditClientIP(r),
		Detail: ev.Detail,
	})
}

// licenceUsage measures the ENFORCED ceilings for the admin page's usage bars.
//
// A ceiling this function omits is NOT MEASURED and the page says exactly that
// — it is never rendered as a reassuring zero. Only the two decided ceilings
// are measured, because those are the only two anything enforces; showing a bar
// for a limit that does not bite would be theatre (licenceUsageNotes says so on
// the page).
//
// Both counts are PLATFORM-WIDE, deliberately: a licence covers the deployment,
// not a tenant's view of it, and counting through the caller's tenant filter
// would let a second tenant's devices escape the ceiling.
func (s *server) licenceUsage(ctx context.Context) licence.Usage {
	u := s.licenceUsageLocal()
	if s.bgpWatch != nil {
		if n, err := s.watchedPrefixCount(ctx, TenantGlobal, true); err == nil {
			u[entitlement.CeilingWatchedPrefixes] = n
		}
		// On error the key is simply absent — "we could not measure this" and
		// "there are none" are different facts and only one of them is
		// reassuring. licence.Usage carries that distinction by construction
		// (a key present is a number somebody took), and the overage register
		// relies on it: an unmeasured ceiling must not close a live episode.
	}
	return u
}

// licenceUsageLocal is the half of the usage measurement that touches NO IO —
// in-memory registry counters only. It is what the scrape falls back to when
// the bounded half runs out of budget, so a stalled store costs the scrape one
// ceiling rather than the whole reading.
func (s *server) licenceUsageLocal() licence.Usage {
	u := licence.Usage{}
	if s.discovery != nil {
		// The licensed unit (owner decision 2026-10-03): every ADDRESSABLE
		// inventory device, deduplicated — the ones collected from AND the
		// ones past a hard ceiling. Counting only the collected ones would
		// read "25 of 25" for a 37-device network, which is true about
		// collection and dishonest about the licence; the bar reads 37 of 25
		// and licenceUsageNotes says the 12 are not collected from.
		u[entitlement.CeilingDevices] = s.discovery.AddressableCount()
	}
	return u
}

// licenceScrapeBudget bounds the licence-usage measurement taken on the
// /metrics path.
//
// WHY /metrics GETS ITS OWN CLOCK. The watched-prefix count is a database read,
// and on the Postgres backend it goes through the pool: a pool-acquire stall
// blocks for as long as the caller's context allows, and a scrape's context is
// the request's — effectively unbounded. That would park the scrape that
// carries the alert-delivery heartbeat and the engine-liveness counters, the
// two signals CLAUDE.md's monitoring section says must keep working when
// everything else is down. A licence usage bar is not allowed to cost us those.
//
// Two seconds because a scrape interval is 15 s and the rules alert on missing
// series, not on slow ones: the budget has to be small enough that a stalled
// store cannot eat the interval, and large enough that a healthy read on a busy
// box never trips it.
const licenceScrapeBudget = 2 * time.Second

// licenceUsageScrape is licenceUsage under the scrape budget: whatever can be
// measured in time is measured, and whatever cannot is reported as UNMEASURED
// (its key absent) rather than as zero and rather than by hanging the scrape.
//
// The measurement runs on its own goroutine and is handed the budgeted context,
// so a store that honours cancellation unwinds at the deadline; the select is
// what guarantees the scrape answers even if one does not. Nothing is shared
// with the abandoned goroutine — it fills a map this function never reads —
// so an over-running read cannot corrupt the reading that was emitted.
//
// An unmeasured ceiling must NOT be read as an overage that ended: licence.Usage
// says "not measured" by omitting the key, and licence.OverageTracker.Observe
// keeps a live episode's `overage_since` for exactly the ceilings it was not
// given a number for.
func (s *server) licenceUsageScrape(ctx context.Context) licence.Usage {
	ctx, cancel := context.WithTimeout(ctx, licenceScrapeBudget)
	defer cancel()
	done := make(chan licence.Usage, 1)
	go func() { done <- s.licenceUsage(ctx) }()
	select {
	case u := <-done:
		return u
	case <-ctx.Done():
		logWarn("licence", "the license usage measurement exceeded the scrape budget; the ceilings it could not count are reported as not measured",
			map[string]any{"budget": licenceScrapeBudget.String()})
		return s.licenceUsageLocal()
	}
}

// licenceTenantUsage measures the ceilings for ONE tenant — the numbers the
// tenant projection shows beside the shared ceilings — plus the reason for
// every ceiling it does not measure.
//
// ISOLATION (§3a rule 1). Every count here is taken through the SAME tenant
// filter the rest of the API uses, with cross=false always: canSeeDevice for the
// fleet, the watchlist store's own (tenant, cross) read for prefixes. A tenant
// therefore never sees a number that includes another tenant's rows, and never
// the platform-wide total — which would itself disclose the size of everyone
// else's estate.
//
// UNMEASURABLE IS SAID OUT LOUD. Only the two ENFORCED ceilings can carry a
// number at all (licence_routes_test.go pins that an un-enforced ceiling never
// shows usage as if it bit), and two of the rest cannot be counted per tenant
// even in principle: the withheld-at-the-ceiling devices have no owner yet, and
// the Iris method catalog ships with the platform and is identical for every
// tenant. Each says so rather than showing a reassuring zero.
func (s *server) licenceTenantUsage(ctx context.Context, tenant string) (licence.Usage, map[string]string) {
	u := licence.Usage{}
	notes := map[string]string{}
	for _, n := range entitlement.CeilingNames() {
		if !entitlement.Enforced(n) {
			notes[n] = "not counted by this build"
		}
	}
	notes[entitlement.CeilingTenants] = "it counts the whole installation's tenants — the provider's number, not yours"
	notes[entitlement.CeilingSkills] = "the Iris method catalog ships with the platform and is the same for every tenant"

	if s.discovery == nil {
		notes[entitlement.CeilingDevices] = "the device registry is not available"
	} else {
		// Only the addressable devices THIS tenant owns — the same unit the
		// platform bar counts (collected or past the limit), through the same
		// visibility filter the rest of the API uses.
		n := 0
		for _, d := range s.discovery.Devices() {
			if (d.Monitored || d.MonitorState == devmon.StateOverLimit) && canSeeDevice(d, tenant, false) {
				n++
			}
		}
		u[entitlement.CeilingDevices] = n
	}

	if s.bgpWatch == nil {
		notes[entitlement.CeilingWatchedPrefixes] = "the BGP watchlist is not available"
	} else if n, err := s.watchedPrefixCount(ctx, tenant, false); err == nil {
		u[entitlement.CeilingWatchedPrefixes] = n
	} else {
		notes[entitlement.CeilingWatchedPrefixes] = "the BGP watchlist could not be read"
	}
	return u, notes
}

// licenceOverCeilingDevices lists the monitored devices beyond a SOFT licensed
// allowance (paid tiers), the most recently first-seen first.
//
// It is the device-granular half of "over-ceiling state is LISTED" (owner
// decision, 2026-09-05). None of these devices is disabled, hidden or deleted,
// and nothing here chooses which devices a licence covers — the ordering is
// presentational and the page says so verbatim (licence.OverCeilingNoteText).
//
// The reason carried per device is deliberately the SAME sentence for all of
// them: they are in one state, not ranked.
func (s *server) licenceOverCeilingDevices(_ context.Context) []licence.OverCeilingDevice {
	if s.discovery == nil || s.entitlements == nil {
		return nil
	}
	limit, _ := s.entitlements.Ceiling(entitlement.CeilingDevices)
	rows := s.discovery.MonitoredOverCeiling(limit)
	if len(rows) == 0 {
		return nil
	}
	reason := fmt.Sprintf("monitored and beyond the licensed allowance of %d %s — still being collected from; nothing has been disabled, hidden or deleted",
		limit, entitlement.CeilingLabel(entitlement.CeilingDevices))
	out := make([]licence.OverCeilingDevice, 0, len(rows))
	for _, r := range rows {
		out = append(out, licence.OverCeilingDevice{
			DeviceID: r.DeviceID, TenantID: r.TenantID, Name: r.Name, Reason: reason,
		})
	}
	return out
}

// licenceUsageNotes explains, per ceiling, why the page shows no number.
func (s *server) licenceUsageNotes(_ context.Context) map[string]string {
	notes := map[string]string{}
	for _, n := range entitlement.CeilingNames() {
		if !entitlement.Enforced(n) {
			notes[n] = "not counted by this build"
		}
	}
	if s.discovery == nil {
		notes[entitlement.CeilingDevices] = "the device registry is not available"
	} else if limit, _ := s.entitlements.Ceiling(entitlement.CeilingDevices); entitlement.SoftCeiling(entitlement.CeilingDevices, s.entitlements.Tier()) &&
		entitlement.Exceeds(s.discovery.MonitoredCount(), limit) {
		// The SOFT case: nothing was withheld because nothing is refused on a
		// paid tier. The bar reads over 100 % and the honest line beside it is
		// what that means commercially, not operationally.
		notes[entitlement.CeilingDevices] = fmt.Sprintf(
			"%d monitored device(s) above the allowance. This ceiling does not block on your tier — every device is still being collected from, "+
				"nothing has been disabled or deleted, and the overage is recorded for true-up; the devices concerned are listed below",
			s.discovery.MonitoredCount()-limit)
	} else if n := s.discovery.MonitoringWithheldCount(); n > 0 {
		// The honest half of a hard ceiling: these devices are in the
		// inventory, nothing about them was deleted or hidden, and Correlix is
		// not collecting from them because they were found after the first N
		// the licence covers. Saying so beside a bar reading "25 of 25" is the
		// difference between a limit and a mystery.
		limit, _ := s.entitlements.Ceiling(entitlement.CeilingDevices)
		notes[entitlement.CeilingDevices] = fmt.Sprintf(
			"%d more device(s) are in the inventory but not monitored: the license limit of %d is reached and they were found after the first %d — "+
				"they stay visible and nothing has been deleted; they start being monitored automatically when a monitored device is deleted or the license grows", n, limit, limit)
	}
	if s.bgpWatch == nil {
		notes[entitlement.CeilingWatchedPrefixes] = "the BGP watchlist is not available"
	}
	return notes
}

// licenceFeature wraps a handler in the central entitlement gate.
//
// This is the `requireFeature("...")` of the design's §4 table. It asks the
// SEMANTIC question — Entitled(FeatureX) — and never compares a tier, so a
// licence that grants a capability outside its usual bundle (a trial, a
// contractual exception) works with no special case.
//
// READ AND WRITE ARE DIFFERENT QUESTIONS (owner decision, 2026-09-05). After a
// licence lapses past its grace period, "paid-only creation/configuration
// actions become unavailable, existing data stays viewable/exportable". So the
// METHOD picks the gate, and nothing else does:
//
//	GET, HEAD          → RequireRead. A customer whose Team licence lapsed can
//	                     still open, search and export the findings they have.
//	everything else    → Require. Creating or configuring more is refused with
//	                     the 402, carrying licence_state: post_grace.
//
// The method is the right discriminator here rather than a per-route table
// because every route this wraps follows the HTTP contract already: its GET
// reads and its PUT/POST/DELETE write. A future route that mutated on GET would
// be a bug in that route, not in this rule — and would be caught by the
// enumeration test in licence_routes_test.go, which drives BOTH verbs against
// every wrapped route.
//
// Nothing about this widens a lapsed licence: RequireRead admits only features
// the lapsed document actually granted (State.LapsedFeatures). A capability
// nobody ever bought stays refused in every phase.
//
// Order matters: the licence check runs BEFORE the handler, so an unlicensed
// caller never reaches the domain code, and AFTER nothing — in particular it
// does not replace the handler's own authorization. A 402 means "your licence
// does not include this"; a 401/403 still means "you may not do this", and the
// two are different answers to different questions. Wrapping never removes a
// permission check; it only ever adds a commercial one on top.
func (s *server) licenceFeature(f entitlement.Feature, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gate := entitlement.Require
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			gate = entitlement.RequireRead
		}
		if err := gate(s.entitlements, f); err != nil {
			entitlement.WriteRefusal(w, err)
			return
		}
		next(w, r)
	}
}

// SECURITY-OVERVIEW-BEGIN — GET /api/security/overview (internal/secoverview).
//
// The overview composes the existing security read APIs (advisories, config
// drift and the backup login, hardening findings, posture, notification
// episodes) by running each one IN-PROCESS through the API mux under the
// caller's own request: the principal, the per-source permission gate, the
// licence gate and every source's tenant scope apply exactly as for a direct
// call, so the overview adds no data access path (§3a). Acknowledgers arrive
// already resolved by the episodes API's username gate (secNotifyActorName,
// the one resolver); the overview also redacts episode text for a caller
// behind the gate.
func (s *server) securityOverviewHandler(mux http.Handler) http.HandlerFunc {
	api, err := secoverview.NewAPI(secoverview.Deps{
		Fetch:      secoverview.HandlerFetcher{H: mux},
		Authz:      s.secOverviewAuthz,
		Redact:     ai.RedactUsernames,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogError: func(msg string, f map[string]any) {
			logError("security.overview", msg, f)
		},
	})
	if err != nil {
		logError("security.overview", "the security overview could not be built — its route will answer 503", errf(err))
		return func(w http.ResponseWriter, r *http.Request) {
			writeError(w, http.StatusServiceUnavailable, errors.New("the security overview is not available on this server"))
		}
	}
	s.secOverview = api
	return api.ServeHTTP
}

// secOverviewAuthz: the overview is per-tenant DATA read with the sources'
// own gate (infrastructure:read); each source re-checks its own.
func (s *server) secOverviewAuthz(w http.ResponseWriter, r *http.Request) (secoverview.Viewer, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return secoverview.Viewer{}, false
	}
	return secoverview.Viewer{CanSeeUsernames: s.canSeeUsernames(claims)}, true
}

// SECURITY-OVERVIEW-END

// METERING-BEGIN — the internal/metering wiring (tracker 258).
//
// Deleting this block, the other METERING marker blocks in this file and the
// package removes usage metering entirely. That is a SUPPORTED state and a
// boring one: the two Usage routes stop being registered, the four metering
// series stop being emitted, and NOTHING else changes — because nothing in the
// product gates on a meter. Metering observes; it never admits and never
// refuses.
//
// The division of labour is the one internal/licence set: this file holds the
// integration seam (backend selection, the sampler that reads the platform's
// own state, the gate mapping) and internal/metering holds the data contract.
// The package reads no environment and reaches nothing it was not handed.

// newMeteringStore picks the metering backend, exactly as the DEM catalogue and
// the security control plane do: Postgres (migration 0046, FORCE-RLS) when it
// is active, the file store otherwise.
//
// A corrupt file still SERVES (an empty history) but says so — a history that
// failed to load must never look like one nobody has written to, because the
// visible consequence of both is an empty chart.
func newMeteringStore() metering.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return metering.NewPGStore(ps.DB())
	}
	fs := metering.NewFileStore(envOr(metering.EnvFile, metering.DefaultFile))
	if err := fs.LoadErr(); err != nil {
		logError("metering", "the usage history could not be read — it starts EMPTY and the recorded past will not be in a usage report until the file is repaired or removed",
			map[string]any{"err": err.Error()})
	}
	return fs
}

// meteringDeps assembles the Usage routes' injected collaborators.
func (s *server) meteringDeps() metering.Deps {
	return metering.Deps{
		Store:    s.meteringStore,
		Key:      s.meteringKey,
		Recorder: s.meteringRecorder,
		// The SAME read gate the Licence page uses: administration:admin at
		// whatever scope the caller holds it, with the tenant resolved by
		// principalTenant. A tenant/org admin gets their own tenant's usage; the
		// platform owner gets every tenant's plus the installation row. The
		// narrowing selector is applied to the claims by the auth middleware and
		// can only ever NARROW.
		ReadGate:   s.meteringReadGate,
		Audit:      meteringAudit{s},
		Licence:    s.meteringLicence,
		Now:        func() time.Time { return time.Now().UTC() },
		WriteJSON:  writeJSON,
		WriteError: writeError,
	}
}

// meteringReadGate binds the READ gate (§3a rule 1 — scope by the principal,
// default-closed).
func (s *server) meteringReadGate(w http.ResponseWriter, r *http.Request) (metering.Principal, bool) {
	claims, ok := s.requireAdmin(w, r)
	if !ok {
		return metering.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	if cross {
		// The platform owner's tenant is the GLOBAL pseudo-tenant, which is not
		// a metering row key. A cross-tenant read carries no tenant at all, so
		// the value can never be mistaken for a narrowing.
		tenant = ""
	}
	return metering.Principal{Subject: claims.Sub, Tenant: tenant, CrossTenant: cross}, true
}

// meteringAudit adapts the platform audit repo for the report download. The
// request envelope (method, path, client IP) is filled HERE so the module never
// has to know how this platform derives a client address behind its proxy.
type meteringAudit struct{ s *server }

func (a meteringAudit) Record(r *http.Request, ev metering.AuditRecord) {
	if a.s == nil || a.s.audit == nil {
		return
	}
	a.s.audit.Record(AuditEvent{
		Actor: ev.Actor, Method: r.Method, Path: r.URL.Path,
		Status: ev.Status, Decision: ev.Decision, Remote: auditClientIP(r),
		Detail: ev.Detail,
	})
}

// meteringLicence is the entitlement context a usage report is read against.
// The commercial identity is supplied only for the PLATFORM scope; the module
// drops it again for a tenant, so a wiring mistake here cannot leak it.
func (s *server) meteringLicence(_ context.Context, cross bool) metering.ReportLicence {
	out := metering.ReportLicence{Devices: entitlement.Unlimited}
	if s.entitlements == nil {
		return out
	}
	st := s.entitlements.State()
	out.Tier = string(st.Tier)
	limit, _ := s.entitlements.Ceiling(entitlement.CeilingDevices)
	out.Devices = limit
	if cross {
		out.Customer, out.LicenceID = st.Customer, st.LicenceID
	}
	return out
}

// meteringSample takes ONE reading of everything this installation can honestly
// measure, for every tenant plus the installation itself.
//
// TWO RULES GOVERN EVERY LINE BELOW, and they are why this function is long
// rather than clever:
//
//  1. THE PRIMARY METER COMES FROM CONFIGURATION. Monitored devices are counted
//     from the monitored set — a device with at least one collector enabled —
//     and never from recent telemetry (owner decision, 2026-09-05). A device
//     that stopped answering still counts, so an outage never moves the number
//     a customer is billed on.
//  2. A METER WITH NO COUNTER IS RECORDED AS not_measured WITH ITS REASON,
//     never as a zero. Every branch that cannot produce a number says why, in a
//     sentence an operator can act on.
//
// SCOPE. Tenant rows carry that tenant's own numbers; the installation row
// carries the platform-wide totals and the meters that describe the deployment
// (tenant and org counts, the configured retention windows, the pipeline
// counters). The two are not addends: a device nobody has assigned to a tenant
// is platform-owned and appears only in the installation total, so the tenant
// rows can sum to less than it.
func (s *server) meteringSample(ctx context.Context) map[string][]metering.Reading {
	out := map[string][]metering.Reading{}
	inst := metering.ScopeInstallation
	add := func(tenant string, r metering.Reading) { out[tenant] = append(out[tenant], r) }

	// Every known tenant gets a row even with nothing on it, so a tenant that
	// monitored nothing this month appears in the report as a zero rather than
	// as a gap somebody has to explain.
	tenants := []string{}
	if s.tenants != nil {
		for _, t := range s.tenants.List() {
			id := strings.ToLower(strings.TrimSpace(t.ID))
			if id == "" || id == TenantGlobal {
				continue
			}
			tenants = append(tenants, id)
			out[id] = nil
		}
	}

	s.meterDevices(out, add, inst, tenants)
	s.meterRegistry(add, inst)
	s.meterWatchlist(ctx, add, inst, tenants)
	s.meterRetention(add, inst)
	s.meterAITokens(add, inst, tenants)
	s.meterTelemetry(ctx, add, inst, tenants)
	return out
}

// meterDevices records the PRIMARY meter from the monitored set.
func (s *server) meterDevices(out map[string][]metering.Reading, add func(string, metering.Reading), inst string, tenants []string) {
	if s.discovery == nil {
		const why = "the device registry is not available on this build, so no device count was taken"
		add(inst, metering.NotMeasured(metering.MeterMonitoredDevicesUnique, inst, why))
		add(inst, metering.NotMeasured(metering.MeterMonitoredDevicesPeak, inst, why))
		add(inst, metering.NotMeasured(metering.MeterMonitoredWithheld, inst, why))
		return
	}
	all := []string{}
	byTenant := map[string][]string{}
	for _, d := range s.discovery.Devices() {
		if !d.Monitored {
			// A device past the licence limit (or with no address) is not
			// collected from, so it is not a metered device.
			continue
		}
		all = append(all, d.ID)
		if t := deviceTenant(d); t != "" {
			byTenant[t] = append(byTenant[t], d.ID)
		}
	}
	add(inst, metering.Unique(metering.MeterMonitoredDevicesUnique, inst, all))
	add(inst, metering.Measured(metering.MeterMonitoredDevicesPeak, inst, float64(len(all))))
	add(inst, metering.Measured(metering.MeterMonitoredWithheld, inst, float64(s.discovery.MonitoringWithheldCount())))
	for _, t := range tenants {
		ids := byTenant[t]
		add(t, metering.Unique(metering.MeterMonitoredDevicesUnique, t, ids))
		add(t, metering.Measured(metering.MeterMonitoredDevicesPeak, t, float64(len(ids))))
	}
	// A tenant that owns monitored devices but is not in the register still gets
	// its row: dropping it would lose devices from the per-tenant breakdown
	// while leaving them in the installation total, which is exactly the kind of
	// silent disagreement a signed report must not contain.
	known := map[string]bool{}
	for _, t := range tenants {
		known[t] = true
	}
	for t, ids := range byTenant {
		if known[t] {
			continue
		}
		if _, seen := out[t]; !seen {
			out[t] = nil
		}
		add(t, metering.Unique(metering.MeterMonitoredDevicesUnique, t, ids))
		add(t, metering.Measured(metering.MeterMonitoredDevicesPeak, t, float64(len(ids))))
	}
}

// meterRegistry records the tenant and org counts. Installation scope only:
// how many tenants an installation has is the provider's number.
func (s *server) meterRegistry(add func(string, metering.Reading), inst string) {
	if s.tenants == nil {
		add(inst, metering.NotMeasured(metering.MeterTenants, inst, "the tenant register is not available on this build"))
	} else {
		add(inst, metering.Measured(metering.MeterTenants, inst, float64(len(s.tenants.List()))))
	}
	if s.orgs == nil {
		add(inst, metering.NotMeasured(metering.MeterOrgs, inst, "the organisation register is not available on this build"))
		return
	}
	add(inst, metering.Measured(metering.MeterOrgs, inst, float64(len(s.orgs.List()))))
}

// meterWatchlist records the watched-prefix count, per tenant and platform-wide.
func (s *server) meterWatchlist(ctx context.Context, add func(string, metering.Reading), inst string, tenants []string) {
	const unavailable = "the BGP watchlist is not available on this build"
	if s.bgpWatch == nil {
		add(inst, metering.NotMeasured(metering.MeterWatchedPrefixes, inst, unavailable))
		for _, t := range tenants {
			add(t, metering.NotMeasured(metering.MeterWatchedPrefixes, t, unavailable))
		}
		return
	}
	const unreadable = "the BGP watchlist could not be read when this sample was taken"
	if n, err := s.watchedPrefixCount(ctx, TenantGlobal, true); err == nil {
		add(inst, metering.Measured(metering.MeterWatchedPrefixes, inst, float64(n)))
	} else {
		add(inst, metering.NotMeasured(metering.MeterWatchedPrefixes, inst, unreadable))
	}
	for _, t := range tenants {
		if n, err := s.watchedPrefixCount(ctx, t, false); err == nil {
			add(t, metering.Measured(metering.MeterWatchedPrefixes, t, float64(n)))
		} else {
			add(t, metering.NotMeasured(metering.MeterWatchedPrefixes, t, unreadable))
		}
	}
}

// meterRetention records the CONFIGURED retention windows — what the operator
// asked for, not what happens to be on disk.
//
// The api applies the ClickHouse TTLs itself (clickhouse_policies.go), so those
// three numbers are authoritative here. The log window is the one the
// opensearch-init bootstrap applies from the same env value. The metric window
// is a VictoriaMetrics process flag the api cannot see, and says so rather than
// reporting a default it did not verify.
func (s *server) meterRetention(add func(string, metering.Reading), inst string) {
	ch := chschema.RetentionConfig()
	add(inst, metering.Measured(metering.MeterRetentionFlows, inst, float64(ch.Flows)))
	add(inst, metering.Measured(metering.MeterRetentionFindings, inst, float64(ch.Findings)))
	add(inst, metering.Measured(metering.MeterRetentionCorrelation, inst, float64(chschema.CorrRetentionConfig().History)))

	if raw := strings.TrimSpace(os.Getenv("OPENSEARCH_LOG_RETENTION_DAYS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			add(inst, metering.Measured(metering.MeterRetentionLogs, inst, float64(n)))
		} else {
			add(inst, metering.NotMeasured(metering.MeterRetentionLogs, inst,
				"OPENSEARCH_LOG_RETENTION_DAYS is set to something that is not a whole number of days, so the configured window could not be read"))
		}
	} else {
		add(inst, metering.NotMeasured(metering.MeterRetentionLogs, inst,
			"the log retention window is applied by the opensearch-init bootstrap from OPENSEARCH_LOG_RETENTION_DAYS, which is not set in this process"))
	}
	add(inst, metering.NotMeasured(metering.MeterRetentionMetrics, inst,
		"the metric retention window is a VictoriaMetrics start-up flag (VICTORIA_RETENTION) that this process cannot read; the value on the compose file is the one in force"))
}

// meterAITokens records provider spend from the budget that already counts it.
func (s *server) meterAITokens(add func(string, metering.Reading), inst string, tenants []string) {
	// Input and output are NOT separable: the budget keeps one combined chars/4
	// estimate, because its job is a spend ceiling rather than accounting. Two
	// fabricated halves would be worse than one honest whole.
	const split = "the provider budget meters one combined estimate for a spend ceiling, not separate input and output tokens"
	for _, t := range tenants {
		add(t, metering.NotMeasured(metering.MeterAITokensInput, t, split))
		add(t, metering.NotMeasured(metering.MeterAITokensOutput, t, split))
	}
	if s.aiToolBudget == nil {
		const why = "no hosted AI provider is configured on this installation, so no tokens are being charged"
		add(inst, metering.NotMeasured(metering.MeterAITokens, inst, why))
		for _, t := range tenants {
			add(t, metering.NotMeasured(metering.MeterAITokens, t, why))
		}
		return
	}
	used := s.aiToolBudget.UsedByTenant()
	total := 0
	for _, n := range used {
		total += n
	}
	add(inst, metering.Counted(metering.MeterAITokens, inst, float64(total)))
	for _, t := range tenants {
		add(t, metering.Counted(metering.MeterAITokens, t, float64(used[t])))
	}
}

// meterTelemetry records the DIAGNOSTIC meters from counters the platform
// already keeps in its metrics store.
//
// These exist because they are useful, NOT because anything is charged for
// them: on-premises ingestion is deliberately not metered for money (the
// commercial strategy is explicit — "Correlix is not paying for the customer's
// disks, network or compute"). Every query below is a read of a counter that is
// already being scraped; a query that returns nothing is recorded as
// not_measured with the reason, never as a zero.
func (s *server) meterTelemetry(ctx context.Context, add func(string, metering.Reading), inst string, tenants []string) {
	// One hour of interval, matching the snapshot cadence, so the day's sum is
	// the day's total.
	//
	// read returns the value and, when there is none, the REASON — and the two
	// no-value cases are kept apart deliberately (§10). "the metrics store did
	// not answer" is a broken dependency an operator can fix; "the counter has
	// no series" is a pipeline that is not running or not scraped. Reporting one
	// sentence for both would render an outage as a normal empty state, which is
	// the exact confusion this package refuses to create with a zero.
	const storeDown = "the metrics store did not answer when this sample was taken, so the counter could not be read"
	read := func(query, absent string) (float64, string) {
		samples, err := s.vmInstantUnscoped(ctx, query)
		if err != nil {
			return 0, storeDown
		}
		if len(samples) == 0 {
			return 0, absent
		}
		return samples[0].Value, ""
	}
	counter := func(meter, query, absent string) {
		v, why := read(query, absent)
		if why != "" {
			add(inst, metering.NotMeasured(meter, inst, why))
			return
		}
		add(inst, metering.Counted(meter, inst, math.Max(0, v)))
	}

	counter(metering.MeterMetricSamples, `sum(increase(vm_rows_inserted_total[1h]))`,
		"the time-series store publishes no ingestion counter on this installation")
	counter(metering.MeterMetricSeries, `sum(vm_cache_entries{type="storage/hour_metric_ids"})`,
		"the time-series store publishes no active-series counter on this installation")
	counter(metering.MeterLogRecords, `sum(increase(vector_component_sent_events_total{component_id=~"opensearch_syslog|opensearch_applogs"}[1h]))`,
		"no log sink reported anything in the last hour, so there is no counter to read — not a count of zero")
	counter(metering.MeterFlowRecords, `sum(increase(vector_component_sent_events_total{component_id=~"clickhouse_flows|opensearch_flows"}[1h]))`,
		"no flow sink reported anything in the last hour, so there is no counter to read — not a count of zero")
	add(inst, metering.NotMeasured(metering.MeterTraceSpans, inst,
		"no distributed-tracing pipeline is configured on this installation, so no spans are accepted and none are counted"))

	// Processor in/out is measured at the pipeline's edges — what entered and
	// what was kept — because that is the ratio the number is FOR: a customer
	// who filters noise should see the ratio fall.
	const pipeAbsent = "the telemetry pipeline published no source/sink counter for the last hour"
	pin, whyIn := read(`sum(increase(vector_component_received_events_total{component_kind="source"}[1h]))`, pipeAbsent)
	pout, whyOut := read(`sum(increase(vector_component_sent_events_total{component_kind="sink"}[1h]))`, pipeAbsent)
	if whyIn != "" {
		add(inst, metering.NotMeasured(metering.MeterProcessorInput, inst, whyIn))
	} else {
		add(inst, metering.Counted(metering.MeterProcessorInput, inst, math.Max(0, pin)))
	}
	if whyOut != "" {
		add(inst, metering.NotMeasured(metering.MeterProcessorOutput, inst, whyOut))
	} else {
		add(inst, metering.Counted(metering.MeterProcessorOutput, inst, math.Max(0, pout)))
	}
	switch {
	case whyIn != "":
		add(inst, metering.NotMeasured(metering.MeterProcessorRatio, inst, whyIn))
	case whyOut != "":
		add(inst, metering.NotMeasured(metering.MeterProcessorRatio, inst, whyOut))
	case pin <= 0:
		add(inst, metering.NotMeasured(metering.MeterProcessorRatio, inst,
			"nothing entered the pipeline in the last hour, so there is no ratio to state — a ratio over zero input is undefined, not 0"))
	default:
		add(inst, metering.Counted(metering.MeterProcessorRatio, inst, math.Max(0, pout/pin)))
	}

	// Experience checks carry the tenant that owns the target, so this one is
	// measurable per tenant as well as platform-wide.
	byTenant := map[string]float64{}
	total := 0.0
	demWhy := ""
	samples, err := s.vmInstantUnscoped(ctx, `sum by (tenant) (count_over_time(dem_probe_success[1h]))`)
	if err != nil {
		demWhy = storeDown
	} else {
		for _, sm := range samples {
			byTenant[strings.ToLower(strings.TrimSpace(sm.Labels["tenant"]))] += sm.Value
			total += sm.Value
		}
	}
	if demWhy != "" {
		add(inst, metering.NotMeasured(metering.MeterDEMChecks, inst, demWhy))
	} else {
		add(inst, metering.Counted(metering.MeterDEMChecks, inst, math.Max(0, total)))
	}
	for _, t := range tenants {
		if demWhy != "" {
			add(t, metering.NotMeasured(metering.MeterDEMChecks, t, demWhy))
			continue
		}
		add(t, metering.Counted(metering.MeterDEMChecks, t, math.Max(0, byTenant[t])))
	}
}

// METERING-END

// SECURITY-LANE-BEGIN — this function alone, inside the LICENCE block, carries
// BOTH markers. It is licence policy (which dialects this deployment may
// evaluate) expressed in the security producer's vocabulary, so it must come
// out with EITHER module: delete the security lane and this goes with it
// (leaving seclane.Deps.DialectAllowed unset, which allows every dialect and is
// a supported state); delete the licence mechanism and it goes too (the gate
// simply stops being applied). Its test lives in licence_dialect_gate_test.go,
// which the removal recipe in security_lane_removability_test.go names.
//
// licenceDialectAllowed is the hardening dialect gate (§4 "dialect registry").
//
// The CORE set is cisco-iosxe — the primary, fully-bound dialect that
// internal/hardening documents as such — and it is available at every tier.
// Everything beyond it (juniper, nokia, arista, srlinux) is the "multi-vendor
// dialects" line in the owner's LOCKED Enterprise set.
//
// Degradation is honest and is the ENGINE's job, not this function's: a device
// on an unlicensed dialect gets one coverage finding saying so
// (hardening.RuleDialectNotLicensed), never an empty result that would read as
// "this device is clean".
func (s *server) licenceDialectAllowed(v hardening.Vendor) bool {
	if v == hardening.VendorCiscoIOSXE || v == hardening.VendorUnknown {
		return true
	}
	return entitlement.Entitled(s.entitlements, entitlement.FeatureSecurityDialects)
}

// SECURITY-LANE-END

// watchedPrefixCount counts watched PREFIXES in one scope — the unit the
// Community ceiling of 5 is expressed in.
//
// The SCOPE is the caller's to choose, and the two callers choose differently
// for the same reason:
//
//   - ENFORCEMENT and the provider's usage bar pass (TenantGlobal, true). A
//     licence covers the deployment, so counting through one tenant's view
//     would let a second tenant's prefixes escape the ceiling.
//   - The TENANT PROJECTION passes the caller's own tenant with cross=false, so
//     the store's own filter — not this function — keeps that number to that
//     tenant's rows (§3a rule 4).
//
// What it deliberately does NOT count, in either scope, is "watchlist entries":
// a WatchEntry is a prefix OR an ASN, and counting ASNs against a PREFIX
// ceiling would silently make the free tier smaller than the number on the
// pricing page.
//
// Nothing here is returned to a caller either way: the rows are counted and
// discarded, so the platform-wide read crosses no boundary in the direction
// that matters.
func (s *server) watchedPrefixCount(ctx context.Context, tenant string, cross bool) (int, error) {
	if s.bgpWatch == nil {
		return 0, errors.New("bgp watchlist unavailable")
	}
	rows, err := s.bgpWatch.List(ctx, tenant, cross)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range rows {
		if e.Kind == "prefix" {
			n++
		}
	}
	return n, nil
}

// logLicenceState writes the boot line.
//
// With no licence this is INFO, not a warning: Community is the free tier and
// the funnel, a normal supported state, and a platform that scolds an operator
// for not having paid yet is a platform nobody evaluates twice. A licence that
// is installed but REFUSED is a different matter and goes out as a warning,
// because that operator has lost a tier they are paying for and needs to know.
func (s *server) logLicenceState() {
	st := s.licenceStore.State()
	switch {
	case st.LoadError != "":
		logWarn("licence", "license: "+st.Summary(), map[string]any{
			"source": string(st.Source), "path": s.licenceStore.Path(), "error": st.LoadError,
		})
	case st.Degraded:
		logWarn("licence", "license: "+st.Summary(), map[string]any{
			"source": string(st.Source), "tier": string(st.Tier),
			"licensed_tier": string(st.LicensedTier), "degraded": true,
		})
	default:
		logInfo("licence", "license: "+st.Summary(), map[string]any{
			"source": string(st.Source), "tier": string(st.Tier), "in_grace": st.InGrace,
		})
	}
}

// LICENCE-END

// CONFIG-BACKUP-BEGIN

// configVersionStore selects the version register: normalized PG rows under
// STORE_BACKEND=postgres (migration 0038, tenant_iso FORCE-RLS), else the file
// register. Same selector shape as newSecurityControlPlaneStore.
func (s *server) configVersionStore() configstore.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return configstore.NewPGStore(ps.DB())
	}
	return configstore.NewFileStore(envOr("CONFIG_BACKUP_VERSIONS_FILE", "/data/config_backup_versions.json"))
}

func (s *server) configDriftStore() configdrift.StateStore {
	if ps, ok := platformdb.ActivePG(); ok {
		return configdrift.NewPGStore(ps.DB())
	}
	return configdrift.NewFileStore(envOr("CONFIG_DRIFT_STATE_FILE", "/data/config_drift_state.json"))
}

// configSealer adapts the secret-custody vault to configstore.Sealer. Marker is
// the vault's own version prefix, so the blob store can prove a value is sealed
// before it ever reaches the disk.
type configSealer struct{ v *vault.Vault }

func (c configSealer) Seal(tenant, fieldID, plaintext string) (string, error) {
	return c.v.Encrypt(tenant, fieldID, plaintext)
}
func (c configSealer) Open(tenant, fieldID, sealed string) (string, error) {
	return c.v.Decrypt(tenant, fieldID, sealed)
}
func (c configSealer) Active() bool   { return c.v.Sealed() }
func (c configSealer) Marker() string { return vault.VersionPrefix }

// configDeviceOwner resolves a device's OWNING tenant from the inventory row —
// the §3a rule 2 authority the hardening ConfigSource keys on.
func (s *server) configDeviceOwner(deviceID string) (string, bool) {
	if s.discovery == nil {
		return "", false
	}
	d, ok := s.discovery.Get(deviceID)
	if !ok {
		return "", false
	}
	return deviceTenant(d), true
}

// configBackupTenants lists the tenants the scheduler sweeps (the
// securityLaneTenants rule: no global tenant, no suspended tenant).
func (s *server) configBackupTenants() []string {
	if s.tenants == nil {
		return nil
	}
	out := make([]string, 0, 8)
	for _, t := range s.tenants.List() {
		id := normTenant(t.ID)
		if id == "" || id == TenantGlobal || t.Status == TenantStatusSuspended {
			continue
		}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// configBackupDevices returns ONE tenant's own devices (§3a: the inventory row's
// tenant is the authority; this path has no request body at all).
func (s *server) configBackupDevices(tenant string) []configstore.Device {
	if s.discovery == nil {
		return nil
	}
	want := normTenant(tenant)
	all := s.discovery.Devices()
	out := make([]configstore.Device, 0, len(all))
	for _, d := range all {
		if deviceTenant(d) != want {
			continue
		}
		// MONITORING-BEGIN — capture only from MONITORED devices. A
		// configuration sweep logs into the device over SSH on a schedule;
		// that is monitoring, and doing it to a device past the licence limit
		// would collect from a device the licence does not cover.
		if !d.Monitored {
			continue
		}
		// MONITORING-END
		out = append(out, configstore.Device{
			ID: d.ID, Name: d.Name, Address: d.Address,
			Vendor: d.Vendor, OS: d.OS, Model: d.Model, TenantID: deviceTenant(d),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *server) configLookupDevice(deviceID string) (configstore.Device, bool) {
	if s.discovery == nil {
		return configstore.Device{}, false
	}
	d, ok := s.discovery.Get(deviceID)
	if !ok {
		return configstore.Device{}, false
	}
	return configstore.Device{
		ID: d.ID, Name: d.Name, Address: d.Address,
		Vendor: d.Vendor, OS: d.OS, Model: d.Model, TenantID: deviceTenant(d),
	}, true
}

// configAuthz maps the module's gates onto the RBAC model: reads are
// infrastructure:read, capture/golden are infrastructure:write. Config backup is
// per-tenant DATA, so it is requirePerm + a tenant filter, NOT a platform gate.
//
// It also resolves the OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted)
// and hands it to the module on the Principal. A stored configuration is the most
// sensitive per-device artefact the platform holds, and the diff is the same
// thing again line by line, so it is telemetry in exactly the sense that
// compliance switch means. It is resolved with the SAME primitive the logs path
// uses (operatorTelemetryRestriction, the tenant_id form) rather than a second
// implementation, because the device row already carries the owning tenant id.
//
// It is resolved for BOTH gates. Read is the leak that matters, and the write
// gate falls out of the same answer: an operator that may not read a tenant's
// configurations has no business triggering a fresh capture of them or moving
// that tenant's golden baseline.
func (s *server) configAuthz(w http.ResponseWriter, r *http.Request, gate configstore.Gate) (configstore.Principal, bool) {
	level := LevelRead
	if gate == configstore.GateWrite {
		level = LevelWrite
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", level)
	if !ok {
		return configstore.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return configstore.Principal{
		Tenant:         tenant,
		Cross:          cross,
		Subject:        claims.Sub,
		Deny:           deny,
		ExcludeTenants: exclude,
	}, true
}

// configDriftAuthz maps the drift module's gate onto the RBAC model. Drift state
// is per-tenant DATA, so it is requirePerm + a tenant filter, NOT a platform gate.
//
// It also resolves the OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted)
// and hands it to the module on the Principal, exactly as configAuthz does for the
// stored configurations. A drift row is the same data family: it names a device
// and the fingerprint of the configuration running on it, plus whether that box
// has wandered off its baseline. It is resolved with the SAME primitive the logs
// path uses (operatorTelemetryRestriction, the tenant_id form) rather than a
// second implementation, because the drift row already carries the owning tenant id.
//
// This module declares ONE gate (GateRead), so there is no write half to resolve:
// every capture and golden-baseline write arrives through internal/configstore,
// whose own gate is already resolved for both.
func (s *server) configDriftAuthz(w http.ResponseWriter, r *http.Request, _ configdrift.Gate) (configdrift.Principal, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return configdrift.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return configdrift.Principal{
		Tenant:         tenant,
		Cross:          cross,
		Subject:        claims.Sub,
		Deny:           deny,
		ExcludeTenants: exclude,
	}, true
}

// configAudit is the securityAudit shape for API actions. A configuration READ
// passes detail["sensitive"]=true from the module itself.
func (s *server) configAudit(r *http.Request, tenant, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	claims, _ := userFrom(r.Context())
	_, cross := principalTenant(claims)
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: detail,
	})
}

// configCaptureAudit records a SCHEDULED capture — there is no request behind
// it, so the actor is the worker identity rather than a borrowed principal.
func (s *server) configCaptureAudit(tenant, deviceID, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	detail["device"] = deviceID
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: "system:config-backup", Tenant: tenant,
		Method: "WORKER", Path: "/api/devices/" + deviceID + "/config/backup",
		Status: http.StatusOK, Decision: "allow", Detail: detail,
	})
}

// configGateway binds capture to the SAME SSH client and the SAME host-key TOFU
// custody the operator terminal uses: HostKeyCheck IS device_ssh.go's pinned
// fingerprint store, so a device whose key changed is refused identically on
// both paths. Credentials are a least-privilege, read-only account whose
// password/key are sealed at rest like every other reversible secret (§8).
//
// The login is resolved per device from its OWNING tenant (the inventory row,
// never a request) through deviceLogin: that tenant's device login, else the
// platform default — both set in the product (Administration → Discovery →
// Device Logins) — else the CONFIG_BACKUP_SSH_* break-glass kept for support.
func (s *server) configGateway() *configstore.SSHGateway {
	return &configstore.SSHGateway{
		Credentials: func(_ context.Context, dev configstore.Device) (configstore.Credential, error) {
			return s.deviceLogin(dev.TenantID, s.configInstallLogin)
		},
		HostKeyCheck: s.sshHosts.check,
		DialTimeout:  sshDialTimeout(),
		Port:         envInt(configstore.EnvSSHPort, 22),
		OnHostKey: func(dev configstore.Device, fp string, first bool) {
			if first {
				logInfo("config.backup", "device host key pinned on first capture", map[string]any{
					"device": dev.ID, "fingerprint": fp})
			}
		},
	}
}

// configInstallLogin is the SUPPORT break-glass device login: the
// CONFIG_BACKUP_SSH_* variables (secrets vault-sealed like every other
// reversible secret). ok=false when it is not configured. Product
// troubleshooting / TAC only (owner rule 2026-12-07) — the last fallback after
// the tenant's and the platform's product-set logins, never a customer path.
func (s *server) configInstallLogin() (configstore.Credential, bool, error) {
	user := os.Getenv(configstore.EnvSSHUser)
	pw, err := s.vault.Decrypt("", "configstore.capture.password", os.Getenv(configstore.EnvSSHPassword))
	if err != nil {
		return configstore.Credential{}, false, err
	}
	key, err := s.vault.Decrypt("", "configstore.capture.key", os.Getenv(configstore.EnvSSHKey))
	if err != nil {
		return configstore.Credential{}, false, err
	}
	if user == "" || (pw == "" && key == "") {
		return configstore.Credential{}, false, nil
	}
	return configstore.Credential{Username: user, Password: pw, PrivateKey: key}, true, nil
}

// configLoginAuthz resolves the backup-login caller. Reading is
// infrastructure:read. The SCOPE comes from the principal only: a tenant user's
// own tenant; the platform owner's "All tenants" view (cross) and Provider view
// both map to the platform default. Changing a scope's login needs
// infrastructure:write (the SNMP-credential precedent) and, for the platform
// default — which every tenant without its own login uses — the platform owner
// (§3a rule 3: a tenant admin must never set what other tenants' devices are
// logged into with).
func (s *server) configLoginAuthz(w http.ResponseWriter, r *http.Request) (configstore.LoginPrincipal, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return configstore.LoginPrincipal{}, false
	}
	tenant, cross := principalTenant(claims)
	scope := normTenant(tenant)
	if cross || scope == "" {
		scope = configstore.PlatformLoginScope
	}
	canWrite := s.roles.Allows(claims.Role, "infrastructure", LevelWrite)
	if scope == configstore.PlatformLoginScope && !isPlatformOwner(claims) {
		canWrite = false
	}
	return configstore.LoginPrincipal{Scope: scope, Subject: claims.Sub, CanWrite: canWrite}, true
}

// buildDeviceLogins CONSTRUCTS the DEVICE LOGIN store and its API — the
// read-only SSH account every device-reading feature logs in with: config
// backup + sync, protocol diagnostics, TAC collect, the Iris state battery,
// packet capture, advisory show checks and the OS-version probe.
//
// It is built UNCONDITIONALLY, not behind FEATURE_CONFIG_BACKUP: the login is
// a device credential, not a backup setting, and each of those features must
// find it whichever of them is switched on (owner rule 2026-12-07: a customer
// never puts a login in .env; every login has a UI option). It starts nothing.
func (s *server) buildDeviceLogins() error {
	logins, err := configstore.NewLoginStore(platformKV{},
		envOr("CONFIG_BACKUP_LOGINS_FILE", "/data/config_backup_logins.json"), configSealer{v: s.vault},
		func() time.Time { return time.Now().UTC() })
	if err != nil {
		return err
	}
	loginAPI, err := configstore.NewLoginAPI(configstore.LoginAPIDeps{
		Store: logins,
		Authz: s.configLoginAuthz,
		// A support (TAC) break-glass login in the environment is reported as
		// such — it is never presented as the customer's way to set one.
		InstallConfigured: func() bool {
			_, ok, ierr := s.configInstallLogin()
			return ierr == nil && ok
		},
		Audit:      s.configAudit,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogError:   func(m string, f map[string]any) { logError("device.login", m, f) },
	})
	if err != nil {
		return err
	}
	s.configLogins, s.configLoginAPI = logins, loginAPI
	return nil
}

// deviceLogin resolves the device login for a device owned by `owner`: the
// owner tenant's login, else the platform default, else `breakGlass` — an
// environment login kept ONLY for product troubleshooting / TAC (owner rule
// 2026-12-07), never documented to customers. configstore.ErrNoCredential
// (wrapped) when nothing resolves.
func (s *server) deviceLogin(owner string, breakGlass configstore.InstallLogin) (configstore.Credential, error) {
	if s.configLogins == nil {
		if breakGlass != nil {
			cred, ok, err := breakGlass()
			if err != nil {
				return configstore.Credential{}, err
			}
			if ok {
				return cred, nil
			}
		}
		return configstore.Credential{}, configstore.ErrNoCredential
	}
	cred, _, err := s.configLogins.Resolve(owner, breakGlass)
	return cred, err
}

// buildConfigBackup CONSTRUCTS the drift evaluator, then the capture manager
// over it, and stores all three on the server. Order matters: the manager's
// drift observers ARE the evaluator's methods.
//
// It is a builder, not a launcher, and its name says so: the only goroutine this
// module runs is the scheduler, started by the VISIBLE workers.start(
// "config-backup", …) beside the call — so it is drained on shutdown like every
// other tracked worker, and cancelOnlyWorkers() correctly does not list it.
func (s *server) buildConfigBackup() error {
	versions := s.configVersionStore()
	sealer := configSealer{v: s.vault}
	blobs, err := configstore.NewFileBlobStore(envOr(configstore.EnvDir, configstore.DefaultDir), sealer.Marker())
	if err != nil {
		return err
	}
	open := func(v configstore.Version) (string, error) {
		sealed, gerr := blobs.Get(v.BlobRef)
		if gerr != nil {
			return "", gerr
		}
		return sealer.Open(configstore.NormTenant(v.TenantID), configstore.BlobField(v.DeviceID, v.SHA), sealed)
	}
	// The ONE sealed observed configuration per drifted device (the sync diff
	// view), beside the version blobs under the same 0700 tree.
	observed, err := configstore.NewObservedStore(envOr(configstore.EnvDir, configstore.DefaultDir), sealer)
	if err != nil {
		return err
	}
	syncSettings, err := configdrift.NewSettingsStore(platformKV{},
		envOr("CONFIG_SYNC_SETTINGS_FILE", "/data/config_sync_settings.json"),
		func() time.Time { return time.Now().UTC() })
	if err != nil {
		return err
	}
	syncSettingsAPI, err := configdrift.NewSettingsAPI(configdrift.SettingsAPIDeps{
		Store:      syncSettings,
		Authz:      s.configSyncSettingsAuthz,
		Audit:      s.configAudit,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogError:   func(m string, f map[string]any) { logError("config.sync", m, f) },
	})
	if err != nil {
		return err
	}
	// The manager is built after the evaluator (its observers ARE the
	// evaluator's methods), so the evaluator reaches the claim set through this
	// late-bound reference.
	var mgrRef *configstore.Manager
	drift, err := configdrift.New(configdrift.Deps{
		Now:      func() time.Time { return time.Now().UTC() },
		Store:    s.configDriftStore(),
		Versions: versions,
		Open:     open,
		// The same Vector bus-bridge produce path every other Go producer uses
		// (no Kafka client in the backend, §6 allowlist). The retry ladder itself
		// lives in internal/secbus and is REUSED, never re-implemented.
		Publish: func(ctx context.Context, topic string, recs []configdrift.Record) (int, error) {
			out := make([]proxyRecord, 0, len(recs))
			for _, r := range recs {
				out = append(out, proxyRecord{Key: r.Key, Value: r.Value})
			}
			return produceJSON(ctx, topic, out)
		},
		// Spool is deliberately nil: the drift VERDICT is already durable in the
		// state row and the version row, so an unplaceable bus copy is counted
		// (netops_config_drift_lost_total) and logged rather than duplicating
		// seclane's dead-letter ladder — which would also break seclane's
		// removal recipe by making main.go's seclane import load-bearing here.
		Devices: func(tenant string) []configdrift.DeviceRef {
			refs := []configdrift.DeviceRef{}
			for _, d := range s.configBackupDevices(tenant) {
				refs = append(refs, configdrift.DeviceRef{ID: d.ID, Name: d.Name, TenantID: d.TenantID})
			}
			return refs
		},
		Metrics:    configdrift.NewMetrics(),
		Authz:      s.configDriftAuthz,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogWarn:    func(m string, f map[string]any) { logWarn("config.drift", m, f) },
		LogError:   func(m string, f map[string]any) { logError("config.drift", m, f) },
		LogInfo:    func(m string, f map[string]any) { logInfo("config.sync", m, f) },
		Scrub:      scrubLogValue,

		Observed:     observed,
		AuditVerdict: s.configSyncVerdictTransition,
		SyncMetrics:  configdrift.NewSyncMetrics(),
		Checking: func(deviceID string) bool {
			return mgrRef != nil && mgrRef.Checking(deviceID)
		},
	})
	if err != nil {
		return err
	}
	mgr, err := configstore.New(configstore.Deps{
		Now:          func() time.Time { return time.Now().UTC() },
		Tenants:      s.configBackupTenants,
		Devices:      s.configBackupDevices,
		LookupDevice: s.configLookupDevice,
		Gateway:      s.configGateway(),
		Sealer:       sealer,
		Blobs:        blobs,
		Store:        versions,
		Metrics:      configstore.NewMetrics(),
		OnCapture:    drift.Observe,
		OnFailure:    drift.OnFailure,
		OnNewVersion: s.configNewVersion,
		Authz:        s.configAuthz,
		Audit:        s.configAudit,
		AuditCapture: s.configCaptureAudit,
		WriteJSON:    writeJSON,
		WriteError:   writeError,
		LogWarn:      func(m string, f map[string]any) { logWarn("config.backup", m, f) },
		LogError:     func(m string, f map[string]any) { logError("config.backup", m, f) },
		LogInfo:      func(m string, f map[string]any) { logInfo("config.backup", m, f) },
		Scrub:        scrubLogValue,
		Interval:     durationOr(configstore.EnvInterval, configstore.DefaultInterval),
		KeepVersions: envInt(configstore.EnvKeepVersions, configstore.DefaultKeepVersions),
	})
	if err != nil {
		return err
	}
	mgrRef = mgr
	syncer, err := configdrift.NewSyncer(configdrift.SyncDeps{
		Eval:    drift,
		Reader:  mgr,
		Tenants: s.configBackupTenants,
		Devices: s.configBackupDevices,
		Exists: func(deviceID string) bool {
			_, ok := s.configLookupDevice(deviceID)
			return ok
		},
		// LIVE: the Features page writes the process environment, and this is
		// read every tick. On unless exactly "false" (OnUnlessFalse).
		Enabled:        func() bool { return os.Getenv(configdrift.EnvSyncFeatureFlag) != "false" },
		Cadence:        syncSettings.Cadence,
		Workers:        envInt("CONFIG_SYNC_WORKERS", configdrift.DefaultSyncWorkers),
		PullsPerMinute: envInt("CONFIG_SYNC_MAX_PULLS_PER_MIN", configdrift.DefaultSyncPullsPerMinute),
	})
	if err != nil {
		return err
	}
	s.configDrift, s.configBackup = drift, mgr
	s.configSync, s.configSyncSettingsAPI = syncer, syncSettingsAPI
	s.configAPI = configstore.NewAPI(mgr, drift.StatusFor).WithSync(syncer)
	return nil
}

// configSyncSettingsAuthz resolves the sync-cadence caller. Reading is
// infrastructure:read (a number a device page may show). WRITING is the
// platform owner only: the cadence is platform-GLOBAL plumbing — how often
// Correlix logs in to every tenant's devices — so a tenant admin holding full
// administration:admin must not set it (§3a rule 3; isPlatformOwner is the
// identity check requirePlatformAdmin uses).
func (s *server) configSyncSettingsAuthz(w http.ResponseWriter, r *http.Request) (configdrift.SettingsPrincipal, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return configdrift.SettingsPrincipal{}, false
	}
	return configdrift.SettingsPrincipal{Subject: claims.Sub, CanWrite: isPlatformOwner(claims)}, true
}

// configSyncVerdictTransition is the sync verdict's transition hook: the audit
// record, then the security notifier (N1: drifted opens "drifted from golden",
// in_sync / no_baseline resolves it; daily digest by policy).
func (s *server) configSyncVerdictTransition(tenant, deviceID, action string, detail map[string]any) {
	s.configSyncVerdictAudit(tenant, deviceID, action, detail)
	if s.secNotify == nil || detail == nil {
		return
	}
	from, to := fmt.Sprint(detail["from"]), fmt.Sprint(detail["to"])
	if err := s.secNotify.DriftTransition(context.Background(), tenant, deviceID, from, to, time.Now().UTC()); err != nil {
		logWarn("security.notify", "a sync drift transition could not be recorded for notification", map[string]any{
			"tenant": tenant, "device": deviceID, "error": err.Error()})
	}
}

// configSyncVerdictAudit records a sync verdict TRANSITION (owner decision
// 2026-12-02 (4)). There is no request behind a scheduled check, so the actor is
// the worker identity; an unchanged check is never audited (metrics only).
func (s *server) configSyncVerdictAudit(tenant, deviceID, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	detail["device"] = deviceID
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: "system:config-sync", Tenant: tenant,
		Method: "WORKER", Path: "/api/devices/" + deviceID + "/config/sync",
		Status: http.StatusOK, Decision: "allow", Detail: detail,
	})
}

// configNewVersion fans a stored NEW configuration version out: every
// configVersionHooks subscriber is told (metadata only — no configuration text
// crosses this seam), then the change ledger records it (its error is the
// observer's result, counted by the manager).
func (s *server) configNewVersion(ctx context.Context, ev configstore.NewVersionEvent) error {
	for _, h := range s.configVersionHooks {
		h(ev.Tenant, ev.Device.ID)
	}
	return s.configChangeToLedger(ctx, ev)
}

// configChangeToLedger adapts a stored NEW configuration version onto the change
// ledger's config_capture producer (Iris N-D2): the device's site from the
// operator's device→site binding (else the discovery-stamped site label — the
// geomap's order), the trigger split into kind and principal. Thin wiring; the
// change itself is built and written by internal/changeledger.
func (s *server) configChangeToLedger(ctx context.Context, ev configstore.NewVersionEvent) error {
	if s.changeLedger == nil {
		return errors.New("the change-ledger producer is not running")
	}
	site := ""
	if b, ok := s.deviceSites.Get(ev.Tenant, false, ev.Device.ID); ok {
		site = b.Site
	} else if s.discovery != nil {
		if d, found := s.discovery.Get(ev.Device.ID); found && deviceTenant(d) == configstore.NormTenant(ev.Tenant) {
			site = d.Labels["site"]
		}
	}
	kind, subject := configstore.SplitTrigger(ev.Version.Trigger)
	return s.changeLedger.RecordConfigCapture(ctx, changeledger.ConfigCapture{
		Tenant: ev.Tenant, DeviceID: ev.Device.ID, DeviceName: ev.Device.Name, Site: site,
		SHA: ev.Version.SHA, PreviousSHA: ev.PreviousSHA, HasPrevious: ev.HasPrevious,
		CapturedAt: ev.Version.CapturedAt, TriggerKind: kind, TriggerSubject: subject,
		Drift: ev.Version.Drift, Added: ev.Version.Added, Removed: ev.Version.Removed,
	})
}

// readChangeSignals is the change-ledger bridge's SignalReader over ClickHouse
// (Iris N-D2). The worker spans every tenant, as the ticketing sweeper does; each
// row keeps its own adjudicated tenant (internal/changesignals).
func (s *server) readChangeSignals(ctx context.Context, p changeledger.SignalPage) ([]changeledger.SignalChange, error) {
	sql, err := changesignals.SQL(p)
	if err != nil {
		return nil, err
	}
	rows, err := s.chRowsScope(ctx, "__all__", sql, "worker:change-ledger-signals")
	if err != nil {
		return nil, err
	}
	warn := func(m string, f map[string]any) { logWarn("change.ledger", m, f) }
	out := make([]changeledger.SignalChange, 0, len(rows))
	for _, row := range rows {
		in, err := changesignals.FromRow(row, warn)
		if err != nil {
			return nil, err
		}
		out = append(out, s.withDeviceSite(in))
	}
	return out, nil
}

// withDeviceSite prefers the operator's device→site binding over the site the
// signal carries (owner, 2026-10-18: a manual site wins). The binding is read in
// the signal's own tenant.
func (s *server) withDeviceSite(in changeledger.SignalChange) changeledger.SignalChange {
	if in.Source == changeledger.SignalSourceCloud || s.deviceSites == nil {
		return in
	}
	if b, ok := s.deviceSites.Get(owner.Of(in.Tenant), false, in.Entity); ok && b.Site != "" {
		in.Site = b.Site
	}
	return in
}

// buildChangeLedgerBridge wires the bridge over the running producer.
func (s *server) buildChangeLedgerBridge() (*changeledger.Bridge, error) {
	if s.changeLedger == nil {
		return nil, errors.New("the change-ledger producer is not running")
	}
	d := changeledger.BridgeDeps{
		Producer: s.changeLedger,
		Read:     s.readChangeSignals,
		LogWarn:  func(m string, f map[string]any) { logWarn("change.ledger", m, f) },
	}
	d.OnDeviceChange = s.configChangeHint()
	return changeledger.NewBridge(d)
}

// configChangeHint is the bridge's OnDeviceChange (Sync PR 2): a device that
// reports a configuration change gets an early sync check. The scheduler
// canonicalises the row's entity to one of the row's OWN tenant's devices and
// debounces per device (configdrift/hints.go). The scheduler is captured once,
// here, so the bridge goroutine never reads s.configSync. nil while sync is not
// built (config backup off).
func (s *server) configChangeHint() func(tenant, entity, source string, at time.Time) {
	sy := s.configSync
	if sy == nil {
		return nil
	}
	return func(tenant, entity, source string, at time.Time) {
		sy.HintChange(tenant, entity, source, at)
	}
}

// configHardeningSource is the seam internal/seclane's Deps.ConfigSource takes.
// nil while config backup is off, which keeps the hardening lane's honest
// "control not assessed (fail-closed)" verdicts.
//
// CALL-ORDER CONTRACT (the lab defect of 2026-09-03): this resolves s.configDrift
// EAGERLY and its result is captured once, in seclane.Deps. It therefore returns
// nil for any caller that runs before buildConfigBackup has assigned that field —
// which is exactly what happened when newServer constructed the security lane
// above the CONFIG-BACKUP block: every §5e rule reported the config unavailable
// while two lab spines had a sealed running-config on file. The nil answer stays
// EAGER on purpose (a lazily-resolving source would be an unsynchronized read of
// s.configDrift from the lane's goroutine, i.e. a data race); the ordering is
// asserted in newServer instead, and the SECURITY-LANE block carries the note.
func (s *server) configHardeningSource() hardening.ConfigSource {
	if s.configDrift == nil {
		return nil
	}
	return s.configDrift.HardeningSource(s.configDeviceOwner)
}

// CONFIG-BACKUP-END

// PACKET-CAPTURE-BEGIN

// pcapStore selects the capture register: normalized PG rows under
// STORE_BACKEND=postgres (migration 0039, tenant_iso FORCE-RLS), else the file
// register. Same selector shape as configVersionStore.
func (s *server) pcapStore() pcap.Store {
	if ps, ok := platformdb.ActivePG(); ok {
		return pcap.NewPGStore(ps.DB())
	}
	return pcap.NewFileStore(envOr(pcap.EnvMetaFile, "/data/pcap_captures.json"))
}

// pcapSealer adapts the secret-custody vault to pcap.Sealer. The marker is the
// vault's own version prefix, so the blob store can prove a value is sealed
// before it ever reaches the disk — the property that matters most here,
// because the value is customer payload.
type pcapSealer struct{ v *vault.Vault }

func (c pcapSealer) Seal(tenant, fieldID, plaintext string) (string, error) {
	return c.v.Encrypt(tenant, fieldID, plaintext)
}
func (c pcapSealer) Open(tenant, fieldID, sealed string) (string, error) {
	return c.v.Decrypt(tenant, fieldID, sealed)
}
func (c pcapSealer) Active() bool   { return c.v.Sealed() }
func (c pcapSealer) Marker() string { return vault.VersionPrefix }

// pcapLookupDevice resolves ONE device id for the HTTP path. The inventory row's
// tenant is the §3a rule 2 authority; this path reads no tenant from a request.
func (s *server) pcapLookupDevice(deviceID string) (pcap.Device, bool) {
	if s.discovery == nil {
		return pcap.Device{}, false
	}
	d, ok := s.discovery.Get(deviceID)
	if !ok {
		return pcap.Device{}, false
	}
	return pcap.Device{
		ID: d.ID, Name: d.Name, Address: d.Address,
		Vendor: d.Vendor, OS: d.OS, Model: d.Model, TenantID: deviceTenant(d),
	}, true
}

// pcapAuthz maps the module's gates onto the RBAC model. Packet capture is
// per-tenant DATA, so it is requirePerm + a tenant filter, NOT a platform gate.
// The gate SPLIT is the deliberate part: listing captures is infrastructure:read,
// but STARTING one, DOWNLOADING one (a reveal of customer payload) and DELETING
// one are infrastructure:write — a PCAP download must never be a read-level act.
//
// It also resolves the OPERATOR-VISIBILITY restriction (Tenant.OperatorRestricted)
// and hands it to the module on the Principal. A capture is telemetry in exactly
// the sense that compliance switch means, and more so: it is the customer's own
// data plane. It is resolved with the SAME primitive the logs path uses
// (operatorTelemetryRestriction, the tenant_id form) rather than a second
// implementation, because the device row already carries the owning tenant id —
// no device-keyed translation is needed here.
//
// It is resolved for BOTH gates, unlike the read-only lanes: on this subtree the
// DOWNLOAD — the route that streams the packets themselves — sits behind the
// WRITE gate, so a read-gate-only resolution would leave the rawest route open.
// Start and delete are covered by the same answer: a restricted tenant simply
// has no devices here, so the operator can neither read its captures nor take a
// fresh one off its interfaces.
func (s *server) pcapAuthz(w http.ResponseWriter, r *http.Request, gate pcap.Gate) (pcap.Principal, bool) {
	level := LevelRead
	if gate == pcap.GateWrite {
		level = LevelWrite
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", level)
	if !ok {
		return pcap.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return pcap.Principal{
		Tenant:         tenant,
		Cross:          cross,
		Subject:        claims.Sub,
		Deny:           deny,
		ExcludeTenants: exclude,
	}, true
}

// pcapAudit is the securityAudit shape for capture actions. The module itself
// passes detail["sensitive"]=true on every start, fetch and download: a capture
// contains real payload, and a reveal of it is never anonymous.
func (s *server) pcapAudit(r *http.Request, tenant, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	claims, _ := userFrom(r.Context())
	_, cross := principalTenant(claims)
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	s.audit.Record(AuditEvent{
		Actor: claims.Sub, Tenant: tenant, Cross: cross,
		Method: r.Method, Path: r.URL.Path, Status: http.StatusOK, Decision: "allow",
		Remote: auditClientIP(r), Detail: detail,
	})
}

// pcapRuntimeAudit records the moment packet payload left a device — the
// capture runtime has no request behind it, so the actor is the worker identity
// and the capture row carries the operator who asked for it.
func (s *server) pcapRuntimeAudit(tenant, deviceID, action string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["action"] = action
	detail["device"] = deviceID
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: "system:packet-capture", Tenant: tenant,
		Method: "WORKER", Path: "/api/devices/" + deviceID + "/pcap",
		Status: http.StatusOK, Decision: "allow", Detail: detail,
	})
}

// pcapGateway binds capture to the SAME SSH client and the SAME host-key TOFU
// custody the operator terminal and config capture use: HostKeyCheck IS
// device_ssh.go's pinned fingerprint store, so a device whose key changed is
// refused identically on all three paths. Credentials are a least-privilege
// account whose password/key are sealed at rest like every other reversible
// secret (§8).
func (s *server) pcapGateway() *pcap.SSHGateway {
	return &pcap.SSHGateway{
		// The DEVICE LOGIN set in the product (owner tenant → platform
		// default), then the PCAP_SSH_* support break-glass. A customer never
		// sets a login in .env (owner rule 2026-12-07).
		Credentials: func(_ context.Context, dev pcap.Device) (pcap.Credential, error) {
			cred, err := s.deviceLogin(dev.TenantID, s.pcapBreakGlassLogin)
			if err != nil {
				if errors.Is(err, configstore.ErrNoCredential) {
					return pcap.Credential{}, errors.New(configstore.NoDeviceLoginMessage)
				}
				return pcap.Credential{}, err
			}
			return pcap.Credential{Username: cred.Username, Password: cred.Password,
				PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase}, nil
		},
		HostKeyCheck: s.sshHosts.check,
		DialTimeout:  sshDialTimeout(),
		Port:         envInt(pcap.EnvSSHPort, 22),
		OnHostKey: func(dev pcap.Device, fp string, first bool) {
			if first {
				logInfo("pcap", "device host key pinned on first capture", map[string]any{
					"device": dev.ID, "fingerprint": fp})
			}
		},
	}
}

// pcapBreakGlassLogin is the PCAP_SSH_* support break-glass (product
// troubleshooting / TAC only; owner rule 2026-12-07). ok=false when unset.
func (s *server) pcapBreakGlassLogin() (configstore.Credential, bool, error) {
	user := os.Getenv(pcap.EnvSSHUser)
	pw, err := s.vault.Decrypt("", "pcap.capture.password", os.Getenv(pcap.EnvSSHPassword))
	if err != nil {
		return configstore.Credential{}, false, err
	}
	key, err := s.vault.Decrypt("", "pcap.capture.key", os.Getenv(pcap.EnvSSHKey))
	if err != nil {
		return configstore.Credential{}, false, err
	}
	if user == "" || (pw == "" && key == "") {
		return configstore.Credential{}, false, nil
	}
	return configstore.Credential{Username: user, Password: pw, PrivateKey: key}, true, nil
}

// buildPacketCapture CONSTRUCTS the capture manager and its HTTP surface. There
// is no worker to start AT ALL: a capture is always an explicit, audited
// operator action, never a scheduled sweep — the design's "capturing customer
// traffic is high-privilege" rule made structural. Each capture's own bounded
// goroutine is spawned by the manager for the life of that one capture and is
// bounded by the request's duration cap, so there is nothing here for the
// shutdown drain or cancelOnlyWorkers() to name.
func (s *server) buildPacketCapture() error {
	sealer := pcapSealer{v: s.vault}
	blobs, err := pcap.NewFileBlobStore(envOr(pcap.EnvDir, "/data/packet-captures"), sealer.Marker())
	if err != nil {
		return err
	}
	mgr, err := pcap.New(pcap.Deps{
		Now:          func() time.Time { return time.Now().UTC() },
		LookupDevice: s.pcapLookupDevice,
		Gateway:      s.pcapGateway(),
		// The per-vendor capture commands live in the Vendor Profile registry
		// (capture.pcap_start_cmd / pcap_stop_cmd / pcap_cleanup_cmd /
		// pcap_remote_path / pcap_supports_filter), so onboarding a platform is
		// "author a profile", not "edit an engine". This is the swap point the
		// CommandTable seam exists for.
		Commands:     pcap.NewProfileCommandTable(),
		Sealer:       sealer,
		Blobs:        blobs,
		Store:        s.pcapStore(),
		Metrics:      pcap.NewMetrics(),
		Authz:        s.pcapAuthz,
		Audit:        s.pcapAudit,
		AuditRuntime: s.pcapRuntimeAudit,
		WriteJSON:    writeJSON,
		WriteError:   writeError,
		LogWarn:      func(m string, f map[string]any) { logWarn("pcap", m, f) },
		LogError:     func(m string, f map[string]any) { logError("pcap", m, f) },
		Scrub:        scrubLogValue,
		Keep:         envInt(pcap.EnvKeep, pcap.DefaultKeep),
	})
	if err != nil {
		return err
	}
	s.packetCapture = mgr
	s.pcapAPI = pcap.NewAPI(mgr)
	return nil
}

// PACKET-CAPTURE-END

// SECURITY-NOTIFY-BEGIN — the security notifier (N1, owner policy 2026-12-03,
// internal/secnotify): the ONE place security observations become
// administrator notifications. The policy (severity × delivery per observation
// type, dedup, maintenance holds, quiet hours, the hourly cap, the daily
// digest) lives in the package; this block only wires state, destinations and
// routes.

// buildSecNotify wires the notifier: the PG episode store under the Postgres
// backend (migration 0085, tenant_iso FORCE RLS), else the in-process store (an
// open episode may notify once more after a restart); the tenants' own lanes;
// the maintenance windows; the username redactor. A construction failure is
// loud and leaves security notifications off — never a half-wired notifier.
func (s *server) buildSecNotify() {
	s.buildAlertContacts()
	var store secnotify.Store = secnotify.NewMemStore()
	if ps, ok := platformdb.ActivePG(); ok {
		store = secnotify.NewPGStore(ps.DB())
	}
	n, err := secnotify.New(secnotify.Deps{
		Store:      store,
		Delivery:   newSecNotifyDelivery(s, nil, nil),
		Tenants:    s.configBackupTenants, // customer tenants: never global, never suspended
		Covered:    s.maintenanceCoveredAt,
		Redact:     ai.RedactUsernames,
		DeviceName: s.secNotifyDeviceName,
		Log: func(level, msg string, f map[string]any) {
			applog.Log(level, "security.notify", msg, f)
		},
	})
	if err != nil {
		logError("security.notify", "the security notifier could not be built — NO security notifications will be sent", errf(err))
		return
	}
	api, err := secnotify.NewAPI(secnotify.APIDeps{
		Notifier: n, Authz: s.secNotifyAuthz, WriteJSON: writeJSON, WriteError: writeError,
		ConfiguredLanes: s.securityConfiguredLanes,
		ActorName:       s.secNotifyActorName,
	})
	if err != nil {
		logError("security.notify", "the security notification API could not be built — its routes will answer 404", errf(err))
	}
	s.secNotify, s.secNotifyAPI = n, api
}

// secNotifyDeviceName names a device for a message — only when the device is
// the tenant's own (a foreign id names nothing).
func (s *server) secNotifyDeviceName(tenant, deviceID string) string {
	if s.discovery == nil {
		return ""
	}
	d, ok := s.discovery.Get(deviceID)
	if !ok || deviceTenant(d) != normTenant(tenant) {
		return ""
	}
	return d.Name
}

// secNotifyAuthz maps the API's gates: reading is infrastructure:read (the
// security findings' gate), acknowledging is infrastructure:write. The
// operator-visibility restriction is resolved with the same primitive the
// findings use, for every gate.
func (s *server) secNotifyAuthz(w http.ResponseWriter, r *http.Request, write bool) (secnotify.Principal, bool) {
	level := LevelRead
	if write {
		level = LevelWrite
	}
	claims, ok := s.requirePerm(w, r, "infrastructure", level)
	if !ok {
		return secnotify.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return secnotify.Principal{Tenant: tenant, Cross: cross, Subject: claims.Sub, Deny: deny, ExcludeTenants: exclude,
		CanSeeUsernames: s.canSeeUsernames(claims)}, true
}

// secNotifyActorName names an acknowledger for a caller allowed to see
// usernames (the API applies that gate first) — only a person inside the
// caller's own scope (the platform owner's cross view sees every tenant's).
// Anyone else, or a removed account, answers "" and reads as "a user"; a raw
// principal id is never returned. Same rule as the Security Overview.
func (s *server) secNotifyActorName(r *http.Request, id string) string {
	if s.users == nil {
		return ""
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		return ""
	}
	u, found := s.users.Get(id)
	if !found {
		return ""
	}
	tenant, cross := principalTenant(claims)
	if !sameTenant(u.TenantID, tenant, cross) {
		return ""
	}
	if n := strings.TrimSpace(u.DisplayName); n != "" {
		return n
	}
	if u.Username != "" && u.Username != u.ID {
		return u.Username // a federated account's username is its opaque id: never shown
	}
	return ""
}

// The route entry points resolve s.secNotifyAPI at request time; the module's
// handlers nil-check their receiver, so an unbuilt API answers 404.
func (s *server) handleSecNotifyPolicy(w http.ResponseWriter, r *http.Request) {
	s.secNotifyAPI.HandlePolicy(w, r)
}

func (s *server) handleSecNotifyEpisodes(w http.ResponseWriter, r *http.Request) {
	s.secNotifyAPI.HandleEpisodes(w, r)
}

func (s *server) handleSecNotifyEpisode(w http.ResponseWriter, r *http.Request) {
	s.secNotifyAPI.HandleEpisode(w, r)
}

// secNotifyDelivery hands the notifier's messages to the OWNING tenant's lanes
// through notify.TenantWatchRouter (tenant-stamped, one message per episode,
// the dispatcher's bounded/retrying pool), one router per route of
// secnotify.Routes() (A5, owner 2026-12-03): critical → every configured lane
// (Slack, Teams, PagerDuty, email and SMS contacts); warning → chat + email;
// the digest and flapping notes → chat + email. The webhook lanes come from
// that tenant's own incident-policy config, the contacts from its own contact
// list; the platform realm never resolves.
type secNotifyDelivery struct {
	routers map[string]*notify.TenantWatchRouter
}

// build is the final sender per webhook lane; nil is the real Slack / Teams /
// PagerDuty senders. buildContact is the sender per email / SMS recipient; nil
// is the real one over the platform's providers (s.tenantContacts). Tests
// inject probes for both so nothing leaves the process.
func newSecNotifyDelivery(s *server, build func(notify.TenantLane) notify.Channel, buildContact func(string, notify.TenantLane) notify.Channel) secNotifyDelivery {
	if buildContact == nil {
		buildContact = s.buildTenantContactSender
	}
	log := func(level, msg string, f map[string]any) { applog.Log(level, "security.notify", msg, f) }
	d := secNotifyDelivery{routers: map[string]*notify.TenantWatchRouter{}}
	for _, r := range secnotify.Routes() {
		route := r.Key
		d.routers[route] = notify.NewTenantWatchRouter(s.notifier, notify.TenantWatchDeps{
			Lanes:        func(t string) []notify.TenantLane { return s.securityNotifyLanes(t, route) },
			Build:        build,
			BuildContact: buildContact,
			Log:          log,
		})
	}
	return d
}

func (d secNotifyDelivery) router(m secnotify.Message) *notify.TenantWatchRouter {
	return d.routers[secnotify.RouteFor(m)]
}

func (d secNotifyDelivery) Fire(tenant string, m secnotify.Message) {
	d.router(m).Fire(tenant, secNotifyAlert(m))
}

func (d secNotifyDelivery) Update(tenant string, m secnotify.Message) {
	d.router(m).Update(tenant, secNotifyAlert(m))
}

func (d secNotifyDelivery) Resolve(tenant string, m secnotify.Message) {
	d.router(m).Resolve(tenant, secNotifyAlert(m))
}

func (d secNotifyDelivery) Notice(tenant string, m secnotify.Message) int {
	return d.router(m).Notice(tenant, secNotifyAlert(m))
}

// secNotifyAlert renders a message for the lanes: Slack prints severity, rule
// and summary, so the summary carries the first lines too; email and SMS read
// the title label for their subject / text.
func secNotifyAlert(m secnotify.Message) models.Alert {
	rule := "security." + m.Kind
	if m.Type != "" {
		rule = "security." + m.Type
	}
	summary := m.Summary
	if len(m.Lines) > 0 {
		head := m.Lines
		if len(head) > 5 {
			head = head[:5]
		}
		summary += " — " + strings.Join(head, "; ")
	}
	if len(summary) > 1000 {
		summary = strings.ToValidUTF8(summary[:1000], "") + "…"
	}
	title := m.Title
	if title == "" {
		title = m.Summary
	}
	return models.Alert{
		ID: m.ID, Rule: rule, Severity: m.Severity, DeviceID: m.DeviceID, Summary: summary,
		Description: strings.Join(m.Lines, "\n"),
		Labels:      map[string]string{"source": "correlix-security", "kind": m.Kind, "title": title},
		FiredAt:     m.At,
	}
}

// securityNotifyLanes is ONE tenant's lanes for one route: every ENABLED
// webhook lane with a secret, PagerDuty only on a paging route, and the
// tenant's ENABLED email / SMS contacts on routes that carry them (while the
// platform has a provider for them). Unlike watch alerts there is no per-lane
// opt-out yet — a tenant silences planned work with a maintenance window
// (owner 2026-12-03).
func (s *server) securityNotifyLanes(tenant, route string) []notify.TenantLane {
	if owner.IsPlatform(tenant) {
		return nil
	}
	var out []notify.TenantLane
	if s.itsmCfg != nil {
		if cfg, ok := s.itsmCfg.ConfigFor(tenant); ok {
			out = securityNotifyLanesFrom(cfg, route)
		}
	}
	emails, phones := s.alertContactRecipients(tenant)
	if len(emails) > 0 && secnotify.RouteHas(route, secnotify.LaneEmail) && s.tenantContacts.EmailAvailable() {
		out = append(out, notify.TenantLane{System: notify.TenantLaneEmail, Targets: emails})
	}
	if len(phones) > 0 && secnotify.RouteHas(route, secnotify.LaneSMS) && s.tenantContacts.SMSProvider() != "" {
		out = append(out, notify.TenantLane{System: notify.TenantLaneSMS, Targets: phones})
	}
	return out
}

func securityNotifyLanesFrom(cfg itsmConfig, route string) []notify.TenantLane {
	out := make([]notify.TenantLane, 0, 3)
	chat := secnotify.RouteHas(route, secnotify.LaneChat)
	if chat && cfg.Slack.Enabled && cfg.Slack.WebhookURL != "" {
		out = append(out, notify.TenantLane{System: notify.TenantLaneSlack, Secret: cfg.Slack.WebhookURL})
	}
	if chat && cfg.Teams.Enabled && cfg.Teams.WebhookURL != "" {
		out = append(out, notify.TenantLane{System: notify.TenantLaneTeams, Secret: cfg.Teams.WebhookURL})
	}
	if secnotify.RouteHas(route, secnotify.LanePaging) && cfg.PagerDuty.Enabled && cfg.PagerDuty.RoutingKey != "" {
		out = append(out, notify.TenantLane{System: notify.TenantLanePagerDuty, Secret: cfg.PagerDuty.RoutingKey})
	}
	return out
}

// securityConfiguredLanes names the lane classes ONE tenant has set up, for the
// policy view (no secrets, no addresses: class names only).
func (s *server) securityConfiguredLanes(tenant string) []string {
	have := map[string]bool{}
	for _, l := range s.securityNotifyLanes(tenant, secnotify.RouteCritical) {
		switch l.System {
		case notify.TenantLaneSlack, notify.TenantLaneTeams:
			have[secnotify.LaneChat] = true
		case notify.TenantLanePagerDuty:
			have[secnotify.LanePaging] = true
		case notify.TenantLaneEmail:
			have[secnotify.LaneEmail] = true
		case notify.TenantLaneSMS:
			have[secnotify.LaneSMS] = true
		}
	}
	out := []string{}
	for _, l := range []string{secnotify.LaneChat, secnotify.LanePaging, secnotify.LaneEmail, secnotify.LaneSMS} {
		if have[l] {
			out = append(out, l)
		}
	}
	return out
}

// SECURITY-NOTIFY-END

// ALERT-CONTACTS-BEGIN — a tenant's own email / SMS notification contacts (A5,
// owner policy 2026-12-03; internal/alertcontacts). The tenant chooses the
// recipients; the platform owner's SMTP relay / Twilio account / SNS
// credential (Platform → Notifications, sealed) carries them. Tenant data:
// requirePerm administration + the token tenant; PG tenant_iso FORCE RLS
// (migration 0087), else the platform kv keyed by tenant.

// buildAlertContacts wires the store, the senders and the API. A construction
// failure is loud and leaves contacts off (the security notifier still reaches
// the webhook lanes).
func (s *server) buildAlertContacts() {
	s.tenantContacts = notify.NewTenantContactSenders(notify.TenantContactProviders{
		SMTP:    func() (notify.SMTPConfig, bool) { return s.notifyCfg.smtpProvider() },
		Twilio:  func() (notify.TwilioConfig, bool) { return s.notifyCfg.twilioProvider() },
		SNS:     func() (notify.SNSConfig, string, string, bool) { return s.notifyCfg.snsProvider() },
		BaseURL: envOr("RCA_BASE_URL", ""),
	})
	var store alertcontacts.Store
	if ps, ok := platformdb.ActivePG(); ok {
		store = alertcontacts.NewPGStore(ps.DB())
	} else {
		kv, err := alertcontacts.NewKVStore(alertcontacts.KV{Load: platformdb.Load, Save: platformdb.Save,
			Key: envOr("ALERT_CONTACTS_FILE", "/data/alert_contacts.json")})
		if err != nil {
			logError("notify.contacts", "the notification contacts store could not be built — email and SMS contacts are OFF", errf(err))
			return
		}
		store = kv
	}
	api, err := alertcontacts.NewAPI(alertcontacts.APIDeps{
		Store: store, Authz: s.alertContactsAuthz,
		Providers: func() alertcontacts.Providers {
			return alertcontacts.Providers{Email: s.tenantContacts.EmailAvailable(), SMS: s.tenantContacts.SMSProvider()}
		},
		Routing: secnotify.Routes(),
		Test:    s.sendAlertContactTest,
		Audit: func(r *http.Request, action string, detail map[string]any) {
			tenant, _ := detail["tenant"].(string)
			s.configAudit(r, tenant, action, detail)
		},
		LogError:   func(msg string, f map[string]any) { logWarn("notify.contacts", msg, f) },
		WriteJSON:  writeJSON,
		WriteError: writeError,
	})
	if err != nil {
		logError("notify.contacts", "the notification contacts API could not be built — its routes will answer 404", errf(err))
	}
	s.alertContacts, s.alertContactsAPI = store, api
}

// alertContactsAuthz: contacts are per-tenant DATA — requirePerm on
// administration (the same gate as the tenant's incident-policy lanes) and the
// caller's token tenant.
func (s *server) alertContactsAuthz(w http.ResponseWriter, r *http.Request, write bool) (alertcontacts.Principal, bool) {
	level := LevelRead
	if write {
		level = LevelWrite
	}
	claims, ok := s.requirePerm(w, r, "administration", level)
	if !ok {
		return alertcontacts.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	return alertcontacts.Principal{Tenant: tenant, Cross: cross, Subject: claims.Sub}, true
}

func (s *server) handleAlertContacts(w http.ResponseWriter, r *http.Request) {
	s.alertContactsAPI.HandleCollection(w, r)
}

func (s *server) handleAlertContact(w http.ResponseWriter, r *http.Request) {
	s.alertContactsAPI.HandleItem(w, r)
}

// alertContactRecipients is ONE tenant's enabled email addresses and phone
// numbers. A store failure is logged (without addresses) and reads as none:
// the webhook lanes still carry the message.
func (s *server) alertContactRecipients(tenant string) (emails, phones []string) {
	if s.alertContacts == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	emails, phones, err := alertcontacts.Recipients(ctx, s.alertContacts, tenant)
	if err != nil {
		logWarn("notify.contacts", "a workspace's notification contacts could not be read — this message reaches its chat and paging lanes only",
			map[string]any{"tenant": tenant, "error": err.Error()})
		return nil, nil
	}
	return emails, phones
}

// buildTenantContactSender is the router's contact-lane builder.
func (s *server) buildTenantContactSender(tenant string, l notify.TenantLane) notify.Channel {
	if s.tenantContacts == nil {
		return nil
	}
	return s.tenantContacts.Build(tenant, l)
}

// sendAlertContactTest sends one test message to one contact, synchronously,
// so the caller sees the outcome.
func (s *server) sendAlertContactTest(_ context.Context, tenant string, c alertcontacts.Contact) error {
	system := notify.TenantLaneEmail
	if c.Kind == alertcontacts.KindSMS {
		system = notify.TenantLaneSMS
	}
	switch {
	case system == notify.TenantLaneEmail && !s.tenantContacts.EmailAvailable():
		return alertcontacts.Unavailable("this platform has no email relay configured — ask your platform administrator to set one up under Platform → Notifications")
	case system == notify.TenantLaneSMS && s.tenantContacts.SMSProvider() == "":
		return alertcontacts.Unavailable("this platform has no SMS provider configured — ask your platform administrator to set up Twilio or Amazon SNS under Platform → Notifications")
	}
	ch := s.buildTenantContactSender(tenant, notify.TenantLane{System: system, Targets: []string{c.Address}})
	if ch == nil {
		return alertcontacts.Unavailable("this contact cannot be sent to right now")
	}
	return ch.Send(models.Alert{
		ID: "contact-test-" + c.ID, Rule: "notify.contact_test", Severity: "test",
		Summary:     "Test message from Correlix: this contact will receive your workspace's notifications.",
		Description: "Critical security alerts reach every contact; warnings and the daily digest reach email contacts only.",
		Labels:      map[string]string{"title": "This contact receives your workspace's alerts"},
		FiredAt:     time.Now().UTC(),
	})
}

// ALERT-CONTACTS-END

// SECURITY-LANE-BEGIN
// ─── VENDOR ADVISORY SYNC + MATCH REGISTER (internal/advisory/{advsync,advmatch}) ─
//
// The sync pulls each vendor's public PSIRT feed (vendor profiles'
// advisory_sources) plus CVE records and CISA KEV into the local corpus under
// the api's data volume (ADVISORY_CORPUS_DIR, default /data/advisory); the
// evaluator matches every inventory device against it (and against the
// legacy operator CSV when present) and keeps the per-tenant register
// (migration 0084). The corpus is platform-global public data; the register
// is tenant data. Construction failure disables the FEATURE, never the
// process, and is logged.

// advisoryDevices is the evaluator's inventory: every device of every tenant,
// each with its OWN tenant (the register is written under the device's
// tenant, never a caller's) and its version from the single OS resolver —
// plus every controller's own control-plane nodes (advisoryControllerNodes).
func (s *server) advisoryDevices() []advmatch.Device {
	var all []models.Device
	if s.discovery != nil {
		all = s.discovery.Devices()
	}
	nodes := s.advisoryControllerNodes(context.Background(), func(string) bool { return true })
	out := make([]advmatch.Device, 0, len(all)+len(nodes))
	for _, d := range all {
		out = append(out, advisoryDevice(d))
	}
	for _, n := range nodes {
		out = append(out, advisoryControllerDevice(n))
	}
	return out
}

// advisoryControllerNodes is the controllers' own nodes (Catalyst SD-WAN
// Manager / Controller / Validator) as advisory subjects. They are not
// inventory — not devices of the managed network, never licensed or polled —
// but they run vendor software that vendor advisories name, and 2026's
// exploited SD-WAN controller CVEs are exactly about them. Each integration's
// nodes are read under that integration's owner (nms.ControllerNodes, §3a);
// admit narrows the owners read to those a caller may see. A read failure is
// logged and yields no nodes: the evaluator leaves the rows of a device it is
// not handed exactly as they are, and the page omits them for that request.
func (s *server) advisoryControllerNodes(ctx context.Context, admit func(owner string) bool) []nms.ControllerNode {
	if s.nms == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nodes, err := nms.ControllerNodes(ctx, s.nms.Store(), admit)
	if err != nil {
		logWarn("advisory.match", "controller nodes could not be read; they are not assessed this pass", errf(err))
		return nil
	}
	return nodes
}

// advisoryControllerDevice is one controller node as the evaluator sees it:
// the role's vendor product name (nms.ControllerNodeProduct, keyed onto the
// advisory corpus's platform by corpus.ProductKey) and the version the
// controller reports for it. An unreported version stays "" — unassessed,
// never "not affected".
func advisoryControllerDevice(n nms.ControllerNode) advmatch.Device {
	d := n.Device
	return advmatch.Device{ID: d.ID, Name: d.Name, TenantID: deviceTenant(d), Vendor: d.Vendor,
		Product: n.Product, Version: controllerReportedVersion(d)}
}

func advisoryDevice(d models.Device) advmatch.Device {
	osi := collectors.ResolveDeviceOS(d.Vendor, d.OS, d.OSVersion)
	return advmatch.Device{ID: d.ID, Name: d.Name, TenantID: deviceTenant(d), Vendor: d.Vendor,
		Product: osi.Product, Version: osi.Version}
}

// advisoryRowForNotify translates a register row for the security notifier
// (A5). The tenant is the ROW's own, stamped by the evaluator from the
// device's tenant.
func advisoryRowForNotify(m advmatch.Match) secnotify.AdvisoryRow {
	return secnotify.AdvisoryRow{Tenant: m.TenantID, DeviceID: m.DeviceID, Source: m.Source, AdvisoryID: m.AdvisoryID,
		Title: m.Title, URL: m.URL, State: m.State, Critical: m.Critical, KEV: m.KEV, CVSS: m.CVSS,
		Severity: m.Severity, Version: m.MatchedVersion}
}

// advisoryNotifyObserver is the register's write hook (advmatch Deps.Observer):
// each committed change becomes the notifier's observation. A notifier error is
// logged and counted there; it never fails the register's pass.
func (s *server) advisoryNotifyObserver(ctx context.Context, tenant string, changes []advmatch.Change) {
	n := s.secNotify
	if n == nil {
		return
	}
	failed := 0
	var last error
	for _, c := range changes {
		var ch secnotify.AdvisoryChange
		if c.Before != nil {
			r := advisoryRowForNotify(*c.Before)
			ch.Before = &r
		}
		if c.After != nil {
			r := advisoryRowForNotify(*c.After)
			ch.After = &r
		}
		if err := n.AdvisoryChanged(ctx, ch); err != nil {
			failed++
			last = err
		}
	}
	if failed > 0 {
		logWarn("security.notify", "advisory changes could not all be turned into notifications — they are retried by the startup backfill on the next restart",
			map[string]any{"tenant": tenant, "failed": failed, "error": last.Error()})
	}
}

// advisoryNotifyBackfill observes the critical rows the register already holds
// once the first evaluation pass has run (rows written before A5, or while the
// api was down). Only on the Postgres backend: there the notifier's episodes
// persist, so a restart re-sends nothing; the in-process store would re-send
// every critical advisory on every restart.
func (s *server) advisoryNotifyBackfill(ctx context.Context) {
	if s.secNotify == nil || s.advMatch == nil || s.advMatchDB == nil {
		return
	}
	if _, ok := platformdb.ActivePG(); !ok {
		return
	}
	deadline := time.Now().Add(30 * time.Minute)
	for s.advMatch.Last().At.IsZero() {
		if time.Now().After(deadline) {
			logWarn("security.notify", "the advisory register never completed a pass — critical advisories already in it are not backfilled into notifications", nil)
			return
		}
		t := time.NewTimer(15 * time.Second)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
	for _, tenant := range s.configBackupTenants() {
		if ctx.Err() != nil {
			return
		}
		tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		rows, err := s.advMatchDB.TenantRows(tctx, tenant)
		if err == nil {
			conv := make([]secnotify.AdvisoryRow, 0, len(rows))
			for _, m := range rows {
				conv = append(conv, advisoryRowForNotify(m))
			}
			err = s.secNotify.AdvisoryBackfill(tctx, conv, time.Now())
		}
		cancel()
		if err != nil {
			logWarn("security.notify", "critical advisories could not be backfilled into notifications for a workspace",
				map[string]any{"tenant": tenant, "error": err.Error()})
		}
	}
}

// buildAdvisoryExposure constructs the sync, the corpus assessor, the match
// register and their APIs. Workers are started by main (startAdvisoryExposure).
func (s *server) buildAdvisoryExposure() {
	dir := envOr(advsync.EnvCorpusDir, advsync.DefaultCorpusDir)
	var cadence time.Duration
	if raw := os.Getenv(advsync.EnvCadence); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Hour {
			logWarn("advisory.sync", "ADVISORY_SYNC_CADENCE is not a duration of at least 1h; using the 4h default",
				map[string]any{"value": scrubLogValue(raw)})
		} else {
			cadence = d
		}
	}
	syncer, err := advsync.New(advsync.Options{
		Dir:      dir,
		Registry: vendorprofile.Default(),
		Enabled:  func() bool { return os.Getenv(advsync.EnvFeatureFlag) != "false" },
		Cadence:  cadence,
		Logf:     func(msg string, f map[string]any) { logWarn("advisory.sync", msg, f) },
	})
	if err != nil {
		logError("advisory.sync", "vendor advisory sync could not be constructed — advisories will not be matched", errf(err))
		return
	}
	// Vendor identity: an advisory is matched to a device only when both are
	// the same vendor family, resolved from the same profile data the sync's
	// sources are (a generic product token such as "SD-WAN" never crosses
	// vendors).
	vendorIdentity, err := advsync.NewVendorIdentity(vendorprofile.Default())
	if err != nil {
		logError("advisory.match", "advisory vendor identity could not be derived from the vendor profiles", errf(err))
		return
	}
	assessor, err := advmatch.NewCorpusAssessor(syncer.Store(), vendorIdentity)
	if err != nil {
		logError("advisory.match", "advisory corpus assessor could not be constructed", errf(err))
		return
	}
	var store advmatch.Store
	if ps, ok := platformdb.ActivePG(); ok {
		store = advmatch.NewPGStore(ps.DB())
	} else {
		fs := advmatch.NewFileStore(envOr("ADVISORY_MATCHES_FILE", "/data/advisory_matches.json"))
		if lerr := fs.LoadErr(); lerr != nil {
			logWarn("advisory.match", "advisory match register file unreadable; it is rebuilt from the corpus on the next pass",
				map[string]any{"error": lerr.Error()})
		}
		store = fs
	}
	// PSIRT A4: the feature-presence checker. Optional — nil keeps every
	// affected row "exposure not checked", exactly as before.
	var checker advmatch.ExposureChecker
	if c := s.buildAdvisoryExposureChecker(); c != nil {
		checker, s.advExposure = c, c
	}
	eval, err := advmatch.NewEvaluator(advmatch.Deps{
		Store:     store,
		Assessors: []advmatch.Assessor{assessor, advmatch.NewFeedAssessor(s.vulns)},
		Devices:   s.advisoryDevices,
		Exposure:  checker,
		Logf:      func(msg string, f map[string]any) { logWarn("advisory.match", msg, f) },
		// A5: committed register changes → the security notifier (critical
		// advisories alert on every lane; new non-critical ones reach the digest).
		Observer: s.advisoryNotifyObserver,
	})
	if err != nil {
		logError("advisory.match", "advisory match evaluator could not be constructed", errf(err))
		return
	}
	syncer.OnSync(eval.Kick)
	if s.advExposure != nil {
		// A new configuration version re-checks that device's exposures now,
		// not at the next idle pass.
		s.configVersionHooks = append(s.configVersionHooks, func(tenant, deviceID string) {
			s.advExposure.ConfigChanged(tenant, deviceID)
			eval.Kick()
		})
	}
	s.advSync, s.advCorpus, s.advMatch, s.advMatchDB = syncer, assessor, eval, store
	s.advSyncAPI = advsync.NewAPI(syncer, advsync.APIDeps{
		Authz: func(w http.ResponseWriter, r *http.Request) bool {
			_, ok := s.requirePlatformAdmin(w, r)
			return ok
		},
		Audit: func(r *http.Request, action string, detail map[string]any) {
			s.configAudit(r, "", action, detail)
		},
		WriteJSON: writeJSON, WriteError: writeError,
	})
	s.advMatchAPI = advmatch.NewAPI(advmatch.APIDeps{
		Authz:      s.advisoryAuthz,
		Devices:    s.advisoryVisibleDevices,
		Store:      store,
		Corpus:     syncer.Store(),
		Verdicts:   eval.Verdicts,
		Sync:       s.advisorySyncSummary,
		WriteJSON:  writeJSON,
		WriteError: writeError,
		LogError:   func(msg string, f map[string]any) { logWarn("advisory.match", msg, f) },
	})
}

// buildAdvisoryExposureChecker builds the A4 feature-presence checker: the
// reviewed, embedded predicate set; the tenant-scoped config-backup reader;
// and the read-only show-command runner over the backup login's SSH gateway
// (any read-only show command the rule-based validator accepts, taken only from
// curated predicate data; bounded, cached per sync cycle, audited). A
// failure is logged and leaves exposure unchecked — never "not configured".
func (s *server) buildAdvisoryExposureChecker() *exposure.Checker {
	reg := vendorprofile.Default()
	set, err := predicates.LoadShipped(predicates.LoadOptions{CommandExists: func(id string) bool {
		_, ok := reg.AdvisoryShowCommand(id)
		return ok
	}})
	if err != nil {
		logError("advisory.exposure", "curated advisory predicates could not be loaded — exposure stays unchecked", errf(err))
		return nil
	}
	runner, err := exposure.NewShowRunner(exposure.ShowDeps{
		Gateway:  exposure.ShowGatewayFuncs{FamilyFn: s.advisoryShowFamily, RunFn: s.advisoryShowRun},
		Commands: reg,
		// LIVE, read on every run: the Features switch, and config backup
		// (whose read-only login the commands use) must be on.
		Enabled: func() bool {
			return os.Getenv(exposure.EnvShowChecks) != "false" && os.Getenv("FEATURE_CONFIG_BACKUP") == "true"
		},
		Audit: s.advisoryShowAudit,
	})
	if err != nil {
		logError("advisory.exposure", "advisory show-command runner could not be constructed", errf(err))
		return nil
	}
	c, err := exposure.New(exposure.Deps{
		Predicates: set,
		Configs:    exposure.ConfigReaderFunc(s.advisoryLatestConfig),
		Dialects:   reg,
		Redact:     func(family, line string) string { return configstore.RedactLine(configstore.Vendor(family), line) },
		Shows:      runner,
		Logf:       func(msg string, f map[string]any) { logWarn("advisory.exposure", msg, f) },
	})
	if err != nil {
		logError("advisory.exposure", "advisory exposure checker could not be constructed", errf(err))
		return nil
	}
	return c
}

// advisoryLatestConfig reads a device's latest successful backup under ONE
// tenant's scope (configdrift.LatestConfig, cross=false). With config backup
// off it answers "no backup" — the row stays "not checked".
func (s *server) advisoryLatestConfig(ctx context.Context, tenant, deviceID string) (exposure.Config, bool, error) {
	if s.configDrift == nil {
		return exposure.Config{}, false, nil
	}
	v, text, ok, err := s.configDrift.LatestConfig(ctx, tenant, deviceID)
	if err != nil || !ok {
		return exposure.Config{}, false, err
	}
	return exposure.Config{Text: text, SHA: v.SHA, CapturedAt: v.CapturedAt, Family: v.Vendor}, true, nil
}

// advisoryShowDevice resolves a device for a read-only check from its OWN
// inventory row, and only within the given tenant (a device of another tenant
// is "not found", §3a).
func (s *server) advisoryShowDevice(tenant, deviceID string) (configstore.Device, error) {
	d, ok := s.configLookupDevice(deviceID)
	if !ok || configstore.NormTenant(d.TenantID) != configstore.NormTenant(tenant) {
		return configstore.Device{}, fmt.Errorf("%w: device not found", exposure.ErrShowRefused)
	}
	return d, nil
}

func (s *server) advisoryShowFamily(_ context.Context, tenant, deviceID string) (string, error) {
	d, err := s.advisoryShowDevice(tenant, deviceID)
	if err != nil {
		return "", err
	}
	fam := configstore.VendorFromPlatform(d.Platform())
	if fam == configstore.VendorUnknown {
		return "", fmt.Errorf("%w: platform not recognized", exposure.ErrShowRefused)
	}
	return string(fam), nil
}

// advisoryShowRun runs ONE validated read-only command through the SAME SSH
// gateway, host-key custody and least-privilege login config capture uses.
func (s *server) advisoryShowRun(ctx context.Context, tenant, deviceID, command string, interactive bool, maxBytes int64) (string, error) {
	d, err := s.advisoryShowDevice(tenant, deviceID)
	if err != nil {
		return "", err
	}
	gw := s.configGateway()
	if err := gw.CheckCredentials(ctx, d); err != nil {
		return "", fmt.Errorf("%w: %w", exposure.ErrShowRefused, err)
	}
	if interactive {
		return gw.RunInteractive(ctx, d, command, maxBytes)
	}
	return gw.Run(ctx, d, command, maxBytes)
}

// advisoryShowAudit records one read-only check: the command text (curated
// repository data, never device or advisory text) and its SHA-256, the shortcut
// id when there is one, device, outcome, duration — never the output.
func (s *server) advisoryShowAudit(ev exposure.ShowAuditEvent) {
	if s.audit == nil {
		return
	}
	s.audit.Record(AuditEvent{
		Time: time.Now().UTC(), Actor: "system:advisory-exposure", Tenant: ev.Tenant,
		Method: "WORKER", Path: "/api/devices/" + ev.DeviceID + "/advisory-check",
		Status: http.StatusOK, Decision: "allow",
		Detail: map[string]any{"action": "advisory.show_command", "device": ev.DeviceID, "command_id": ev.CommandID,
			"command": ev.Command, "command_sha256": ev.CommandHash,
			"outcome": ev.Outcome, "duration_ms": ev.Duration.Milliseconds()},
	})
}

// advisoryAuthz: advisory matches are per-tenant DATA — requirePerm + the
// tenant filter, NOT a platform gate — with the operator-visibility
// restriction resolved exactly as configDriftAuthz does (a match names a
// device, its software and what it is exposed to).
func (s *server) advisoryAuthz(w http.ResponseWriter, r *http.Request) (advmatch.Principal, bool) {
	claims, ok := s.requirePerm(w, r, "infrastructure", LevelRead)
	if !ok {
		return advmatch.Principal{}, false
	}
	tenant, cross := principalTenant(claims)
	exclude, deny := s.operatorTelemetryRestriction(claims, tenant, cross)
	return advmatch.Principal{Tenant: tenant, Cross: cross, Subject: claims.Sub, Deny: deny, ExcludeTenants: exclude}, true
}

// advisoryVisibleDevices is the caller's devices through the tenancy
// chokepoint (visibleDevicesFor), the same set /api/vulns reads, plus the
// controller nodes of the owners the caller may see, through the same device
// visibility rule.
func (s *server) advisoryVisibleDevices(r *http.Request, p advmatch.Principal) []advmatch.Device {
	if p.Deny {
		return nil
	}
	claims, ok := userFrom(r.Context())
	if !ok {
		return nil
	}
	devs := s.visibleDevicesFor(claims)
	out := make([]advmatch.Device, 0, len(devs))
	for _, d := range devs {
		if !p.Admits(deviceTenant(d)) {
			continue
		}
		out = append(out, advisoryDevice(d))
	}
	vis := s.deviceVisibilityFor(claims)
	for _, n := range s.advisoryControllerNodes(r.Context(), p.Admits) {
		if !p.Admits(deviceTenant(n.Device)) || !vis.visible(n.Device) {
			continue
		}
		out = append(out, advisoryControllerDevice(n))
	}
	return out
}

// advisorySyncSummary is the tenant-safe view of the sync: per-source state
// and freshness only — no error text, which can carry a vendor's response.
func (s *server) advisorySyncSummary(ctx context.Context) advmatch.SyncSummary {
	out := advmatch.SyncSummary{State: advsync.StatusNeverSynced, Sources: []advmatch.SourceLine{},
		LegacyFeed: s.vulns != nil && s.vulns.Ensure()}
	if s.advSync == nil {
		out.State = advsync.StatusDisabled
		return out
	}
	out.Enabled = os.Getenv(advsync.EnvFeatureFlag) != "false"
	ok, bad := 0, 0
	for _, st := range s.advSync.Status(ctx) {
		out.Sources = append(out.Sources, advmatch.SourceLine{ID: st.ID, Vendors: st.Vendors, State: st.State,
			LastSuccess: st.LastSuccess, Docs: st.Docs})
		if st.LastSuccess != nil && (out.LastSuccess == nil || st.LastSuccess.After(*out.LastSuccess)) {
			t := *st.LastSuccess
			out.LastSuccess = &t
		}
		switch st.State {
		case advsync.StatusOK, advsync.StatusSyncing:
			if st.LastSuccess != nil {
				ok++
			}
		case advsync.StatusUnreachable, advsync.StatusError:
			bad++
		}
	}
	switch {
	case !out.Enabled:
		out.State = advsync.StatusDisabled
	case bad > 0 && ok == 0:
		out.State = advsync.StatusUnreachable
	case bad > 0:
		out.State = "partial"
	case ok > 0:
		out.State = advsync.StatusOK
	}
	return out
}

// advisoryUnavailable answers a route whose module failed to construct.
func advisoryUnavailable(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, errors.New("vendor advisory matching is not available on this server"))
}

func (s *server) handleAdvisories(w http.ResponseWriter, r *http.Request) {
	if s.advMatchAPI == nil {
		advisoryUnavailable(w)
		return
	}
	s.advMatchAPI.HandleList(w, r)
}

func (s *server) handleAdvisoryDetail(w http.ResponseWriter, r *http.Request) {
	if s.advMatchAPI == nil {
		advisoryUnavailable(w)
		return
	}
	s.advMatchAPI.HandleDetail(w, r)
}

func (s *server) handleAdvisoryDevice(w http.ResponseWriter, r *http.Request) {
	if s.advMatchAPI == nil {
		advisoryUnavailable(w)
		return
	}
	s.advMatchAPI.HandleDevice(w, r)
}

func (s *server) handleAdvisorySources(w http.ResponseWriter, r *http.Request) {
	if s.advSyncAPI == nil {
		if _, ok := s.requirePlatformAdmin(w, r); !ok {
			return
		}
		advisoryUnavailable(w)
		return
	}
	s.advSyncAPI.Handle(w, r)
}

// writeAdvisoryMetrics renders netops_advisory_sync_* and netops_advisory_match_*.
func (s *server) writeAdvisoryMetrics(w http.ResponseWriter) {
	if s.advSync != nil {
		s.advSync.Metrics().Write(w)
	}
	if s.advMatch != nil {
		s.advMatch.WriteMetrics(w)
	}
}

// advisoryLaneProvider is the security lane's advisory provider: the synced
// corpus (nil when the sync could not be built — the lane then runs on the
// offline feed alone).
func (s *server) advisoryLaneProvider() advisory.VendorAdvisoryProvider {
	if s.advCorpus == nil {
		return nil
	}
	return advmatch.StrictProvider{P: s.advCorpus.Provider()}
}

// SECURITY-LANE-END
