# CLAUDE.md

Guidance for working on **NetOps_Observability** in this repository.

> The working directory also contains a `network-automation-mpls-l3vpn/`
> directory — **ignore it**; it is unrelated and out of scope.

The project source lives under `NetOps_Observability/` (a nested dir of the same
name). It has its own `README.md` and `docs/`; read those for depth, this file
is the orientation map and the build/test cheat-sheet.

**The original purpose is correlation / RCA (owner, 2026-10-24).** Every feature —
connector, UI, ops fix, infra — is judged by what it gives the correlation engine
(signals, entities, topology, contrast, timing, ownership) and which RCA outcome it
improves. The engine's design is default knowledge, not something to rediscover:
**`NetOps_Observability/src/correlation/CLAUDE.md` is its verified mental model —
read it before designing, reviewing or approving anything that touches evidence,
topology, identity or RCA.** Frame engine changes as a change to one named stage;
never propose as new what the engine already does (e.g. it already ranks competing
hypotheses: `scoring.py`).

**Current work state = `docs/TRACKER.md` (open items only) + `docs/audit/INVARIANTS.md`
(what is PROVEN vs merely built).** Anything under `docs/archive/` is frozen
history — **never read it to decide what is open, shipped, or next**, only to
recover the rationale behind a past decision; where it disagrees with
`docs/TRACKER.md`, the tracker wins. When an item ships, DELETE its tracker row
rather than marking it ✅ — the archived tracker reached 263 KB because nothing
was ever removed, and an item filed there as "open research" turned out to have
shipped months earlier. Verify a premise against the code before building on it.

---

## NetOps_Observability

A Docker-Compose stack: device discovery → multi-protocol telemetry ingestion →
event bus → storage (search / time-series / OLAP) → anomaly correlation → API →
React dashboard, all behind nginx on a single port (`:8000`).

### Stack tiers (see `docs/ARCHITECTURE.md` for the full topology)
Kafka is single-node KRaft (service `kafka`, profile `embedded-bus`); every
client resolves it via `BROKER_URLS` — external Kafka-compatible brokers are
supported. Redpanda, Redis and Prometheus are fully removed (licensing, #97) —
**never reintroduce them.**

### Build / run / test
Standard per-language invocations apply (`go build ./...`, `npm run build`,
`pytest`). The two that are NOT guessable:
```bash
cd NetOps_Observability
# Requires Docker + Compose v2 plugin; the installer rejects legacy docker-compose.
python3 scripts/install.py              # builds .env + brings the stack up
python3 scripts/install.py --rotate-app-secrets  # rotate what can be rotated safely now
python3 scripts/install.py --reset-env  # rotate secrets: wholesale before first start;
                                        # on a started install, in place — and it REFUSES
                                        # (changing nothing) for any secret it cannot rotate
```
An interactive install asks one question, TLS/mTLS (default **yes**): the
dashboard is then on 443, `:8000` is loopback-only and the OpenSearch security
plugin is on. An unattended run without `--tls=yes` keeps the declared-plaintext
baseline on `:8000` (`resolve_tls_choice` in `install.py`).

### Conventions & gotchas
- **Backend defaults to the standard library; third-party Go modules are
  allowed ONLY from the allowlist below** (see §6). The rule's *purpose* is a
  clean offline build + minimal attack surface — not dogma. A dependency is
  permitted when it serves a foundational capability the stdlib can't, is
  offline-buildable, pinned, and reviewed. Everything else stays stdlib.
- `data/` and `deployment/docker/.env` are gitignored (generated at install).
  History audit (2026-06-12): `.env` was briefly tracked (until `6c02200`,
  2026-05-30) but **only ever as a secret-free placeholder comment** — no
  credential has ever been committed (verified across all history + gitleaks
  full-history scan). No rotation or history rewrite needed on its account.
- Security defaults: the OpenSearch security plugin is ON with TLS (the
  interactive default) and off only on the declared-plaintext baseline. Iris
  answers from evidence by default; model-backed Iris needs the `iris_model`
  licence add-on (Enterprise includes it) AND the console-only `IRIS_AI_MODELS`
  switch — no `.env` line can set it, and `FEATURE_COPILOT` no longer gates
  anything. SNMP discovery is opt-in: the installer writes
  `ENABLE_SNMP_DISCOVERY=false` with no range (the compose file's `10.0.0.0/8` is
  only a fallback for a hand-made `.env`); scope it in the UI before enabling.
- Feature flags: the switchable set is the platform-admin **Features page**
  (Platform → Configuration → Features), defined in
  `src/backend/internal/featureflags/specs.go`; a saved switch wins over `.env`,
  and console-only switches cannot be set from `.env` at all. Customers never
  edit `.env`.

### Monitoring
Three layers, and **each must work without the other two** — that requirement
comes from the 2026-09-02 outage, where the correlation engine consumed nothing
for 3 h while every container read `healthy` and the one alert that did fire was
delivered nowhere. `docs/runbooks/engine-not-consuming.md` is the post-mortem +
first response; `docs/runbooks/engine-liveness-matrix.md` is the per-service
inventory of what "doing its job" actually means.

1. **vmalert rules** — `src/config/rules.yaml` (also read by the in-API engine)
   and `src/config/rules-scale-slo.yaml` (**vmalert only**, so it keeps firing
   when the api is the thing that is down). The `engine-liveness` group there
   carries a `tier` label: exactly four conditions are `tier: page` (an engine
   consumer not consuming · ingest silent when it should not be · storage
   refusing writes · the alerting heartbeat missing); everything else is
   `warning`. Rules are unit-tested with promtool — `src/config/rules-tests/*.test.yaml`,
   run by `scripts/preflight-configs.sh`; `tests/test_alert_rule_coverage.py`
   guards that the harness is actually aimed at them.
2. **Delivery** — vmalert POSTs to the api's Alertmanager-v2 receiver
   (`/api/internal/vmalert/api/v2/alerts`), which fans into `notify.Dispatcher`.
   Platform-global, shared-secret authed (`VMALERT_WEBHOOK_TOKEN`).
   `VMALERT_NOTIFIER_FLAG=-notifier.blackhole` is the explicit opt-out.
   The always-firing `AlertingHeartbeat` rule is **not** routed to a human — the
   receiver just stamps `netops_alert_webhook_heartbeat_timestamp_seconds`,
   which is the only end-to-end proof that the delivery chain works.
3. **`scripts/stack-watchdog.sh`** — external cron watchdog (every 1m), the only
   layer that survives the whole stack dying. Checks a FIXED list of compose
   services running/healthy (`EXPECTED_SERVICES`, overridable with
   `WATCHDOG_SERVICES`; the default does not include gnmic, vmauth, secrets-seal,
   cloud-ingest, keycloak or gotenberg). Beyond that list, any container of the
   stack whose restart policy is `always`/`unless-stopped` but which is not running
   is the critical `STRANDED_SERVICE` (2026-11-23: vmauth stayed down after a reboot
   because a `docker kill -s HUP` had set Docker's manual-stop flag;
   `STRANDED_CHECK=0` disables it; detect only, never auto-starts). It also
   probes `:8000` + api liveness, and (2026-09-02) queries
   VictoriaMetrics directly for **consumer-group membership** (correlation and
   every `netops-router-*` lane) and the **alert-delivery heartbeat** —
   `ENGINE_CONSUMER_CHECK=0` disables that block. Pings healthchecks.io
   (dead-man's-switch) when healthy and pushes an ntfy.sh phone alert on
   per-problem-class transitions. Config in gitignored `scripts/stack-watchdog.env`
   (`NTFY_TOPIC`, `HC_PING_URL`); **`--test` sends a real push to the owner's
   phone** — don't run it casually. Kept independent of the stack's own
   notifiers on purpose: they can't report their own death.

`scripts/deploy-qualify.sh` runs the bootstraps (Kafka ACLs, `kafka-init`,
`opensearch-init`) after a `compose up` and then *proves* the engines are
consuming. `docker compose up` exiting 0 is not evidence of anything. It does NOT
apply the OpenSearch index templates (`scripts/bootstrap-opensearch.sh`, run by
`install.py` and `update.sh`) or the security config (`opensearch-security-init`),
and `scripts/deploy.sh` runs no bootstrap at all — see `docs/runbooks/deploy.md`
for the order a new OpenSearch family needs.

### Known gotcha (fixed)
- OpenSearch rejects docs whose fields contain dots it reads as object paths.
  The Docker `.label` map (`com.docker.compose.*`) caused a mapping conflict that
  silently dropped *all* app logs. `vector/vector.yaml` now `del(.label)` in the
  applogs/flows transforms. If applog indexing breaks again, suspect dotted-key
  fields first.

---

# AI CODE GENERATION GUARDRAILS (GO / NETOPS PLATFORM)

This file defines mandatory rules for all AI-generated code in this repository.
Any violation = INVALID OUTPUT.

---

## 1. CORE PRINCIPLES

- System must be modular, plug-and-play, and enterprise-grade
- Zero Trust architecture is mandatory everywhere
- No implicit trust between services or modules
- Every dependency must be explicit and injectable
- No hidden coupling between packages
- Simplicity > cleverness
- Production safety > speed of implementation

---

## 2. ARCHITECTURE RULES (STRICT)

### REQUIRED PROJECT STRUCTURE

```
/cmd        → entrypoints only (NO BUSINESS LOGIC)
/internal   → core logic (private domain code)
/pkg        → reusable external-safe libraries
/api        → schemas (OpenAPI / protobuf / contracts)
/plugins    → isolated plugin implementations
/config     → configuration only
```

This is the TARGET layout. Today `src/backend` has `cmd/` and `internal/` but no
`pkg/`, `plugins/` or `config/`, and most code is still in the root package —
capped at 208 non-test files (`package_growth_guard_test.go`), so new code goes
under `internal/` and root wiring goes into existing files.

---

### FORBIDDEN

- Business logic inside /cmd
- Circular dependencies
- Direct cross-domain package calls
- Shared global state
- “utils” dumping ground packages
- Hidden singletons

---

## 3. ZERO TRUST RULES

- Every service must assume all inputs are malicious
- All service-to-service communication must be authenticated
- Use mTLS or signed requests (JWT/HMAC)
- No internal trust shortcuts allowed

### RULES

- Validate ALL inputs at every boundary
- Never trust upstream services
- Never trust plugin outputs
- Never trust cached data without validation

---

## 3a. TENANT / ORG ISOLATION (MANDATORY — every feature, no exceptions)

Isolation is NOT organic — it is a build-time requirement. Every tenant/org gets a
unique view of every feature. A data-returning surface that does not scope by the
caller's tenant is a CROSS-TENANT LEAK and INVALID OUTPUT. When building or
changing ANY feature that stores or returns data:

1. **Scope by the principal, default-closed.** Derive `principalTenant(claims)` →
   `(tenant, cross)` and filter every list/get/search/aggregate by it. A non-cross
   caller must NEVER receive another tenant's rows. Cross-tenant resource access by
   id returns **404** (never reveal another tenant's id), cross-tenant write/delete
   is refused.
2. **Stamp the owner from the token, never the request body.** On create/update set
   `TenantID` from the authenticated principal; ignore any tenant in the payload.
3. **Pick the right gate.** Per-tenant data → `requirePerm` + tenant filter.
   Platform-GLOBAL plumbing (auth providers, LLM keys, token policy, notification
   channels, stack config) → `requirePlatformAdmin` / `requireCrossTenant` — a
   tenant/org admin holds full `administration:admin`, so a scope-blind
   `requireAdmin` on platform-global config is a privilege leak.
4. **Storage layer enforces it.** PG tables: add the `tenant_iso` FORCE-RLS policy
   migration AND query via `withTenant`. ClickHouse: inject `chTenantScope`.
   OpenSearch: per-tenant index + `osTenantFilter`. VictoriaMetrics: device/tenant
   label filter. File/kv & in-memory stores: key/filter by tenant in the store
   itself (no unscoped "list all"). Org isolation is DERIVED from tenant isolation
   (org = its tenants; `reachesTenant` bounds cross-org reach) — keep it that way.
5. **Ship an isolation test with the feature (REQUIRED).** A cross-org test
   (`org_isolation_test.go` is the template) asserting: own-only list, cross-tenant
   get/put/delete → 404, `as_tenant` into another org ignored. No feature is
   complete without it (extends §11 TESTING RULES).

---

## 4. PLUGIN SYSTEM RULES (PLUG-AND-PLAY)

Plugins MUST be isolated.

Allowed models:

### Preferred: RPC-based plugins (gRPC/HTTP)
- Plugins run as separate processes
- Communication only via protobuf/OpenAPI
- No shared memory

OR

### Optional: WASM sandbox plugins
- Must be sandboxed
- Must enforce CPU/memory limits
- Must restrict filesystem/network access

---

### PLUGIN RULES

- Plugins cannot import core system code
- Plugins must be versioned
- Plugins must validate schema on input/output
- Plugins must be replaceable without system change

---

## 5. CODE QUALITY RULES (GO)

- All functions must have explicit types
- No ignored errors (`_ = err` is forbidden unless justified)
- No global variables
- No reflection unless explicitly approved
- No cgo usage unless explicitly approved
- Prefer composition over inheritance
- Use interfaces for all external dependencies

---

## 6. DEPENDENCY RULES

Zero-trust on dependencies stands: **default to the standard library.** A
third-party module is allowed only when it clears ALL of these gates:

1. **Need** — it provides a foundational capability the stdlib genuinely cannot
   (e.g. a database driver), not mere convenience.
2. **Offline-buildable** — vendored or module-cached so `go build` works in a
   clean, network-less environment (the original reason for the stdlib rule).
3. **Pinned & reviewed** — exact version in `go.mod`, justified in the PR.
4. **Minimal surface** — prefer build-time codegen (e.g. sqlc) or a single
   driver over frameworks/ORMs that pull large transitive trees.

### Allowlist (the ONLY third-party modules permitted)

| Module | Purpose | Notes |
|--------|---------|-------|
| `github.com/jackc/pgx` (or `lib/pq`) | PostgreSQL driver | Required for the relational app-state store (M0). Build-tagged/opt-in; default file build stays dependency-free. |
| `sqlc` (build-time, not a runtime import) | type-safe SQL → Go codegen | Generated code is checked in; runtime keeps only the driver. |
| `golang.org/x/crypto/ssh` | SSH client for the device-login gateway | A correct, audited SSH client (host-key verification, kex/cipher negotiation, PTY channels) is **not** in the stdlib and must never be hand-rolled. **Already in the dependency graph** (transitive via pgx → `golang.org/x/crypto`, pinned `v0.60.0`, vendored) — using the `ssh` subpackage promotes it to direct, adding no new module. Gates: ✅ need (foundational, stdlib can't), ✅ offline (vendored), ✅ pinned (`v0.60.0` in `go.mod`, bumped from v0.37.0 for govulncheck GO-2026-5018/5019/5020, then to v0.55.0 on 2026-09-01 for CVE-2026-56854 — trivy CRITICAL, ssh source-address restriction bypass, fixed in 0.55.0; requires go ≥ 1.25) → **v0.56.0 on 2026-09-02 for GO-2026-6354/6355 (x/crypto/ssh DoS); requires go ≥ 1.26 — toolchain raised 1.25.13 → 1.26.8 in the same change (go.mod `go 1.26.0`/`toolchain go1.26.8`, CI `GO_VERSION`, Dockerfile.backend digest, gate-tool pins: staticcheck 2026.2.1, gosec v2.29.0, govulncheck v1.7.0)** → **v0.57.0 on 2026-10-10, required by x/net v0.60.0 (CVE-2026-78669); no advisory of its own. Same change raised the toolchain 1.26.8 → 1.26.9 for the stdlib net/http · net/textproto · crypto/tls batch (GO-2026-6607…6617, called) — patch release, gate-tool pins unchanged** → **toolchain 1.26.9 → 1.26.10 on 2026-10-24 for GO-2026-6809 (crypto/x509 distrust of the compromised emSign intermediates, called via TLS client handshakes) — patch release; x/crypto unchanged at v0.57.0** → **v0.58.0 on 2026-11-07, required by x/net v0.62.0 (CVE-2026-78661); no advisory of its own; toolchain unchanged (1.26.10)** → **toolchain 1.26.10 → 1.26.11 on 2026-11-11 for GO-2026-6859 (net/http HTTP/1 server crash via a MaxBytesReader header race, called from our HTTP handlers and clients) — patch release; x/crypto unchanged at v0.58.0** → **v0.60.0 on 2026-12-19, required by x/net v0.64.0 (CVE-2026-97044/97047); no advisory of its own; toolchain unchanged**, ✅ minimal (one subpackage of an already-present module). Powers the opt-in `FEATURE_DEVICE_SSH` WebSocket→SSH proxy (`device_ssh.go`); dormant by default. |
| `golang.org/x/net` (`ipv4` + `icmp`) | Path discovery (modern, Paris-consistent traceroute) | Hop-by-hop path measurement needs **per-packet IP TTL control** and **ICMP message construction/parsing** — neither is exposed by the stdlib `net` package, and hand-rolling raw IP/ICMP framing is exactly the kind of error-prone wire code the zero-trust rule exists to avoid. Gates: ✅ need (foundational, stdlib genuinely can't set TTL / parse ICMP), ✅ offline (vendored from module cache, `v0.64.0`; transitive `x/sys`/`x/text` already present — no version conflict), ✅ pinned (`v0.64.0` in `go.mod`; bumped from v0.55.0 for CVE-2026-46600 in `dns/dnsmessage` — trivy HIGH, blocking supply-chain gate — then to v0.57.0 on 2026-09-01 because x/crypto v0.55.0 (CVE-2026-56854) requires x/net ≥ v0.57.0; we import only `ipv4`+`icmp` but stay current per allowlist hygiene; unchanged by the 2026-09-02 x/crypto v0.56.0 / go 1.26.8 raise — v0.57.0 already satisfies it; → **v0.60.0 on 2026-10-10 for CVE-2026-78669** (`net/http/internal/http2`, trivy HIGH, blocking supply-chain gate — we import only `ipv4`+`icmp`, so not reachable, but the gate scans the module), which also lifts x/crypto → v0.57.0, x/sys → v0.48.0, x/text → v0.42.0, x/sync → v0.23.0; → **v0.62.0 on 2026-11-07 for CVE-2026-78661** (`html`, DoS via crafted HTML, trivy HIGH, blocking supply-chain gate — we import only `ipv4`+`icmp`, so not reachable), which also lifts x/crypto → v0.58.0, x/sys → v0.49.0, x/text → v0.43.0, x/sync → v0.24.0; → **v0.64.0 on 2026-12-19 for CVE-2026-97044 and CVE-2026-97047** (DNS label length DoS and unbounded HTTP trailers, trivy HIGH, blocking supply-chain gate — we import only `ipv4`+`icmp`, so not reachable), which also lifts x/crypto → v0.60.0, x/sys → v0.50.0, x/text → v0.44.0, x/sync → v0.25.0), ✅ minimal (two subpackages, `ipv4` + `icmp`, of one module). Powers the opt-in `FEATURE_TRACEROUTE` collector (`collectors/traceroute.go`, ICMP + TCP-SYN methods); dormant by default. Needs `CAP_NET_RAW` at runtime. |

Anything not in this table is **forbidden without first amending this table.**
No automatic addition of libraries. Keep the dependency graph minimal. When in
doubt, stdlib.

---

## 7. AI CODE GENERATION RULES

When generating code:

### REQUIRED OUTPUT STRUCTURE

1. Interfaces first
2. Core implementation
3. Tests
4. Example usage

---

### MODIFICATION RULES

- One bounded context per change
- Do NOT modify unrelated modules
- Do NOT refactor multiple domains in one change
- Keep changes isolated and minimal

---

### FORBIDDEN AI BEHAVIOR

- Do not invent APIs that do not exist
- Do not assume hidden framework behavior
- Do not skip error handling
- Do not bypass architecture rules for convenience

---

## 8. SECURITY RULES

- No secrets in code
- No hardcoded credentials
- No unsafe deserialization
- No unsafe shell execution
- Validate all external inputs
- Sanitize all logs (no PII leakage)

Mandatory tools:
- govulncheck
- gosec
- staticcheck
- golangci-lint

---

## 9. RELIABILITY RULES (NETOPS PLATFORM)

- All IO must have timeout
- All network calls must retry with backoff + jitter
- All queues must be bounded
- All services must support backpressure
- All operations must be idempotent where possible

---

## 10. OBSERVABILITY RULES

- Structured logging only
- Every service must emit metrics
- Tracing must be supported (OpenTelemetry preferred)
- No silent failures allowed
- All errors must be observable

---

## 11. TESTING RULES

- Every module MUST have unit tests
- Integration tests required for service boundaries
- Mock telemetry streams required for validation
- No feature is complete without tests

---

## 12. CI/CD GUARDRAILS

The gate is enforced mechanically in `.github/workflows/`. **ANY failure = BLOCK
MERGE.** Backend blocking jobs: `go build` / `go vet` / `go test`; `go test -race`
(needs cgo, so it is meaningful only in CI); the `pgintegration` leg against a
real Postgres, which carries part of the §3a RLS/isolation corpus; `govulncheck`;
`staticcheck` + `gosec` on the crypto/trust packages (`tlsconfig`, `internalca`,
`sealing`) only; and **repo-wide `golangci-lint`, which bundles staticcheck +
gosec** for the rest of the tree — so a standalone repo-wide staticcheck/gosec
run is NOT the gate and will report findings CI does not. Frontend adds
`npm run build`, the vitest unit suite (`npx vitest run`), `npm audit` (high+) and
Playwright `npm run e2e`; the correlation engine has its own pytest suite. Run the
gate from `src/backend` (the gate module). The backend workflow also carries
`gofmt`, the root package's `-race` split into 4 shards, a plain parallel
`go test` (every `go test` step runs with `-count=1`: a cached pass is never a
pass), an **offline vendor build**, and a **ClickHouse integration** leg
(`-tags=integration` against a real ClickHouse) beside the Postgres one.

---

## 13. ARCHITECTURE VALIDATION RULES

System must enforce:

- no cross-domain imports
- plugin isolation
- schema compatibility
- API contract stability
- event format consistency

---

## 14. FINAL RULE

If a requirement conflicts with these rules:

👉 ALWAYS choose safety, modularity, and zero-trust design over speed or convenience.

---

## 15. AI / LLM RUNTIME SECURITY (OWASP LLM TOP 10)

Any feature that sends data to, or renders output from, an LLM (today: the
copilot proxy `copilot.go` + the ChatGPT UI; tomorrow: any GenAI assist) MUST
be designed against the **OWASP Top 10 for LLM Applications**. The five risks
that intersect with our code and are mitigatable at dev time:

- **LLM01 Prompt Injection** — the **system prompt is server-controlled**; never
  let a client override it or inject a `system`-role turn. Sanitize/normalize
  the message list server-side (`ai.SanitizeMessages`). Treat all model
  output as untrusted: a "valid" input can still be malicious.
- **LLM02 Insecure Output Handling** — never execute or `dangerouslySetInnerHTML`
  model output. The SPA renders assistant text as **escaped React text** only.
  Anything derived from model output (SQL, shell, paths) is data, not code —
  parameterize and validate it like any external input.
- **LLM03 Training-Data Poisoning / Overreliance** — AI-generated code is
  untrusted until reviewed: it goes through the **same CI gate** (§12: vet,
  test, race, staticcheck, gosec, govulncheck) and human review as hand-written
  code. No "the model wrote it" exemption.
- **LLM06 Sensitive Information Disclosure** — the copilot forwards only what the
  caller supplies; the backend must **not auto-inject secrets, credentials,
  other tenants' data, or PII** into prompts. Secrets stay write-only and out of
  logs; redact before sending anything to an external provider.
- **LLM07 Insecure Plugin / Tool Design** — any LLM tool/plugin obeys §4
  (isolation, schema validation, least privilege) and authenticates + authorizes
  every call. No implicit trust of model-requested actions (LLM08: least
  privilege / no excessive agency).

**Cost/DoS (LLM04):** LLM endpoints must be authenticated + audited, **bound the
request** (`MaxBytesReader`, message/char caps) and **cap output tokens**. No
unbounded provider calls.

When in doubt, the §3 zero-trust rule applies to the model too: never trust LLM
input or output.

---

## 16. OPERATIONAL SCRIPTS & CRON (SAME BAR AS THE CODE)

Shell scripts, cron jobs, watchdogs, hygiene sweepers and installers are
**production software that runs unattended on the host customer data flows
through.** They get the FAANG-grade bar the Go code gets — not "it's just a
script."

The full rules (16.1 never swallow an error · 16.2 cron's hostile environment ·
16.3 bash hygiene · 16.4 event-driven release artifacts · 16.5 ship-safety) live
in **`NetOps_Observability/scripts/CLAUDE.md`**, which loads automatically when
you work on scripts. **Read it before writing or editing ANY shell script in
this repo** — including ones outside `scripts/` (`tests/`, `deployment/docker/`).

---

## 17. MODEL & TOKEN USAGE

**Scope of this section:** spend the right model and the right number of tokens
on each task. It does NOT define the gate (§12 does) and it does not relax any
rule in §1–§16. Where this section and another disagree, the other section wins
and this one is the bug.

### Prime rule
Code and test quality is never traded for cost — not by 1%. Save tokens only by
removing **waste** (redundant reads, stale context, repeated work, re-deriving
what is already written down). Never save by using a weaker model, lower effort,
fewer tests, or skipped verification on anything that produces or judges code,
tests, config, or scripts.

### Model routing (automatic — never ask me to switch)
The main session runs **Opus** (`opus[1m]`, set in user settings). Routing
happens by delegation, without asking:

| Work | Who does it | Model |
|---|---|---|
| Research & analysis: architecture/design decisions, docs/specs/RFCs, root-cause & post-mortem analysis, CVE/advisory impact, §6 allowlist evaluation, comparing approaches, planning a change | `researcher` subagent | **Fable**, high |
| Writing or changing Go, TypeScript/React, Python, shell (§16), SQL/migrations, compose/vector/vmalert config | main session | **Opus**, high |
| Writing and running tests — unit, integration, `-race`, promtool, §3a isolation tests | main session | **Opus**, high |
| Debugging, CI fixes, code review, security review (§3, §3a, §8, §15) | main session | **Opus**, high |
| Read-only legwork: locating files/symbols, grep sweeps, condensing a long log or output **already written to a file** | `scout` subagent | Haiku |

Agent definitions live in `.claude/agents/` and are tracked (force-added past the
`.claude/` ignore rule) so this table is enforceable on a fresh clone. A new
agent file is NOT hot-loaded when it creates the directory: that needs a restart.
`/context` shows which agents loaded and from where.

Rules:
- **Delegate the research/planning phase to `researcher` when the work is
  genuinely non-trivial** — it spans multiple files or services, the approach is
  not obvious, or a premise needs proving. A single-file edit with a known shape
  does not need a research round; spending one is itself waste. Do this on your
  own; don't ask permission to delegate.
- Anything whose output becomes code, a test, a config, a review verdict, a
  tracker/invariant update, or a design decision is done by **Opus (main) or
  Fable (`researcher`)** — no "it's a one-liner" exceptions.
- `scout` only **gathers or condenses**. Its findings are leads to verify, never
  conclusions. It never edits files.
- **Every subagent finding is a lead until verified in the main session.** They
  are confidently wrong often enough that acting on one unverified costs more
  than the check. This applies to `researcher` too.
- Security-, tenant-isolation-, auth-, and dependency-touching work is always
  Opus (implementation) or Fable (analysis) at high effort.
- Never downgrade the main session's model or effort to save tokens.
- If the `researcher` agent is unavailable, do the research phase in the main
  session on Opus at high effort. Never skip or shorten research because the
  agent is missing.

### Token discipline (waste only)
- **Start from current state:** `docs/TRACKER.md` + `docs/audit/INVARIANTS.md`.
  Never read `docs/archive/` or `network-automation-mpls-l3vpn/` unless the task
  specifically needs past rationale.
- **Read precisely:** search first, then read only the relevant files/ranges.
  Don't re-read a file already in context unless it changed.
- **Delegate broad sweeps** to `scout` and bring back only the conclusion, not
  file dumps. Subagent work stays out of the main context.
- **One bounded question per agent.** Two agents with overlapping briefs pay
  twice for one answer and then disagree. Give each a scope the other does not
  touch, and say what is already known so it is not re-derived.
- **Plan once, build once:** for multi-file or cross-service changes, get the
  plan from `researcher` before writing code, so nothing is redone.
- **Context hygiene:** auto-compaction handles long sessions; before a large
  phase ends, record decisions and open items in `docs/TRACKER.md` or the plan
  so nothing is lost when context is compacted.
- **Context size:** 1M context (`opus[1m]`) is the default. Use it to keep long
  sessions intact, but never read files just because there's room. Read
  precisely either way.
- **Trim noisy output** (`-q`, `tail`, `grep`) while iterating — but always show
  the full output of any failing check.
- **Replies:** concise. No restating the task, no repeated summaries, no pasting
  code already visible in the diff.

### Test in layers (fast while iterating, CI is the verdict)
**§12 owns the gate. `.github/workflows/` is the mechanical authority and this
section deliberately does NOT restate its command list, because a second copy
drifts and then lies.** What follows is only how to run things locally without
waste, so CI round-trips are rare.

- **Iterate narrow:** the affected package(s), the relevant `pytest` file, or the
  relevant promtool test. Note most backend code is in the `src/backend` **root**
  package (`ai/`, `alerts/`, `api/`, `appid/` … are top-level); `internal/` is a
  minority, so `./internal/<pkg>/...` is usually not where the change is.
- **Working directory matters.** Four `go.mod` files exist; the gate module is
  `src/backend` — `./...` from the repo root matches nothing. Python is
  `pytest tests` from `NetOps_Observability/` **plus** the correlation suite from
  `src/correlation` (there is no root pytest config, so a bare `pytest` is
  ambiguous and silently runs only one of them). Frontend is `src/frontend`, not
  `docs-portal/`.
- **Playwright in parallel worktrees: one port each.** `PW_PORT=30NN npm run e2e`
  (default 3001; `src/frontend/devPort.ts`). Vite refuses a busy port and an
  already-running dev server is reused only with `PW_REUSE=1` (never in CI) — before
  2026-11-25 a second worktree silently tested the FIRST worktree's server.
- **Gate tools are not on PATH** — they live in `~/go/bin`; put it on PATH first.
  `promtool` is not installed locally at all: `scripts/preflight-configs.sh`
  runs promtool, vector and syslog-ng through docker and exits 2 without docker,
  so it is not a standalone command.
- **`go test` needs an explicit long timeout.** The root package alone runs
  15–20 min and the 10 min default kills it. CI uses `-timeout 20m`; locally pass
  `-timeout 60m`.
- **`-race` is CI-only on this host.** There is no `gcc`/`cc` and
  `CGO_ENABLED=0`, so the detector cannot build; CI runs it with `CGO_ENABLED=1`.
  Never report a local run as race-clean.
- **`golangci-lint` is the repo-wide lint gate and it bundles staticcheck + gosec**
  (plus errcheck/noctx/errorlint). Run it the way the pre-push hook does —
  `scripts/ci-backend-guard.sh` (docker, `GOFLAGS=-mod=vendor`,
  `GOTOOLCHAIN=auto` with the host module cache mounted) from `src/backend`: a
  locally installed binary built with an older Go refuses a `go 1.26` module. Standalone `staticcheck`/`gosec` gate only
  `./tlsconfig/... ./internalca/... ./sealing/...`, and the tree's `//nolint` /
  `// #nosec` suppressions are golangci's, so a standalone repo-wide run is not
  the gate and will report findings CI does not.
- **The `pgintegration` build tag is a separate leg that `./...` never reaches**,
  and it carries part of the §3a RLS/isolation corpus. A feature that stores or
  returns data is therefore NOT done until `go test -tags=pgintegration` passes
  against a real Postgres, in addition to its §3a isolation test.
- **Declaring done means CI green on the branch, not a local pass.** Run locally
  what this host can run — that is the token saving, fewer CI round-trips — but
  the verdict is CI's, and `-race` and `govulncheck` (which needs the vuln
  database) are only meaningful there.
- **A docs-only change does not need the code gate.** CI still runs whatever
  applies. Don't burn a full local suite to land a comment.
- Never run `scripts/stack-watchdog.sh --test` to save time or to "check"; it
  pages the owner's phone.
- **`scripts/host-hygiene.sh` runs from cron every 10 min.** While `/` is at
  ≥ 85 % it reclaims dev caches — `~/.cache/go-build` (`go clean -cache`), npm,
  pip and `~/.cache/golangci-lint-docker` — and escalates at ≥ 92 %. A long gate
  that uses the shared caches can fail mid-run with missing-file errors; run long
  gates and pushes with private caches
  (`GOCACHE=<scratch>/gocache XDG_CACHE_HOME=<scratch>/xdg git push …`; the lint
  guard honours `XDG_CACHE_HOME`).

### Size the effort to the risk (`scripts/test-plan.py`)
`python3 scripts/test-plan.py` reads the diff against `origin/main` and prints the
tier and the local commands: **docs** (no code gate) · **frontend** (tsc + vite +
the area's Playwright specs) · **code** (the touched packages; root package full
run and `-race` to CI) · **high-risk** (full local gate + pgintegration + §3a test,
whatever the size — auth, tenant, migrations, crypto/trust, the LLM boundary,
dependencies, Dockerfiles, workflows). An unknown path is `code`, an unreadable
diff `high-risk`: the script may shrink the LOCAL plan, never the merge gate.
The pre-push hook (`scripts/git-hooks/pre-push`) runs `scripts/ci-backend-guard.sh`
(build, vet, repo-wide golangci-lint) when the push touches Go backend files, then
`--run-fast` (SBOM, notices, digest lock, toolchain pins, ~2 s), and BLOCKS on
either. It does **not** check SPDX headers — run
`python3 scripts/spdx-headers.py --check` before pushing a new file (CI's
licensing gate fails on a missing header).

### CI execution model (2026-10-17)
- **One run per PR.** PR workflows trigger on `pull_request` (no paths filter, so
  required checks always report) and on `push` to `main` only; superseded runs
  cancel per ref (`refs/pull/N/merge`), so one PR never cancels another.
- **One source of selection: `test-plan.py --ci-groups`.** Its `CI_RULES` table
  maps paths to the skippable groups `backend` · `correlation` · `frontend` ·
  `install-boot`; workflows hold NO path rules of their own. Each wired workflow
  (backend, correlation, frontend, fresh-install) has a `plan` job (the
  `.github/actions/ci-plan` action runs the **base** revision's planner, §3) and
  its jobs carry `if: !cancelled() && needs.plan.outputs.<g> != 'false'` — a job
  skips only on an explicit `false` from a plan that succeeded.
- **Full gate whenever in doubt:** non-PR events (push to main, tags, the release
  gate's `workflow_call`, dispatch), any `.github/**` change, the planner or
  `scripts/ci/**` itself, a path no rule names, an empty or unreadable diff, a
  base without the planner. A rule can only add groups. Stacked PRs are planned
  over the union of the diffs against their base and `origin/main`.
- **Never skipped:** supply-chain (gitleaks, Trivy, licence, OCI, CIS), ingest
  contracts (the whole `tests/` suite), tracker, telemetry catalogue, metric
  contract, install integrity + helm.
- **install-boot is mandatory before merge** for the root backend package,
  migrations, trust packages, `cmd/`, the Go module graph, lockfiles,
  `deployment/**`, `src/config/**` and `scripts/**`.
- **`ci-gate (<workflow>)`** (`if: always()`, `scripts/ci/ci_gate.py`) fails on
  a selected job that failed, was cancelled or was skipped, on an unselected job
  that went red, on a failed/unreadable plan, and on any unmapped job.
- **Changing CI:** add a path rule + its `tests/test_test_plan.py` case before
  relying on it; a new job must be mapped in its workflow's `ci-gate` (the shape
  test fails otherwise). Never replace `!= 'false'` with a plain
  `needs.plan.outputs.<g> == 'true'` — that skips on planner failure.
- **Rollback:** delete the `if:` lines (or make `ci_groups` return full) and every
  job runs again; the gates stay valid because full selects everything.
- **Stacks:** merge each layer when green; when many PRs are green at once, land
  them as one train branch (each merged `--no-ff`) so CI runs once, not N times.

### Red, flaky, lost (2026-10-17, after PR #22 sat red for a week)
- **Pushing red is fine; leaving red is not.** Push a WIP branch or let CI run the
  legs this host can't (`-race`, the root package, pgintegration) — then watch it.
  A red branch nobody is fixing is named in the handoff with its owner and cause.
- **Never merge red.** No exceptions for "known", "unrelated" or "slow".
- **A cheap deterministic check is never left to CI.** If it runs in seconds
  locally (generated artifacts, lint, the touched package's tests), it runs before
  the push.
- **"Flaky" is a finding, not a verdict.** Rerun it; if it reproduces, it is a bug;
  if it does not, record the rerun. Never ship on "probably flaky".
- **A lost research plan is re-run, not skipped.** If a `researcher` report never
  arrived (usage cutoff, crash), the non-trivial build it was for waits for a new one.
- **Merge when green.** Stacks and long-lived branches are integration risk; a PR
  green in CI merges in order without waiting (owner authorization 2026-10-17).

### Never do to save tokens
- Use Haiku/Sonnet to write, fix, or review code, tests, config, or scripts.
- Lower effort on design, coding, testing, or review.
- Skip or shorten tests, edge cases, failure paths, `-race`, or isolation tests.
- Claim something works without running it, or report a local pass as a gate pass.
- Stop a bug investigation before the root cause is proven.
- Build on a premise without verifying it against the code.
