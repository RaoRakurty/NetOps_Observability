# Changelog

All notable changes to Correlix (NetOps_Observability).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) from its first tag.

> **No release has ever been tagged.** The repository's only tag,
> `correlation-v2-p3a-probe-authority-verified`, is an engineering marker, not a release. This file
> therefore starts from **2026-07-01**, the point at which the product became recognisably the thing
> it is now — the month the offline appliance installer, the Apache Kafka / Valkey licensing swap and
> the RCA document rebuild all landed. Work before that date is in the git history and in
> `docs/archive/`; it is not summarised here.
>
> **1 511 non-merge commits** are covered (814 in July, 589 in August, 108 in September through the
> 3rd). Entries are grouped by month and then by area. Within each month the most consequential
> changes come first, not the most numerous.
>
> Proposed first tag: **`v0.9.0-rc1`** — see [`docs/RELEASE_NOTES_v0.9.0-rc1.md`](docs/RELEASE_NOTES_v0.9.0-rc1.md)
> for the reasoning and the customer-facing narrative.

---

## [0.9.0-rc1] — unreleased

### ⚠ Breaking / operator action required

Anyone upgrading across this window needs each of these. Ordered oldest first; see
[`docs/UPGRADE.md`](docs/UPGRADE.md) and [`docs/runbooks/upgrade-bootstraps.md`](docs/runbooks/upgrade-bootstraps.md).

| Date | Change | What you must do |
|---|---|---|
| 07-03 | **Redpanda → Apache Kafka 4.1 (KRaft)** and **Redis → Valkey 8** (licensing, #97) | Broker addressing moves to `BROKER_URLS`; the old services are gone |
| 07-03 | **Prometheus removed** — VictoriaMetrics self-scrapes | Repoint anything scraping Prometheus; optional tiers became add-on packs |
| 07-04 | Offline installs can no longer use digest-pinned images | A tag-pin override is required; images are `docker save`d by tag |
| 07-04 | First run no longer seeds lab devices or scans the network unasked | Nothing — but a fresh install now genuinely starts empty |
| 07-17 / 07-18 | DB migrations 0026, 0028 (service catalogue `owner`, `runbook_url`) | Applied automatically by the API at boot |
| 08-04 → 08-09 | **The TLS/mTLS mesh.** nginx→API mTLS; Postgres `sslmode=verify-full` then plaintext refused (`hostssl`); ClickHouse TLS; Valkey authenticated then TLS; **OpenSearch security plugin ENABLED**; new `vmauth` service fronting VictoriaMetrics; Kafka dual secure listeners with auto-create OFF and an enforced ACL matrix; KRaft controller on mTLS | `install.py --tls=yes` brings up the whole mesh. **After the enforce wave, an un-TLS'd client cannot connect and an unlisted Kafka principal is denied.** |
| 08-06 / 08-07 | Per-lane ingest credentials replace the shared `INGEST_TOKEN` | New per-lane `.env` credentials; the shared token now opens no lane |
| 08-07 | `OS_*` and DB password families mint URL-safe | Existing installs holding non-URL-safe secrets should rotate |
| 08-12 / 08-13 | The API owns its data tree and follows its runtime UID (`CORRELIX_UID`) | Existing bind-mount ownership may need correcting |
| 08-15 | Device SSH uses a one-time WebSocket ticket instead of a session JWT in the URL | Any client relying on the old URL scheme breaks |
| 08-16 | `install.py` applies the Kafka ACL matrix during install | Required — fresh installs previously booted auth-dead |
| 08-16 | **Kafka tenant-keyed co-partitioning**; OpenSearch document IDs move to Kafka coordinates | Coordinated restart; index identity changes |
| 08-24 | **Healthchecks move to port `:8094`** (correlation health sidecar) | Repoint any external probe |
| 08-29 | ClickHouse hypotheses to `CODEC(ZSTD(3))`, daily TTL partitions, resumable repartition; `merge_tree` thresholds rescaled to a 12-slot pool | `CORR_REPARTITION` defaults to `check`. Without the rescale **the server refuses to start** |
| 08-30 | **`CORR_AGGREGATION_PLANE` now defaults ON** | Behaviour change under load; `compose.agg-off.yml` is the off arm |
| 09-02 | New per-tenant OpenSearch findings index + template + ISM; correlation needs Read/Describe on `netops.security` and `netops.syslog.control` | **One ungranted topic fails the whole subscription under mTLS.** Run `scripts/deploy-qualify.sh` |
| 09-02 | ClickHouse source enum gains `'bgp'=15`; `seam_type` projected onto `corr_current` | Boot-time converging `ALTER` |
| 09-02 | New bind mounts `data/config-backups` and `data/pcap` (0700, api-owned); new `.env` stubs | `scripts/update.sh` reconciles `.env`; the directories must exist |
| 09-02 | Teams/SNS notification channels | One-time env-seed migration moves env-configured webhooks into managed channel config |
| 09-02 | **Go toolchain 1.25.13 → 1.26.8** | Build-environment requirement only |
| 09-03 | On stacks already running TLS, the findings lane was unwritable | `bootstrap-opensearch.sh` is now TLS-aware and the sole owner of index templates — re-run it |
| 09-08 | **A tenant-bound sign-in URL (`/t/{slug}`, `/org/{id}`) now refuses an account that does not belong to that realm** — platform and `global`-tenant accounts included | Platform staff sign in at the installation's own address through a provider no tenant owns, or at `/api/auth/sso/login?idp=<alias>`. A customer's tenant link no longer signs them in, and neither does an elevation door on one |
| 10-04 | **Subnet discovery has no community of its own.** `community` is removed from `/api/discovery/config` (`community_set` gone from `GET`; a `PUT` with a non-empty `community` → `400`); the scan tries the platform-owned SNMP profiles instead, and `SNMP_COMMUNITY` no longer feeds discovery | Nothing on upgrade — a stored discovery community is migrated once into platform SNMP profile(s) named "Migrated discovery community" (log: `discovery community migrated to SNMP profile`). Scripts that `PUT` a `community` must drop it and create an SNMP profile instead. With no platform profile the sweep is refused, not probed with `public` |
| 12-09 | **`/api/graphql` and the GraphQL Explorer page are removed** (owner decision) | Move any GraphQL client to the REST endpoints listed in `/api/openapi.json`, authenticated with an API key. `/api/graphql` now answers `404`; an old `#/platform/graphql` bookmark opens the Platform section's first page |

### Security

- **Sensitive data handling works in the pipeline, not only in the preview** (2026-12-14). A corpus of
  106 events (personal, financial, health, secrets, look-alikes, every lane and action) now runs
  through both the preview and the shipped Vector image and must give the same answer. Probes of the
  old code showed why: `snmp_community` and `secret_in_text` did nothing in the
  pipeline; values in lists, numbers, capitalised or deeply nested keys, American Express cards and the
  body of a private key were stored; a mask next to multibyte text could store the value; a pattern
  only Go accepts made Vector refuse the file that holds every tenant's rules. Patterns are now
  rewritten from their syntax tree into one form both engines read alike, checks (Luhn, mod-97, SSN
  area, IPv4) run at the edge, and a rule on `message` covers its raw copy. 11 detectors added (health,
  bank, identity documents, device configuration secrets). Whole-event sweeps load about six times
  faster and skip records that cannot match.
- **Data handling rules: save, reveal and audit defects** (2026-12-14). A tenant administrator could not
  save a `seal` rule; no one could save a `security` lane rule on Postgres (migration 0089); `keep_last:
  0` became 4; history named the rule's creator as the editor of every version. A reveal's audit record
  repeated the request's own claim of what was read, and each reveal was listed twice, once with no
  reason; it now records what was decrypted, once, with address and session. Values stay readable after
  their rule is edited or deleted. New alert `DataRulesNotApplied`.

- **Granted roles survive a restart** (2026-12-14). The sync that mirrors an account's own role ran at
  every start, directory sign-in and account change, and deleted every other binding of that person,
  denies included. It now replaces only its own mirror and drops elevations. **Check after upgrading:**
  grants lost earlier have to be made again; changing somebody's own role or tenant no longer removes
  grants made elsewhere, so revoke those separately. Break-glass access does end when its holder is
  no longer a platform owner, and a grant equal to the account's own role changes nothing: that role is set on the account.
- **A role no longer travels between tenants** (2026-12-14). Switching into another tenant kept the
  role held at home, so an administrator of one tenant with a read-only grant in another could change
  things there; `PUT /api/security-settings?scope=` had the same fault without a switch. The role now
  comes from the strongest grant covering the tenant (`rbac.RoleIn`), a switch can never make a
  platform owner, and an API key never exceeds its scopes. **Check after upgrading:** a person who
  relied on it needs the right role granted in the other tenant.
- **SNMP communities are no longer stored.** The trap receiver published the v1/v2c community as
  `snmp_community`, so it reached the bus and `netops-snmptrap-*`. It is now compared on receipt and
  discarded; events carry `snmp_community_present: true` instead. Both Vector tiers delete the field
  from older records, and log search and every export format strip it from
  stored documents, which age out with log retention (14 days by default). Treat any community used
  by a device that sent v1/v2c traps to an earlier build as exposed.
- **Full TLS/mTLS transport mesh**, enabled by a single question in the installer: ingress TLS,
  nginx→API mTLS, every store hop, Kafka mTLS with an enforced ACL matrix, Vector lanes, and sealed
  CA custody. A workload-identity registry issues an SVID per service, with served-certificate expiry
  watched on the wire rather than on disk, and a jittered daily rotation sweep with a dead-man alert.
- **Sealed Fields** — reversible field-level masking with per-tenant data-encryption keys, a `seal`
  pipeline action, an RBAC'd reveal API, audit, metrics and key rotation.
- **Seal-or-quarantine** — quarantined data is sealed, keeps its attribution, and is isolated at
  every boundary, with an operator workflow and a passing acceptance battery.
- Vulnerabilities found and fixed by review, not by a scanner: stored XSS in ECharts tooltip
  formatters (critical); a session JWT carried in a WebSocket URL; SNMPv3 poll responses trusted
  before HMAC verification; SNMP trap forgery; a cross-tenant tombstone in `find_merges`; an OIDC
  bearer platform-owner self-elevation; an `/api/graphql` RBAC bypass where the query was ignored
  entirely; a tenant-bound SSO URL that signed in another tenant's account, up to and including the
  platform owner's, and rewrote its role and auth source on the way through; and a legacy import
  that clobbered live RLS tables on every boot.
- Tenant isolation tightened across topology metric bundles, correlation intel in the AI data path,
  scheduled-report renderers and flow attribution — and made structural: a new scoped route now
  requires a real isolation test to merge.
- **Advisory response** during the window: Go 1.25.11→1.25.12 (GO-2026-5856), `x/text` v0.39.0
  (GO-2026-5970), Go 1.25.12→1.25.13 (net/http batch), echarts 6.1 (GHSA-fgmj-fm8m-jvvx),
  `x/crypto` v0.55.0 + `x/net` v0.57.0 (CVE-2026-56854, CVE-2026-46600), and Go 1.26.8 +
  `x/crypto` v0.56.0 (GO-2026-6354/6355).
- A production security validator that **fails closed with no global bypass**, a machine-readable
  as-built transport inventory, and posture-drift alerts.

### Removed

- **The SNMP metric library** (Discovery → SNMP Profiles → Profiles, `/api/snmp/profiles`, 2026-12-14). It saved to its own
  file, which no poller read, so a metric added there was never collected; its list also showed printer and UPS profiles the
  poller does not have. Files it saved stay on disk untouched. What is polled is unchanged (`collectors/profiles.go` plus the
  `SNMP_PROFILES_FILE` overlay).
- **The Transport Security page** (2026-12-14, owner decision) — `/api/security/transport-posture`, its export and the page. 31 of
  its 58 rows read TLS on a plaintext install because they came from a file in the image. What was measured is now a card on
  Stack Health; `#/admin/transport` redirects there. Tenant administrators lose the page (six rows, the same for every tenant).
- **The `SecurityExceptionStale` alert** (2026-12-14) — it fired on every install 90 days after we last reviewed our own
  transport inventory, and no customer could clear it. The metric stays.
- **Redpanda, Redis and Prometheus** — removed entirely for licensing (#97) and replaced by Apache
  Kafka 4.1 (KRaft), Valkey 8 and VictoriaMetrics self-scraping. They will not be reintroduced.
- The legacy raw-incident → ITSM lane (flag-gated and deprecated) and its phantom state.
- Seeded lab devices, unasked network scanning, shipped sourcemaps and vendor names from the UI on
  first run.
- The topbar theme toggle — appearance is chosen at login and changed from account settings.
- **The GraphQL endpoint (`/api/graphql`) and its in-app GraphQL Explorer** (2026-12-09, owner
  decision). Nothing in the product used them except the explorer itself; API users keep REST +
  OpenAPI + API keys. The handler, its query parser, the explorer page, its Iris help topic and docs
  page are deleted; a test pins the route at `404` and its absence from OpenAPI.
- **The platform "Cross-origin access" setting** (2026-12-09, owner decision) — the page
  (Platform → Configuration), `/api/platform/cors-origins`, `internal/corsallow`, the stored list
  (`/data/cors_allowed_origins.json`, left inert on disk), the `CORS_ALLOWED_ORIGINS` install value
  and the unread `enable_cors` config key. It is replaced by a FIXED policy (`internal/rumcors`) on
  the two real-user ingest routes only: `/api/dem/events` and `/api/dem/business-events` answer a
  browser on any site (Origin reflected, `Vary: Origin`, POST/OPTIONS, never
  `Access-Control-Allow-Credentials`) because they are write-only and the ingest key is send-only.
  Every other route now sends no CORS headers and no longer answers every `OPTIONS` with `204` —
  an `OPTIONS` there is authenticated like any other method (`401` without a token);
  WebSocket upgrades are same-origin only (a missing Origin, i.e. a non-browser client, still
  works with a valid token). The real-user setup page loses its "allow your web address" note.
- **The pipeline debugger** (2026-12-09, owner decision: it never proved a trace end to end) — the
  Platform → Tools → Pipeline Debugger page, the `correlix-debug` CLI and its bundle binary, the
  `/api/debug/*` routes, `internal/pipedebug` and `internal/parsetrace`, the trap receiver's parse
  hook, the correlation sidecar's `/debug/kafka-peek` and `/debug/loglevel` routes (the sidecar
  keeps `/healthz` and `/metrics`), the marked-record hooks in both Vector tiers (`cx_debug` /
  RFC 5737 flow fingerprint, the `cx_parse_trace` stamp), the `cx_synthetic` log-search exclusion,
  the watchdog's `DEBUG_LEVEL_STUCK` class and the `CORR_DEBUG_TOKEN` secret. Old bookmarks land
  on Platform → Stack Health; the bundle's SUPPORT.txt points there and to the support bundle.
  `update.sh` names a leftover `CORR_DEBUG_TOKEN` line and any old session directories
  (`data/api/debug`, `data/debug`) with their size and the command that removes them; it deletes
  nothing. The router's flow-decode and trap-community cases moved, unchanged, to
  `vector-router/tests/flows-decode.yaml`.

---

### 2026-12

#### Incidents and repeated faults (owner decisions, 2026-12-27)
- An alert of severity "warning" is stored as a **medium** incident. It was stored as "info". The incident's timeline
  keeps the reported word. Tickets, notification thresholds and Iris triggers behave as before. An open "info" incident
  becomes medium when its warning comes again.
- An incident without an owner shows the queue that looks after it, **Network Operations**. It is a fallback, not an
  assignment: the owner stays "Unassigned" until a person assigns one.
- The assessment counts **separate occurrences** of a fault: a new one starts only after a recorded recovery and 30 minutes
  without the fault. A standing fault that is logged every hour counts once. The title reads "Repeated fault — cause unknown".

#### What many failed objects have in common (off by default)

- **One cause for many lost tunnels.** The engine can say what the failed objects of a case need in common: a transport, a device, a
  port, a site or a controller. What needs what is data with a source for every row (`dependency_table.json`), so there is no rule per
  outage and no provider name. It answers beside today's result, in the log only, and decides nothing (`CORR_SHARED_CAUSE_SHADOW`, off).
- **SD-WAN over SNMP or over the manager, each complete by itself.** Edges are read for their tunnels, their connections to the
  controllers and their routing sessions. While a manager lists a device, everything about that device comes from the manager;
  otherwise everything comes from SNMP. The two are never mixed for one device. IOS XE answers these tables from 17.6.1a.
- **An edge's own log line keeps both ends of a lost tunnel**, and the transport of a lost controller connection
  (parser `2026-12-30-sdwan-syslog-ends`).
- **More wordings of a lost tunnel are read, and the edge's own message about its routing session** (OMP) with a controller
  (parser `2026-12-30-sdwan-bfd-omp-text`). IOS XE edges write the tunnel message only after `alarms alarm bfd-state-change syslog`
  (17.6.3 and later). Without it, on an installation without a manager, their lost tunnels are seen from the far end or by polling.
- **The BFD trap of an IOS XE edge is read** (`ciscoSdwanBfdStateChange`, parser `2026-12-31-cedge-bfd-trap`): the tunnel with both
  ends, both transports, and why it failed. Cisco renumbers its fields between releases, so it is read by the order that the MIB
  states. The controller named in the other SD-WAN traps of these edges is read too; it was shown as the hex of its bytes. Built
  from Cisco's published MIB files for 17.9 to 26.1. No trap of a real device has been read yet.
- **A controller that refuses an edge is not called down.** An SD-WAN edge keeps the reason of every lost connection to a
  controller, and over SNMP Correlix now reads it. When a certificate or an identity was not accepted, the circuit carried the
  packets of both sides: the case names the certificate, of the controller or of the edge, and clears the circuit and the
  controller. It counts only when it is newer than the loss. Built from Cisco's MIB files, not checked against a real refusal.
- **A lost WAN circuit is told apart from a dead WAN port.** When one site loses the tunnels of one transport, the case names the
  transport at that site if the port is up, and the port if it is down. Before, it named neither.
- **A lost SD-WAN tunnel is found when the edges are only polled** (`CORR_POLLED_TUNNELS`, off by default). Cisco edges keep a
  history of their tunnels, and Correlix now reads each loss and return from it over SNMP, with both ends, both transports and the
  edge's own time. Before, an installation without traps and without syslog got no event for a lost tunnel, so no case opened.
- **A tunnel that worked before an outage no longer speaks about the outage.** Every state "up" of a tunnel or a controller
  connection now says when it was read. Before, a reading up to a minute and a half old could clear the transport that had just
  failed. A session that disappeared while its table was read is no longer taken for one that an operator had shut.
- **Versa SD-WAN is read from syslog and traps** (parser `2026-12-31-versa-sdwan`): lost and restored paths with both sites and
  both circuits, a branch that a controller lost, WAN ports, next hops, BGP and IPsec. Many lost paths make one case that names the
  circuit, the port, the site or the controller. Equal circuit names at two sites are never taken for one transport. Lines that Versa
  Analytics sends on belong to the device they name, inside the tenant of the sender. Built from Versa's public pages and MIBs; no
  message of a real device has been read yet.
- **Prisma SD-WAN links are read from traps, with the WAN network at both ends.** The network has one name at all sites, so a
  network that is lost everywhere names the case. A private circuit that reaches no data center is recorded and blames nobody:
  the trap does not say which end failed. Built from public documentation; no real ION device has been read yet.
- **New integration: Prisma SD-WAN, by its cloud controller.** It is a complete route of its own for a network that sends no
  traps. Each poll reads every link with both ends, the WAN network at each end and whether it was switched off, and the devices
  and events. The same outage gets the same case on both routes, and a link that both report counts once. It signs in with the
  client of a read-only service account. Built from the published interface; no real tenant has answered yet.
- **A controller call that is repeated after an error sends its question again.** Until now the second attempt of a sign-in or a
  query by POST went out empty and failed, so one short error of a controller cost the whole poll.
- **vManage alone now finds a lost transport.** Its events of a lost tunnel name both ends and both circuits, and the connector
  dropped them: one lost transport became a separate tunnel case for each edge. The events now carry the tunnel, so the same outage
  gets the same case as from the devices' own logs and traps. A tunnel that was built on demand and ended for want of traffic is
  no loss on this route either.
- **The syslog readers need half the memory.** A pattern that repeats "any letter" kept every alphabet of the world in memory for
  each repeat. The patterns of all vendors together now need 106 MB for one copy of the reader instead of 205 MB before this
  release. A device or user name with letters outside ASCII is no longer read by the few patterns that name letters explicitly.
- **A trap costs less to read**: its fields are looked up once, a status it does not carry is not searched for, and a rule that
  looks only at the type of a trap is asked once for each type.
- **Palo Alto SD-WAN tunnels are read with both ports.** Correlix reads the PAN-OS system log and traps: tunnels, SD-WAN
  interfaces, ports, BGP, monitors of static routes, Panorama and power. The two firewalls of a tunnel give it one identity,
  also when one of them is a redundant pair, so many losses on one port make one case. Losing Panorama is never a cause.
  Built from public documentation; no message of a real firewall has been read yet.
- **A Palo Alto line without a host name belongs to its sender.** The date inside the line was taken for the host name.
- **Versa Director is read by its published API.** The connector used other URLs, other fields and a sign-in that Director refuses, and
  it could not see a recovery, because Versa keeps the word "down" in the name of an alarm that ended. It now reads the alarms and
  the list of appliances, and alone it names a lost circuit as the devices do. A user name is needed also with an OAuth client. An
  answer in another format is an error and no longer looks like "no alarms".
- **A case is never named after the server that passed the message on.** A manager or a log server could give its own name to the
  device that a shared-cause case is about. Ports are now also told as the device writes them (`GigabitEthernet2`, not `gi2`).
- **FortiGate SD-WAN is read from syslog and traps** (parser `2026-12-31-fortinet-sdwan`): lost and restored IPsec tunnels with both
  gateways and the WAN port, SD-WAN health checks, WAN ports, and BGP neighbors. Many lost tunnels make one case
  that names the hub's or the branch's WAN circuit, the port or the device. A shortcut that ends because nobody uses it is no fault, and
  the loss of FortiManager is not a network outage. A trap names no WAN port, and cannot tell a dial-up tunnel that failed from one that
  ended on purpose, so it proves less than syslog. Built from Fortinet's public pages; no message of a real FortiGate has been read yet.
- **One case for one outage, named after its cause.** When many tunnels are lost within five minutes and all of them need the same
  WAN transport, there is one case, "WAN transport biz-internet is down", with every loss in it. The same holds for a site, a device or a
  port. It is marked suspected or likely, never confirmed, and it is over only when every lost session is back. Off by default
  (`CORR_SHARED_CAUSE`).
- **A lost tunnel recovers by itself in a report.** One tunnel of an SD-WAN edge that came back used to count for all tunnels of
  that edge.
- **A title says only what was measured (engine 3.23.0).** "CPU use rose" is now "CPU utilization increased", "Sustained high CPU
  utilization" or "Packet loss …; CPU saturation suspected", with the value, the usual value, the duration and the impact under it. A
  CPU increase of one device opens no case by itself; it joins a case that has a fault. An unstable tunnel or BGP session "flapped 3
  times in 8 minutes" only when the count and the time were recorded, and is "suspected instability" otherwise.
- **Losses that name only the device are no flapping tunnel.** Several tunnels lost in one outage, told by records without the tunnel,
  were counted as one tunnel lost again and again. They are counted apart now (`corr_session_losses_unnamed_total`).
- **An unstable tunnel recovers in the report,** and the report says whether it is up, down or unknown. A closed case says when and why
  it closed, apart from why it has no ticket. Cases closed by an older engine say that the reason was not recorded.
- **A fault that lasts can keep its case open.** A quiet case closed after 15 minutes, also when its tunnels were still down. With
  `CORR_HOLD_WHILE_DOWN` (off) it stays open while the network still reports something down that the case lost.

#### The audit trail loses no entry to a slow disk, and can be read in full (tracker 566)

- **An entry whose write was not confirmed is written again, once.** The trail gave each entry one attempt of five seconds. On a slow
  disk a commit can take longer and still succeed, so "failed" said nothing about the outcome. The entry now keeps its id and is written
  again until the database confirms it or says that it is there. Entries given up are counted and logged one by one
  (`netops_audit_lost_total`, `netops_audit_retry_pending`). An action that requires its entry first (reveal) still fails at once.
- **A platform administrator or a SIEM can read the whole trail again.** `GET /api/audit` without `system=hide` had no index across
  tenants and answered 503 after 10 seconds, even for one row. Migration `0094_audit_ts_index.sql` builds it at the next start;
  on a large trail that start takes longer.

#### A BGP peer that was never up opens no case after an api restart (tracker 544)

- A controller reports only the new state of a session, and the connector forgets its history with the api process. The first report of a
  peer that was never up then read as "session down". The engine now asks its own memory of the peer and the device's count of times up.
  A session that was up before, or whose past nobody knows, still counts as down.

#### Correlation — what opens a case is always decided by the significance registry (tracker 520)
- The setting `CORR_SIGNIFICANCE` is removed: logins, small CPU changes and other activity no longer
  open cases on any installation. A line for it in `.env` is ignored. Open cases get one new version.
- Changed policy: events at warning open a case when together they complete a known fault pattern,
  for example spanning tree changes with addresses moving, or two vantage points that see the same
  slow path. Such a case is under watch; nothing about its cause or severity is assumed.
- A gateway takeover or a spanning tree change alone is an event, not a case. A message the device
  itself rates critical, such as root guard, still opens one.

#### Reports name sources and readings the way an engineer does

- A controller is named by its product (vManage, Catalyst Center), not by the id of its integration.
- Measured values are rounded: one decimal, or two significant digits below 1.
- Alert texts apply the number formats of their rules: "memory 4.12%" and "expires in 5d 3h", not "0.0412" and "442800".
- One change of state is no longer described as flapping. Titles read "loss or change".
- The label of a resource reading no longer names memory when only CPU was read.
- The case page shows the same state word as the document ("Partly recovered"), also for a closed case.
- When the router reports a recovery and the controller does not, the report says exactly that.
- A router that reports under its hostname and under its inventory id is counted as one source of evidence, not as two.
- Sections 1, 3 and 6 of a report name the same place and the same state as its first page.
- The case page prints hostnames in the report's sentences, as the PDF and the ticket do.
- The PDF service starts its browser with itself. Closing the page during the first export could block every PDF for 20 seconds. The service uses about 150 MB more memory while idle.
- A ticket names the devices that failed. It could name another device of the case that only had an event in the same minutes.
- The path drawing and the reasons on the RCA page print hostnames, like the PDF. Links to cloud logs still use the engine's own id.
- A closed case no longer reads "Eligible for a ticket", and an owner without a confirmed fault is a possible owner.
- One case has one possible cause, one owner and one number of affected devices. The path panel and the troubleshooting page
  repeat the report. They said "packet loss" for a lost controller connection, which no check had measured, and named a vendor as
  owner where the report names none.
- The time panel no longer says that a suspected fault was "isolated" or who owns it. Without an established fault it says so.
- The time panel and Iris read the fault from the evidence, as the report does. After a restart they went on suspecting a link
  fault that the report had ruled out.
- The printed document uses the report's own sentence about the place everywhere. For a restart, a CPU reading or a changed session
  its later sections still spoke of "the origin of the failure" and of a "failed component".
- The case page counts the devices of the failure the report speaks of. Before, every device with an event in the case counted, and
  a session that was down before the failure could name the affected device. A count of small events affects no device.
- The topology section calls a device with an event "a device of this case", no longer "affected". When a case has more than three of
  them, the device with the most serious evidence is drawn first; before, the device that failed could be left out.
- A page no longer says "A measured path is attached" below "No trace is attached to this case". A trace that a check made later is
  not drawn as the path of the case; the document already left it out.
- The narrow case panel shows all its content. Tickets, evidence cards and times stood partly outside it.

#### What may confirm a fault (engine 3.22.0)

- **One device is one source.** Its log, a trap, a poll and its controller's report are the same device speaking. Together they no
  longer confirm a fault. `CORR_ORIGIN_OBSERVER` is on by default; `0` brings the old counting back.
- **Load confirms nothing.** Traffic volume, a busy port, processor load and memory use support an explanation. They confirm only a
  signature that is about that load.
- **The same port, or the other end of its link.** Errors on another port of the router no longer confirm a link fault. The far port
  counts when the inventory names both ports of the link. A lost routing neighbor is confirmed by no port reading.
- **Two BGP events confirm each other only when they are about one session** and each router names the other.
- **Nothing disappears.** Cases, events and the leading explanation stay. The verdict is "suspected", and the report says which of the
  reasons above applies. Five signatures can no longer reach "confirmed" with what is collected today: slow internet provider, IS-IS
  neighbor, moving MAC address, local DNS resolver, and access point join. `confirmability.py` names what each would need.

#### Checks that are slow again and again (engine 3.22.0, off by default)

- **`CORR_INTERMITTENT_RISE=5/10`** turns on a second rule for a trial: five slow results in the last ten open a case, although the path
  was never slow three times in a row. The rule for a slowness that lasts is unchanged. The case says "in 5 of its last 10 answers".
- **A response-time budget is a limit.** An answer that stays above the budget a person stated now opens a case at warning too. Before,
  on a path whose answers vary a lot, it stayed an event because the rise was not unusual enough. No check has a budget by default.

#### Open cases after an engine restart (engine 3.22.0)

- **An open wireless case keeps its number** when the engine restarts or a partition moves: access points, controllers, radios, WLANs
  and BSSIDs. Before, new evidence opened a second case and the first one stayed open until it was closed as orphaned.
- **A case that cannot be continued is said so**: `corr_open_cases_not_restored_total{reason=…}`, `/healthz`, and a log line with its
  number. That is a case about wireless clients alone (they are personal data and are not stored), one with too many objects, or one
  over the limit. A case that got no new evidence after the restart is named too: it reads "open" until the daily sweep closes it.

#### One claim about the place of a failure, on every surface

- **The location is the report's claim everywhere.** It is **verified** only by the denying device's own record, or by a handoff that
  the independent evidence itself names; **suspected** where the evidence points; otherwise **unknown**, with where it was observed. The
  document, the troubleshooting page, the case path, the overview panels, the printed fallback and the ticket print the same sentence.
- **Removed: "the issue localizes to this routing adjacency".** The path view took the first routing event of a case for the failure. In
  a case about an SD-WAN edge it named a BGP session on another router that had been down since before the case.
- **An older condition on another device never leads a case,** however few sessions the failure beside it has. It is kept as a separate
  finding, with the time it began.
- **"Break here" needs a verified location.** A confirmed fault alone shows "Possible break here". With no known location the path is
  drawn without a mark. "Located at X by independent evidence" is gone: two sources confirm a fault, not where it began.
- **Troubleshooting:** "Breaking at" is replaced by **Location** (the report's words) and **Layer with a problem now** (what an
  evidence lane finds on the case's device at this moment).
- **Sentences follow the record.** Lost control connections and BFD sessions are named as that, not as a lost site. An event that does
  not record the new state reads "Unknown", and claims neither failure nor recovery. An unknown cause forecasts no recurrence.

#### Checks: how much slower is slow (engine 3.21.0)
- **A small rise in response time opens no case.** A path that always answers in 3 ms made 4 ms look like a fault. An answer now counts
  from 2 ms or 3 % above the usual time, whichever is larger. The event stays, with the measured time, the usual time and the minimum,
  and a small rise that lasts is marked as such. Failed checks, loss and a check's own response-time budget are judged as before.
- **A check can say what sort of path it crosses** (`latency_profile` in `/api/dem/targets`: `lan`, `wan` or `internet`). In a data centre
  1 ms counts; to a public service it takes 5 ms. Correlix does not guess it from the address. There is no field for it on a page yet.
- A path that is slow every other minute, and normal in between, opens a case less often than before. It stays visible as an event.

#### Checks: what a failed check may say (engine 3.20.0, rules revision 7)
- **A slow check that answers faster again is over.** Where only a rise is a fault (response time, errors, CPU, memory, temperature),
  a value below the usual one now ends the episode. Before, it kept the slowness open and it could be reported as lasting.
- **One failed check names no cause.** A failed ping used to read "IPsec tunnel down" or "possible internet provider". A cause
  now leads only when an event of its own supports it. Without one the report says "cause not determined" and names the next test.
- **When every check of one place fails together, the report says so**: "8 checks from site-a failed at about the same time", with
  the new suspected cause "Shared failure on the checking side". It needs at least three targets, so give each place a control target.
- **A check of a private address never points to the internet provider.**
- **A slow or lossy path is lasting only when results in a row show it.** Two bad results far apart are no longer one fault of
  two minutes, and a path that becomes faster opens nothing.
- **Each Digital Experience check runs once.** The api ran them beside the prober, so each result was stored twice.
- **A check result that is not accepted at once is tried up to three times.** It was dropped before.

- **What joins, supports and confirms a case** (engine 3.20.0, the catalogue part waits for the owner's approval).
  A login, a traffic change or another routine event still joins a case, but no longer joins two cases into one, continues
  a case or names it. "Likely" needs a second, independent observation that is related to the first: three readings
  of one device, or an unrelated device at the same site, stay "suspected". Errors on another port
  of the same device no longer confirm a link fault. Traffic volume gives no direction between two devices, and sources that disagree are shown as
  conflicting evidence. A direction learned from one tenant's data is used for that tenant only. A confirmed fault says what its two
  sources have in common. **Operators:** `CORR_FLOW_DOMINANCE` is gone; a value left in `.env` does nothing. A case that a
  routine event used to hold together can now appear as two. The number of confirmed faults can go down.
- **What each fault signature needs and may claim** can be printed (`signature_readiness.py --contract`), and the coverage matrix
  has a table by part of the network. No part is validated on a live network yet (`docs/design/signature-coverage-matrix.md`).

- **RCA fixes from the first real lab reports** (engine 3.19.0). A recovered case keeps its confirmed fault in the ticket decision. A fault that
  came back and failed again reads "Failed again". A partial recovery names the check that came back, the path it used and the component whose
  recovery is not verified; a CPU reading or a login is no longer counted as a recovery. Checks of one address in different networks, schedules,
  resolvers, sites or targets never share a failure or a recovery. A hot transceiver alone claims no rising errors. A closed case offers no
  ticket. The troubleshooting page prints the report's headline and proof instead of "High confidence", and the case card no longer prints its
  headline over the facts in a narrow panel. **Operators:** record ids of checks that carry a target, schedule or network change once.
- **The "Full RCA" link of a ticket, message and page now opens the case.** It pointed to `/app/correlations/<id>`, an address no page answers. The
  link uses `RCA_BASE_URL`, or else the address of the report links (`REPORT_PUBLIC_BASE_URL`). When neither is set, the link is left out.
  A changed address updates no open ticket.
- **An alert that is still firing when its maintenance window or snooze ends is now notified**, once. Before, the pause was judged only when the
  alert first fired, so such an alert was never delivered (`docs/design/port-alarm-visibility-2026-12-26.md`).
- **A failing check now says when it recovered** (engine 3.18.0, owner approved). After three healthy results in a row the engine
  stores one recovery for that check: same place, target, protocol, port, site and network. A missing result is no result: it starts the
  count again, and a check that goes silent while it fails is reported as "present state unknown". Set with `CORR_CHECK_RECOVERY_INTERVALS`
  (default 3), `CORR_CHECK_FLAP_FAILURES` (3) and `CORR_CHECK_FLAP_WINDOW_S` (1800). The collectors send the check interval.
- **Service restored is not component recovered.** A passing check no longer ends the case of a link, session or tunnel that has not
  reported its own recovery: traffic may use another path. The report reads **Recovery: Partial** and says both. The
  summary for managers says the same. **Behaviour change:** such a
  case stays open, and its page is not resolved automatically, until the component reports for itself.
- **One optical reading names no part.** Low receive light no longer reads as a dirty connector: it has its own signature, "Low receive
  light with rising bit errors". The report shows the lane, the value and the limit when the device states them. A dirty connector needs an
  inspection result, a broken fibre a fibre test, and an MTU fault a failure that depends on packet size. One port reading also no longer
  suggests a wrong frequency, a filter loss or a patching mistake: each port signature needs the event it is named after. The other signatures
  were checked for the same mistake: `docs/design/physical-cause-claims-2026-12-26.md`.
- **A check is one service, not one address** (engine 3.17.0). A trace of TCP/8443 no longer confirms a fault for a
  failed TCP/443, and a success on one port is no longer the recovery of another. The report names the tested service, and
  shows a trace of another service as context only.
- **The path that counts is the one the check had when it failed** (engine 3.17.0). When traffic had already left a router
  before the check failed, that router's fault stays suspected.
- **No cause is named from checks alone.** Loss and slow answers are the symptom. The report also no longer says "no impact" beside
  recorded user errors, no longer offers "the certificate expired" as the cause of itself, and shows measured values.
- **The panel beside the report repeats the report.** It worked out cause, owner, scope and evidence again from raw rows, and could say "Only
  probes saw this" beside a router's own event. The PDF no longer names a confirming pair for a suspected fault, or prints the engine's rule text.
- **First checks for MTU, switch stacks, anycast gateways, service insertion and SD-WAN transports** speak about that technology.
- **CI runs the engine's seven ClickHouse tests**, on a throwaway server. A failed engine test now leaves a record with
  its seed, versions, output and a repeat run.

- **A failed check no longer confirms a fault when its own path or origin is in doubt** (engine 3.16.0).
  The case stays suspected, and the report says why, when recent traces of the check took different ways,
  or when the checking point also fails toward several places that no reported fault explains.
- **The report names a runner-up as the possible cause only when its required evidence was seen**, and it
  names every source that reported the symptom. Six cloud events have plain names.
- **The first view of a report says what is established**, in one line: events only, fault suspected or
  confirmed; location verified or not; cause confirmed or not.
- **Eleven fault signatures can now match real events** (engine 3.15.0, owner decision). WAN edge
  congestion, cloud region degradation, local DNS resolver failure and TLS certificate faults were corrected;
  seven more read cloud events the collector already sent. A count (rejected flows, blocked requests,
  fewer routes) can suggest a cause and never confirms one. Azure ExpressRoute ARP recovery is no longer
  reported as a BGP session coming up. Results: `docs/design/w1-and-signature-corrections-results.md`.
- **A check joins the network path it measured.** Before, no real check ever did, so a fault on that path
  stayed suspected. More faults can now be confirmed. Packets dropped by the site's own port no longer
  confirm the internet provider.
- **An incident report no longer contradicts its own evidence.** The confidence sentence uses the numbers
  of the evidence appendix. A failure that was seen directly ("IPsec tunnel down") is the fault, and is no
  longer also offered as its possible cause. A ticket names the affected object whatever its kind: cloud
  circuits, access points, routing sessions and sites were missing, so tickets for them were held as
  "no affected device". **More of these cases can now open a ticket.**
- **A report says "current state unknown" when later records could not be read**, and an expired certificate
  counts as a failed check. Large reports are built faster: half the time of the previous version for 500 events.
- **An upgrade that only rewrites ticket text no longer updates every open ticket.** Real changes still do.
- **Sixteen first steps corrected.** Free DHCP addresses no longer count as proof that requests do not reach
  the server; RADIUS advice starts with the authentication method; a change at the same time is a lead, not a
  cause; lower traffic or more errors is a sign, not proof, of an effect on users.
- **A failed TLS check says what is wrong with the certificate**: expired, not valid yet, wrong name, or
  untrusted. A DNS check records which resolver it asked.
- **A fault is confirmed only by two observations that are related to each other** (engine 3.14.0, owner
  decision). A shared label, an inferred route, or a strong link between two other events of the case no
  longer confirms. Two cloud tunnels are no longer treated as one device because their ids start with the
  same word. Reports and tickets read cases stored by an older engine with the same rule. An access point
  event could stop the engine cycle; it no longer does. Every open case is written once more after the
  upgrade. Results: `docs/design/weak-link-confirmation-results.md`.
- **Section 2 of the RCA no longer says that no check covered a case whose first page names one**, and
  packet loss is no longer listed as "slower than usual". The report, its path view and the case page
  use one sentence for the location: "Observed at X. The origin of the failure is not verified."
- **The appendix of the RCA report is written in plain words** (possible causes, check locations,
  abnormal observations) and no longer prints internal names such as `cloud_control_plane`.
- **Iris chooses its next check from the matched signature, not from the words of its sentence**
  (`ai/signature_routes.go`). Rewording a signature can no longer move or remove a check, and a DNS
  fault no longer leads to the interface check because its text contained "link".
- **The topology page now words a case from the same evidence as the report.** Before, it left
  out recoveries after the case window and the measured path, so it could name another fault. An
  event the engine did not relate to the fault can no longer become the headline.
- **Every signature's text was rewritten for the engineer who acts on it** (153 signatures, enabled and disabled). A step names the object, the state to read and what each result means; the first step never changes the network; no sentence says evidence was seen when the signature only expects it. 64 of the 418 old steps could never appear in a report, among them all three OSPF steps. The catalogue version moves to `cat-054cedbf9397`; matching and verdict rules do not move (`test_signature_wording.py`, `old_wording.py`). Audit: `docs/design/signature-wording-audit.md`.
- **Five signatures that could never match now can**: routing instability, DNS impairment, tunnel MTU, SD-WAN tunnel degraded and Wi-Fi channel congestion. New events are derived from telemetry already collected: repeated BGP or tunnel loss (`bgp_peer_flap`, `tunnel_flap`), a link held above 90 % (`if_util_high`), a slow name lookup (`dns_latency_high`) and a busy Wi-Fi channel (`wireless_channel_util_high`). All five stop at "suspected". `CORR_DERIVED_EVENTS=0` turns off the flap and link-load events. `signature_readiness.py` prints, per signature, what is still missing.
- **The event inventory is checked against the code that emits events** (`test_emitted_kinds_drift.py`). Eleven events that were already emitted were listed as uncollected.
- **One writer for the RCA first view (`internal/casebrief`), used by the page, PDF, tickets, chat, pager and Iris.** It states what happened, on which object, the current state, the measured impact and one first check with its team, from the case's own evidence; cause and confidence words come only from the claim model. `narrate()` and the per-surface copies are gone. Without the report the page says nothing is confirmed. Configured credentials are masked before ticket or Iris text is written. `u_correlix_owner` is unchanged.
- **Measured network path in RCA section 6.** A stored trace is used only when the tenant, the check's location, the target address and the time all match. The last hop that replied is never blamed; a block is claimed only from a device's own deny record for the same connection. No ingest path produces such a record yet, so "Block verified" is covered by tests but does not appear on live cases. Needs `FEATURE_PATH_GRAPH`.

- **Tests: the live ClickHouse check is opt-in, and CI runs its queries** (owner decision 2026-12-23). A plain `go test` on a deploy host used to find the running ClickHouse container and query it. It now runs only when `TIMEINTEL_LIVE_CH_CONTAINER` names a container, and fails if that container does not answer. Every time-intel backfill query now runs in CI against a throwaway ClickHouse, which it did not before (`TestTimeIntelBackfillQueriesInClickHouse`).

- **The RCA report and page recommend a ticket exactly when the ticket policy would open one** (governance policy 3, P3-1). `rca.TicketFacts` is the one builder of the ticket policy's facts; the sweeper, the policy preview and the report's recommendation all read it (the report used a second severity rule and could say "Hold" on a case the sweeper opens). The RCA page reads `decision.ticket_recommended` and its reason instead of "Open P2" for every confirmed case, and names no ticket priority. The open threshold reads "affected entity named", not "customer-facing evidence required". Report snapshots regenerated: P-3335CF, P-D96E4C, P-3E0400.

- **One severity in the report, the ticket and the page, and it does not depend on the cause** (owner decision 2026-12-23). `internal/rca/rca_case_severity.go` is the one incident-severity rule; tickets now use it instead of their own looser copy. **Behaviour change:** a suspected case that several evidence classes on ONE device reported is now capped at high, so under the default policy it no longer opens a ticket. **Exception:** errors measured in real traffic (`lb_5xx`, `app_error_rate_high`) keep their own severity even from one source; before, the cap was lifted only when the fault was confirmed as well, so it could never apply. Slow responses, 4xx, one unhealthy target and traffic-volume changes do not lift the cap.

- **Incident priority: a business priority beside the technical level (shadow).** Without measured customer impact there is no automatic P1: the business priority stops at P2 and says why, while the technical level stays as it was. Impact comes from the RCA report's own computation. Stored with its policy revision (migration 0093); no page, ticket or alert reads it yet.
- **The correlation scorecard gauges have values again.** The Iris scorecard sampler's two ClickHouse queries did not ask for `FORMAT JSON`, so every pass failed to decode and the gauges, and the alert that reads them, stayed empty. Both queries now ask for it; a test checks that they do.

- **ws 8.23.4 and 7.5.16 (CVE-2026-162252, CVE-2026-162253) and js-yaml 4.3.3 (CVE-2026-162278), all HIGH.** Patch releases in the frontend's test tools (ws) and in the docs portal's build tools (both). None of them ships in a product image.
- **Docs portal: domutils 4.1.2 (CVE-2026-145164, CVE-2026-145165, both HIGH).** npm overrides lift domutils, css-select (7) and htmlparser2 (12) together. No cheerio release supports domutils 4; the portal uses cheerio only in the blog plugin's feed writer, and the blog is off. The portal is a build-time tool: none of these packages ship in a product image.
- **RCA claims C4-4c-2: the Iris panel words cases by their Fault claim.** The live-state card shows confirmed faults, suspected and not confirmed (`faultCounts`; an older saved answer with tier counts only never shows a confirmed fault). The hypothesis and investigation traces use one heading, `iris/engineVerdict.ts`, that reads `engine.fault` and never the tier alone. Section titles read "Active incidents to action", because the list also holds confirmed faults.
- **RCA claims C4-4c-1: Iris's incident lists and counts word the Fault claim, never the verdict tier** (governance policies 2 and 4). The active-problems and time-window reads select `fault_claim`; `ai.Problem.Fault` / `FaultState` / `FaultLabel` read it fail closed (a confirmed tier without a recorded confirmed fault is "Suspected"). The answer's `counts` gains `confirmed_fault_count`, `suspected_fault_count` and `observed_fault_count`, `current_state` gains `confirmed_fault`, `suspected_fault` and `observed_fault`; the tier counts stay and still rank the queue. The top-incident answer re-reads the leader as a single case. The hypothesis trace's engine note names the fault. backend-ci now runs the root package's `…InClickHouse` integration tests, which no workflow ran before.
- **RCA claims C4-4b-2: Iris words certainty from the claims, never as a percentage** (governance policy 4). The problem prompt carries a `headline:` line (the case's `CaseClaims.Line`, or `ClaimsUnreadLine` when the claims cannot be read) and labels the tier `verdict tier:`; `problemClosingInstruction` takes the claims (cause established · confirmed fault · nothing established). `get_problem`, `get_rca_verdict` and `get_confidence_breakdown` repeat the headline; ranked hypotheses read "candidate cause (unconfirmed)"; the agent doctrine tells the model to repeat the headline verbatim. `ProblemExplanation` gains `headline`; `confidence` stays in the API and is now empty. ChatOps shows `Status: <headline>` instead of `Verdict: X (82%)` and `Likely cause: …`. `internal/noclabel/confidence.go` (`LevelFor`, `PhraseFor`, `ConfidencePhrase`, the four phrase constants) is deleted; `IsContextStory` moves to `context_story.go`. New guard `internal/rca/rca_claims_phrase_guard_test.go`: the cause phrases may be spelled only in `rca_claims.go`, and no backend file formats a case's `Confidence * 100`. Includes C5 (#649), whose ticket text this guard also covers.
- **RCA claims C4-4b-1: Iris never states a confirmed fault's cause as fact.** Iris's honesty gate and cause rules now read the case's claims instead of its verdict tier. When two independent sources confirmed the fault but nothing established why, Iris may say the fault is confirmed; a sentence naming the cause as fact is removed and the removal disclosed. A confirmed tier whose claims cannot be read is treated most strictly. Only a confirmed root cause over a confirmed fault lets a cause stand, and no case reaches that today.
- **RCA claims C4-4a: Iris carries each case's claims** (governance policies 2 and 4). The problem Iris explains, its RCA result and its replay cases now carry the case's claim set — fault, location, mechanism, cause and the headline — read from the same row as the verdict and dropped whole when anything in it is unknown. A cause counts as established only over a confirmed fault. Nothing Iris says changes yet; C4-4b moves its wording onto the claims.
- **RCA claims C5: ticket and chat text from the claims** (governance policies 2 and 4). `rca.PathView.Claims` (not serialized) carries the claim set; `buildTicketPayload` copies the claims version, headline key, `Headline.Line()`, the Fault and RootCause states and the named cause onto `ticketing.Payload`. `internal/ticketing/claims.go` renders `FaultWords` / `CauseWords` / `ClaimsLine` / `LeadLine`, fail closed (no claims or an unknown state → at most a suspected fault, cause not determined; a cause stated as fact only with a confirmed fault). ServiceNow/Jira description and update note, Slack, Teams and PagerDuty use them; no confidence percentage anywhere; PagerDuty drops `confidence` and adds `headline`, `fault`, `cause`, `claims_version`; Jira adds a `fault-<state>` label. `Verdict` stays the tier and the priority input. The claims are in `PayloadHash`: one update per claims change, and one re-note per open ticket at rollout. Tests: `ticketing_claims_test.go`, `internal/ticketing/claims_test.go`, `rca_headline_line_test.go`.
- **RCA claims C4-5: dashboards say "Confirmed fault", never "Confirmed RCA".** Command Center, Correlations, the Overview and Front Page, the path banner and the time view word each case from its Fault claim: confirmed only when two independent sources measured the fault, and never a confirmed cause or location. A confirmed verdict tier without that pair reads Suspected. Correlations filters by `?fault=` (old `?tier=` links still work). Stats add `open_suspected_fault`, the summary `suspected_fault` and `observed_fault`; the path view and time view add `fault` (the path view's `verdict` stays the tier, which ticket policy reads).
- **RCA claims C4-3: the case list states each case's Fault claim.** `/api/correlations` returns `fault` (observed, suspected or confirmed; confirmed only when the engine recorded a confirmed fault for a confirmed tier) and accepts `?fault=`. Stats add `open_confirmed_fault` and `confirmed_fault_7d_pct`; the summary adds `confirmed_fault`. The tier counts keep their meaning. One SQL expression drives the counts and the filter, proved equal to the Go reader in ClickHouse.

- **The RCA report states the stored reconciled recovery past the later-evidence edge** (TRACKER 555). When `rca.ReadLaterRecoveries` declines an expired read, `buildRcaReport` reads the case's stored reconcile (`storedRecoveryFor`, the caller's scope, this case version only) and `BuildReport` replaces the "no longer kept … not known" sentence with a dated, attributed one ("While they were kept, Correlix reconciled this case on …") and carries the fields on `states.recovery_stored` (with the provenance class of each time, from `timeintel.ClassOf`). The report's recovery state, incident state, times, phases, claims and decision are unchanged; the stored row is never used inside the horizon, when the slice itself confirms recovery, or when it is for another tenant, case or version, unreconciled, or inconsistent with the slice. Reports inside the horizon are byte-identical.

- **The RCA report counts wireless clients only from their own failure evidence** (governance policy 6 W2/W5, TRACKER 554). The correlation engine writes a new `counts` column on `corr_objects` (`{"rev":1,"wireless_clients_confirmed":N,"wireless_sessions_unattributed":K}`, each count only when above zero, `'{}'` = not measured): a client is counted when a client or session node of the case carries its own onboarding failure, never from association to a failed access point, and a session-scoped identity (randomized MAC, or none stated) is counted apart as a session, never as a client. The count is a union over the object's versions, so a closing version keeps clients the window aged out. It is outside every hash; ENGINE_SEMVER does not move. The report's impact table gains **Wireless clients affected**, read fail-closed (another revision, a zero, a negative or fractional value, or an unknown key reads as not measured). The synthetic example case no longer states "~184 active sessions" as users. **Migration:** the api adds the column (`ALTER … ADD COLUMN IF NOT EXISTS counts`) at start; deploy the api before the engine, which inserts with `input_format_skip_unknown_fields=1`.
- **RCA claims C4-2: the engine records each case's Fault claim** (`fault_claim` on every `corr_objects` and `corr_current` row, persist and heartbeat touch). `src/correlation/claims.py` mirrors the Go claim model line for line and is checked against the same parity fixture. When the blob size cap shortens the stored ranking, the row states the claim of the stored blob, which is what the report reads. No version, hash or replay pin moves; ENGINE_SEMVER is unchanged.
- **RCA claims C4-1: the case list can carry the Fault claim** (governance policies 2 and 4). `corr_objects` and `corr_current` gain `fault_claim` (`''` = not recorded), converged on older installs and copied by the reconciler, its repairs and the orphan-close janitor. `rca.FaultFromProjection` states it fail-closed: a confirmed tier is a confirmed fault only when the engine recorded the claim, because the seed verdict floor can keep the tier at confirmed without an independent pair. One parity fixture binds the engine (C4-2) to the report. No reader or writer uses it yet.
- **Deploy no longer warns that VictoriaMetrics runs an old config after every rules change** (TRACKER 556). `scripts/mounted_config.py` honours a new `com.correlix.config-reads` service label that lists the files a service reads from its config mounts; `victoria` declares `vmscrape.yml`, the only file it reads from the shared `src/config` mount. A stale or incomplete label is a fatal input error, never a silent narrowing. Adding the label recreates `victoria` once, on the next update.
- fix(deps): docs portal: parse5 7.3.0 → 8.1.1 (CVE-2026-133245, denial of
  service via a malformed Unicode surrogate; Trivy HIGH, blocking). There is no
  7.x fix, so an npm override lifts parse5 (and parse5-htmlparser2-tree-adapter
  to 8.0.2, which must match it) past cheerio's and hast-util-raw's ^7 range.
  The docs portal builds, and npm audit reports no high or critical finding.
  Build-time only; nothing ships in the product image.

- feat(rca): the RCA page reads the server's claims (governance policy 2,
  C3).
  - The headline phrase, its level and the "(unconfirmed)" secondary line are
    the report's own, so the page and the PDF say the same thing.
  - "Confirmed" on the page is the Fault claim, the recorded independent pair,
    not the page's count of evidence streams.
  - Without claims the page says at most "Confirmed fault — cause not
    determined.".
  - The reading guide no longer defines "Confirmed cause" as two sources.
  - Parity tests read the Go source.

- feat(rca): the report gate checks the report's wording against its claims
  (governance policies 2+4, C2-2). Any of these holds the report at draft:
  - the headline is not the claims' own;
  - cause, localization or independence wording goes beyond its claim;
  - a closed case without recovery evidence is worded as recovered.

  Hedged or negated sentences, impact sentences and partial recovery counts
  are exempt. A confirmed tier recorded without its pair and coverage is a P2
  warning. A validation report held at draft keeps its validation class. Four
  older gate codes gain the tests that name them.

- fix(rca): a confirmed fault is never worded as a confirmed cause
  (governance policy 2, C2-1).
  - **Before:** the RCA report's cause phrase came from the engine tier, and a
    confirmed tier read "Confirmed cause". That tier means two independent
    sources saw the same FAULT, not why it happened. A confirmed tier with no
    recorded pair (P-D96E4C) was also worded "confirmed by independent
    evidence", "localized" and "High".
  - **Now:** the phrase is the claim model's headline: "Confirmed fault —
    cause not determined.", with any possible cause on an "(unconfirmed)" line.
  - Every sentence reads the claims. A confirmed tier without its pair is
    worded as suspected, and "localized" appears only when the Localization
    claim holds.
  - Decisions (escalation, ticketing, ownership, report type) are unchanged.
  - `ReportPolicyVersion` → `rca-policy-2026.12.21-claims`.
  - The five owner-reviewed snapshots are updated (P-D96E4C is the only change
    of meaning).

- fix(ui): the problem panel's Identity card is now a NOC "Reference" card.
  It shows the P-XXXXXX Problem ID (search and Iris resolve it; the copy
  button copies it), the matched fault pattern in words ("None…" instead of
  "undetermined"), and the version as the analysis revision. A separate "For
  Correlix support" card holds the full ID, the engine version (build hash as
  secondary text), the catalogue and the topology snapshot.
  - The incident panel shows the INC-XXXXXX handle.
  - CopyButton mounts its hidden select-fallback text only when the clipboard
    API is missing, so select-and-paste no longer duplicates the value.

- fix(alertwebhook): a vmalert resolve is delivered only on a validated
  recovery (governance policy 1, P1-5 PR 6). vmalert reports "resolved" as
  soon as a rule stops matching, which also happens when its series stop.
  - The receiver now holds every resolved notification (in memory, bounded
    at 5000).
  - `RunRecovery` probes each held alert with the shared catalogue every 30 s
    (32 probes per tick, rotating) and delivers it after two consecutive
    validated ticks. The resolve carries the trigger's identity and
    vmalert's endsAt.
  - A re-fire of a held alert clears the hold and pages nobody.
  - No catalogue, a manual rule or a failed probe hold. A restart or an
    eviction leaves the page open.
  - Metrics: `netops_alert_webhook_resolves_held`, `_oldest_seconds`,
    `_resolutions_total{reason}`, `_resolve_withheld_total{reason}`,
    `_recovery_probe_total{outcome}`, `_held_evicted_total`,
    `_held_refired_total`.

- fix(bgpwatch): a down peer that vanished from the report stays held
  (governance policy 1, P1-5 PR 7). Its state was dropped, so a later
  measured "up" had nothing to resolve and the page stayed open forever. The
  open set is bounded at 5,000 per tenant (oldest evicted, counted and
  logged); new counters `peer_down_unreported_total`, `held_peers_evicted_total`.

- fix(cloud): an open cloud-monitor alert resolves only on a measured
  recovery (governance policy 1, P1-5 PR 1). firing → no_data / error /
  resource gone used to dispatch a resolve; it now HOLDS (nothing sent, alert
  open, `unobserved_since` recorded, reason says recovery not verified). The
  monitor record gains `alert_open`, written with the verdict in one store
  write (`SetOutcome`); a legacy record in `firing` is treated as open.

- feat(ticketing): operator resolve (governance policy 1, P1-3).
  `POST /api/tickets/links/resolve` (infrastructure:write; own tenant only,
  another tenant's link is a 404) queues one resolve with basis `operator`,
  the person from the token, a required reason (≤ 500 chars) and what they
  checked (`service_restored` | `component_recovered` | `not_verified`). The
  request and the delivery are audited under the person's name. Migration
  0091 adds `basis` and `reason` to `ticket_audit_log` (rollback included).
  The worker now refuses an `operator` resolve that names no person or reason.

- fix(alerts): an open alert resolves only on a validated recovery
  (governance policy 1, P1-5 PRs 3+4). The engine resolved every alert whose
  series left the result: data stopping, and the tracker-368 site fold, closed
  PagerDuty incidents. Now alerts/recovery.go asks alertrecovery.Decide.
  - A held alert stays active as `state: unverified` (unobserved_since,
    recovery_reason). It sends nothing, keeps its notified record and
    episode, and a re-fire does not page.
  - It resolves after two consecutive validated probes.
  - A deleted rule, or a device seen in inventory and then deleted, ends it
    as no_longer_monitored.
  - `src/config/alert-recovery.json` covers all 205 shipped rules (177
    recovery, 25 presence on pushed series, 3 manual); the coverage test
    gates it, plus the Helm copy.
  - New metrics: netops_alert_unverified, _unverified_oldest_seconds,
    _resolutions_total, _resolve_withheld_total, _recovery_probe_total,
    _recovery_catalogue_loaded/_rules.
  - UI: a "Not verified" count, and "No longer observed since … — recovery
    not verified".

- feat(alertrecovery): the shared decision for when an open threshold alert
  may resolve (governance policy 1, P1-5 PR 2; no behaviour change yet).
  `Decide` returns keep, hold, resolve or close, always with a reason:
  absence, a failed or skipped probe, an evaluation error and a manual rule
  all hold, and only two consecutive validated clear ticks resolve. The
  per-rule catalogue (presence / recovery / manual; a rule with no entry is
  manual) is loaded fail-closed. Design: `docs/design/alert-recovery.md`.

- feat(timeintel): the seven MTTR provenance classes and the one mapping
  that assigns them (governance policy 5, P5-1; nothing reads them yet).
  telemetry_verified / externally_measured / operator_confirmed feed three
  separate MTTRs; administrative, inferred, estimated and unknown feed none. A
  ticket resolution, case closure, last anomaly or quiet-window end is never a
  restoration; imports keep their class only with a verifiable origin.
  Frontend mirror checked against the same fixture. Design:
  `docs/design/mttr-provenance.md`.

- fix(rca): expired later evidence is never read as "no recovery" (TRACKER
  555). The read of recoveries after a case's window searches
  `netops.corr_signals` (kept 30 days); past that edge it came back empty and
  the report and time view said "no recovery evidence". `rca.ReadLaterRecoveries`
  is now the one way to make that read. It declines without querying from
  `window_end + 30 d − 1 d` (judged at the read clock), and the reconcile phase
  uses the same margin. The report states that the evidence is no longer kept.
  The time view shows the answer reconciled while it was kept
  (`from_stored_reconcile`, `reconciled_at`; caller's tenant, same case version),
  or reports `later_evidence_expired`. The resolution gate and priority facts
  hold.

- feat(reliability): the three MTTRs kept apart (governance policy 5, P5-4).
  A recovery duration counts only when its end is a measurement of its own
  family: service and component times must be `telemetry_verified`, and
  `ttr_recovery` must be `operator_confirmed` or `externally_measured`. A
  manual entry without an actor, or an import without provenance, feeds no
  MTTR and is counted in `recovery_unverified_excluded`. The rollup adds
  `recovery_by_family` (telemetry / operator / external), and
  `metrics.ttr_recovery` is now the operator family alone. The scorecard card
  becomes "Median operator-reported recovery time", and the trend draws
  service restoration as its own line with the same rule.

- feat(reliability): recovery coverage (governance policy 5, P5-3 PR 3).
  Every case gets exactly one reason its service restoration was or was not
  measured (`timeintel/coverage.go`; `measured` or 12 exclusions), stored with
  its snapshot. `recovery_coverage` (eligible, measured, component_measured,
  excluded by reason) is on the reliability rollup, each owner domain (with
  `service_recovery_p90_ms`) and each trend bucket. The scorecard adds a
  "Median service restoration time" card that says on how many incidents it
  was measured and why the rest were not, a "Service restoration p90" column,
  and the explain topic `rsc.service-restoration`. TRACKER 555 records the
  live view's >30-day later-recovery gap.

- feat(timeintel): recovery reconcile phase (governance policy 5, P5-3 PR 2).
  Each queued case is answered once it is final (a day after its window),
  from its own evidence at its own tenant's scope, via `rca.CaseRecoveryOf`,
  and re-folded, so fleet rollups now carry `ttr_service`. Expired evidence is
  stored as `evidence_expired` (`later_horizon_passed`, `object_gone`,
  `archive_gone`) and never read as "no recovery". A failed read stays pending
  with capped, jittered backoff. A tenant mismatch is refused. New metrics are
  `netops_timeintel_recovery_*`, with three warnings (`TimeIntelRecoveryBacklog`,
  `…ReconcileFailing`, `…TenantMismatch`) and the runbook
  `docs/runbooks/recovery-reconcile.md`. `chschema.CorrSignalsTTLDays` names
  the 30-day TTL, and a test pins it to init.sql.

- feat(timeintel): stored reconciled recoveries, part 1 (governance policy 5,
  P5-3 PR 1). Migration 0092 adds `incident_recovery` (FORCE RLS) and two
  snapshot columns, `window_end` and `recovery_reason`.
  `timeintel/recovery_store.go` has mem and PG backends. The backfill fold now
  reads each case's stored recovery, but only one computed for the same
  persist, and queues every other case. Nothing is reconciled yet (PR 2), so
  no figure changes. Rollback:
  `migrations/rollback/0092_incident_recovery.down.sql`.

- feat(timeintel): an incident's outage time comes only from the RCA's own
  reconciled recovery (governance policy 5, P5-2). The time view reads the case
  as the report does and calls `rca.CaseRecoveryOf`. New stamps:
  `first_observed`, `service_restored` (verified end to end only),
  `component_recovered`, and `last_observed`. A closed case without a
  restoration gets `last_observed` and is no longer read as recovered. New
  metrics: `ttr_service` and `ttr_component`. Every metric and lifecycle row
  names its provenance class. The response carries a `recovery` block.
  Calculation version `ti-2`; ti-1 rows stay readable with no re-backfill.
  The Time Impact card says when only components recovered.

- refactor(rca): a case's recovery is computed in one place,
  `internal/rca/rca_case_recovery.go` (governance policy 5, P5-2 PR 1).
  BuildReport's slice split, recovery reconciliation and time fields moved
  there unchanged; the golden snapshots are byte-identical.
  `rca.CaseRecoveryOf(meta, signals, later, laterUnread, now)` returns
  exactly what the report states: onset, recovery, service verification,
  component recovery, incident, recovery basis and duration. It is the time
  view's source in the next PR. A parity test on 1500 random cases and the
  P-3335CF / P-D96E4C fixtures holds it to the report.

- feat(timeintel): the seven MTTR provenance classes and the one mapping
  that assigns them (governance policy 5, P5-1; nothing reads them yet).
  telemetry_verified / externally_measured / operator_confirmed feed three
  separate MTTRs; administrative, inferred, estimated and unknown feed none. A
  ticket resolution, case closure, last anomaly or quiet-window end is never a
  restoration; imports keep their class only with a verifiable origin.
  Frontend mirror checked against the same fixture. Design:
  `docs/design/mttr-provenance.md`.

- fix(topology): controller-sourced SD-WAN facts stamped a BFD session's REMOTE
  site-id on the reporting device (internal/ctloverlay), so on a hub-and-spoke
  overlay every spoke grouped under the hub's site and the hub under a spoke's.
  The row's site-id now goes on the peer entry (OverlayPeer.SiteID), where
  topology.InferOverlay's peer vote already resolves each device's own site
  (conflicts → unknown). Verified against the lab edges' configured site-ids.

- feat(ticketing): resolution gate (governance policy 1, P1-2). A PagerDuty page
  resolves only when the case's own report says `recovered` and monitoring
  `completed_no_recurrence` (`internal/ticketing/resolution_gate.go`,
  `caseRecoveryVerdict` in the owner's scope). Bounded reads; distinct
  idempotency key; metric `netops_ticketing_resolve_recovery_validated_total`.

- **fix(ticketing): a closed object never resolves a page; the close note says
  "no longer observed", never "cleared" (owner governance policy 1).**
  `CloseActionFor("pagerduty")` is now `""`; `DecideCloseAction` returns
  `CloseReasonRecoveryNotVerified` (counted:
  `netops_ticketing_close_recovery_not_verified_total`). `CloseNote.Text` and the
  Slack/Teams follow-ups say the case closed because its evidence went quiet and
  recovery was not verified (Teams accent warning, not good). The worker delivers
  a `resolve` only with payload `resolution_basis` = `recovery_validated` |
  `operator`; anything else, including resolves queued before the upgrade, is
  audited `refused_recovery_not_verified` and never retried. Tests:
  close_silence_policy_test.go (quiesce and cap eviction never resolve; six basis
  cases) + close_test.go updates; 12 mutants killed. Tracker O11 rewritten.

- fix(ticketing): no automatic P1 while customer impact is unknown (governance
  policy 3). `ticketImpactUrgency` escalates urgency only; impact rises only from
  the policy's explicit mapping. New `Payload.PriorityBasis` (SNOW description,
  PD custom_details; excluded from `PayloadHash`); ServiceNow updates never send
  `impact`. "customer-facing" wording on the affected-entity gate renamed.

- feat(rca): RCA v3 E6 PR 2 — the RCA report reads the per-hypothesis evidence rows. Each
  hypothesis gains `evidence` {`supporting`, `contradicting`, `rules_out`: [{signal_id, kind,
  entity, ts, clause, weight, of}], `outside_window`}, resolved only against the case's own
  scoped signals; absent when the engine wrote none (never "none found"). The corr_evidence read
  now carries the owner clause (`tenant_id = '<owner>'`) beside the caller's row policy, and Go
  drops any row stamped with another tenant. Hypothesis rows stay out of the timeline fold, so its
  counts do not move. §3a: `rca_hypothesis_evidence_isolation_test.go`. 7 mutants killed.

- feat(rca): canonical claim model (governance policies 2 and 4, C1). The RCA
  report JSON gains `claims` (version `claims/1`): fault, localization,
  mechanism, root cause, observation, recovery, service and case, each with
  its basis and evidence, and a headline generated from them ("Confirmed fault
  — cause not determined." for a confirmed fault with no causal evidence).
  Additive; no wording changes yet. Design: `docs/design/rca-claim-states.md`.

- **fix(rca): traffic volume is a recovery indicator, never service verification
  (RCA v3 R2d).** `rcaEvidenceScope` gives `passive_flow` its own `traffic` scope
  (was `service`) and puts self/lab/debug probes (`isDebugProbe`) in `component`.
  `RecoveryAssessment.Traffic` / `states.recovery_traffic` takes part in the
  incident gate but not in `ServiceVerified()`; a traffic fault is answered only
  by traffic evidence; an end-to-end check covers a component's missing clear
  only up to the check's own recovery. Residual wording, the P1 action, the NOC
  "Traffic (indicator)" row and the HTML row speak of traffic, never of checks.
  Snapshots: the two phase-1 JSON snapshots gain `recovery_traffic`
  (`not_applicable`); no reviewed wording changed.

- feat(correlation): RCA v3 E6 PR 1 — per-hypothesis evidence rows in `corr_evidence`
  (`subject_kind=hypothesis`, roles supports / contradicts / discriminates; no migration), behind
  the default-OFF output switch `CORR_HYPOTHESIS_EVIDENCE`. New `scoring.explain_template` (same
  predicates as `score_template`; parity pinned over the 294-snapshot corpus) and
  `hypothesis_evidence.py` (≤ 8 ids per clause and role, true count in the note, never the nil
  UUID, unresolved and catalog-mismatch counted). Metrics `corr_hypothesis_evidence_rows_total`,
  `…_unresolved_total{role}`, `…_catalog_mismatch_total`, `…_build_errors_total`. No hash, semver
  or decision moves. `test_hypothesis_evidence_e6.py`: 17 tests, 11 mutants killed. Go reader
  and UI follow (PR 2, PR 3).

- fix(rca): RCA v3 R2b — monitoring judged from evidence. `internal/rca/rca_monitoring.go`:
  `PlanMonitoring` (same recovery split as the report and `FaultStates`, now shared:
  `caseRecoveryEvidence`), `MonitoringPlan.RecurrenceQuery` (owner `tenant_id`,
  `ingest_ts ≤ now`, `(min(window_end, T), T+W]`, non-clear, ≤ 500 rows; never feeds
  the faults), `assessMonitoring` → `active` (until T+W+5 min) | `completed_no_recurrence`
  (every faulted device's `collector_target_up` up at every step AND no recovered fault
  back after its own recovery) | `recurred` | `not_verified` (+ `states.monitoring_basis`).
  The server reads them before `BuildReport` (`rcaMonitoringEvidence`: devices resolved
  to exactly one of the OWNER's devices, `vmRange` in the caller's metric scope; the
  library list reads nothing). Summary/NOC/decision/HTML/drawer/case view say the new
  outcomes; the `"completed"` comparisons (a value never set) are fixed.
  Tests: `rca_monitoring_test.go` (17-case table, plan/report parity, SQL, faults
  unchanged; mutation-checked), §3a `rca_monitoring_isolation_test.go` (two orgs,
  same-named device; own-only, 404, `as_tenant`, platform principal),
  InvestigationDrawer + rcaCase vitest.

- fix(timeintel): RCA v3 R2c — MTTR counts only measured recovery. `TimeMetric` gains
  `start_source`/`end_source`; one pure rule, `timeintel.RollupDurations`, used by BOTH
  rollup builders (snapshot `SummariesFromSnapshots` and the live cold-start scan): no TTD,
  and no duration whose END was inferred or synthetic (legacy rows without a source drop
  their recovery, which was always the inferred window-end proxy). Inferred START (first
  signal) still counts. `ReliabilityRollup.inferred_recovery_excluded` counts the left-out
  cases. Read-side only: no calc-version bump, no backfill. Bottleneck copy → "No longer
  observed (case closed; recovery not measured)". UI: Time Impact "No longer observed after
  X; recovery not measured"; Scorecard "N cases only went quiet — not counted".
  Tests: RollupDurations table (8 cases), sources stamped, legacy rule, live-scan and
  snapshot builders, §3a per-tenant excluded count; vitest for both cards; mutation-checked.

- fix(correlation): RCA v3 E2 — on-path attribution obeys the object's caps. The attribution's
  own gate never saw `engine._cap_verdict`'s object-wide caps, so `data_class=lab` gave a
  confirmed attribution on a suspected object. `path_attribution.cap_to_object_caps`
  (downgrade-only, `object_cap` key only when applied → uncapped blobs byte-identical) runs
  after the caps in `run_window`; the chosen path, ranking, hashes and row are unchanged; the
  live on-path lift is kept. No flag, no ENGINE_SEMVER bump (attribution is outside every hash;
  a bump would re-version open objects and disturb the significance soak). Go: the report applies
  the same caps to rows written before (`capToObjectCaps` from the object's evidence_missing).
  Tests: `test_path_attribution_object_caps.py` (lab symptom/fault/both, live lift + no new key,
  object unchanged with vs without the cap, downgrade-only), `rca_path_attribution_cap_test.go`;
  mutation-checked.

- fix(correlation): RCA v3 E5 — roles in the blast radius. `ObjectSnapshot.affected()`: a
  `device`-typed node of a routing-session kind (`engine.SESSION_KINDS`, id '{device}:{peer}',
  IPv6 peers included) → `routing_sessions` + its router → `devices`; wireless buckets
  `access_points` / `wireless_controllers` / `radios` / `wlans` / `bssids` (clients and client
  sessions never listed, §8). Projection only: node keys, content/material hashes and
  hypotheses are unchanged (asserted), no ENGINE_SEMVER bump (the significance soak is
  untouched). Ownership seed maps `routing_sessions` → DEVICE. Readers are bucket-specific; the
  router now counts in device blast radius, ticket scope, topology anchors and Iris device
  filters. Tests: `test_affected_roles_e5.py` (all eight session kinds × IPv4/IPv6, router
  once, non-session device and interface unchanged, wireless buckets, clients never, no hash
  moves, seed map); mutation-checked.

- fix(rca): RCA v3 R6 — no unmeasured "healthy" on the fault path. `path_view.go` `buildPath`:
  the edge to the probe destination is `edgeStateInto(state)` (degraded) when no locus is
  grounded (the whole probed path, measured bad; the `src->dst` annotation never reached the
  `src~dst` edge, so it was drawn up/green) and `unknown` after a locus (never tested on its
  own); the vantage node's role is `vantage` (neutral) instead of `observed` (green ok).
  Tests: `path_view_untested_test.go` (both shapes + a no-healthy/no-observed sweep; mutants
  killed), `rcaPathToView.test.ts` (vantage not ok, unknown edge never up). Docs: topology canvas.

- fix(rca): RCA v3 R5 — check results say what they measured. New `rcaProbeOutcome(kind, metric,
  value)` (`internal/rca/rca_probe_outcome.go`) classifies each active-check result failed /
  degraded / info (loss fails only at 100 %; an unknown kind is info, never a failure); the same
  table is `probeOutcome` in `rcaDocument.ts`, pinned by matching tests on both sides. The probe
  summary gains `degraded` and `http_errors`; `impact_synthetic` gains `degraded` (overall impact
  still `detected`); the `synthetic_failure_rate` measure is replaced by `synthetic_checks_failed`
  (a count) plus `synthetic_http_errors`, `synthetic_loss_peak`, `synthetic_latency_vs_baseline`.
  Severity basis, semantics, NOC affected axes, key facts ("Check results"), the HTML report and
  the next actions (degraded → compare with baseline) follow. Which probe rows count is unchanged.
  Owner-reviewed snapshots regenerated (P-3335CF: 2 failed + 1 degraded, its `probe_loss` carries
  no value; P-D96E4C: degraded). Every mutant killed (12 Go, 3 vitest).

- fix(rca): RCA v3 R2a — service restoration only on service evidence.
  `RecoveryAssessment.ServiceVerified()` (incident recovered AND service-scope
  evidence took part); `times.service_verified`; without it the recovery basis,
  decision reason, phase (`recovery`, not `service_recovery`), the restoration
  milestone label, the NOC row and the UI timeline say "service not verified".
  The `closed_while_monitoring_active` gate now applies to closed incidents only:
  a recovered case inside its window was marked draft (engine closes at 15 min,
  window runs 30). Owner-reviewed snapshots gain only `service_verified: false`.

- fix(rca): the repeat-offender count (owner D3) reads only the case owner's
  history — `RecurrenceQuery(tenant)` adds `tenant_id = <the object's own>`; a
  platform operator's cross scope had summed every tenant's identical cause on
  a same-named device (§3a). Test: `TestRcaRepeatOffenderCountIsTheOwnersForAPlatformOperator`.

#### Default-detector seeding runs under its own time budget

- Found on the lab deploy of #597: the first seeding pass shared the processors config write's 15 s context, ran out
  half way and failed the first write; the periodic pass a minute later finished correctly (global 50, each tenant 40,
  130 rules written). Seeding now has its own 2-minute budget (`processorsSeedBudget`) and the write a fresh 15 s.

#### Case priority: session facts (tracker 551, step 3c, shadow)

- `priorityeval.sessionFacts`: other path up for BGP (another established peer the fault does not name; none when no
  peer is established), SD-WAN BFD tunnels (`controller_bfd_down` only; several down at 2+), controller connections
  (OMP peers). Read per tenant over 15 min in the owner's metric scope (`prioritySessions`); a failed read leaves all
  open (`fact_read_failures_total{source="sessions"}`). Unknown never becomes "no".
- Tests: unit (peer named/unnamed, own session back, other device, two devices, IPsec, tunnel entity, counts, level
  moves), root scope + partial-read refusal (mutation-checked).
- Alert-born incidents: `priorityeval.Incidents` assesses active `DeviceUnreachable` / `SiteCollectionLost`
  incidents (incident.Query gains SourceType, SourceIDs, Active; paged past ClampLimit's 500). Device role facts;
  recovered only when `collector_target_up` reads the device answering now. `priorityeval.Sources` combines cases and
  incidents; one failing listing no longer stops the other (`source_failures_total`). roleFacts no longer needs a
  timestamp. Tests: unit, root listing/scope, Postgres filter (ANY of text[], RLS).

#### Hiding rules on the change ledger and Iris egress (decision 12 revised, PR 4)

- `processors.Masker`: a workspace's enabled pattern rules (redact_pattern) applied to any text or JSON value through
  the pipeline's own Go sweep; field rules excluded. Bad JSON is an error, never passed through.
- `/api/changes` (list, by id, diff values) and Iris's change rows apply the LEDGER OWNER's rules to actor, summary,
  before/after (`changeapi.Caller.Hide`); unreadable rules → 503.
- Every model call (`egressCtx`): community scrub, then the caller's workspace rules (every workspace's for a
  cross-tenant caller); unreadable rules or a body that cannot be masked → the provider gets `{}`.
- §3a: only the data owner's rules apply (an exact-text rule of another workspace would confirm its value); platform
  rules read under both "" and "global". Tests: masker unit, changeapi, root isolation (ledger, Iris rows, egress,
  cross caller, fail closed), mutation-checked.

#### Incident priority: the evaluator (RCA v3 R4, tracker 551 step 3, part 1)

- `internal/priorityeval` runs the rules over whatever a lister names, with facts a gatherer reads in the subject's own
  tenant. A failed read is never written; a level rises at once and falls only after 10 minutes lower; only the
  automatic columns are written, and only on a change or every 15 minutes; caps of 500 subjects, 100 per tenant and
  45 s per tick are counted (`netops_case_priority_eval_*`). Not wired yet: nothing runs it.

#### Incident priority: the evaluator runs over open cases (tracker 551 step 3, part 2)

- The api's `case-priority` worker sets each open case's automatic priority every minute, in shadow (nothing shows or
  sends it yet). Cases come from `corr_current` (open, unmerged, no fixtures, no time window); each is read in its own
  tenant's scope, a platform case by id at the cross scope, and a case naming another tenant is refused.
- Faults and recovery use the RCA report's grouping (`rca.FaultStates`, new): a fault counts as recovered only on its
  own later recovery. Operator shut only when every observation says `link_cause=admin`; planned only under a
  maintenance window for every observation's device. The rule questions are not read yet and stay open.
- `casepriority.RulesRev` (`2026-12-19.1`) is written with every level; a test pins `rules.go` to it.
- Device role answers "hub, core or data center", "distribution switch" and "connects the site to the WAN" where the
  role settles them (strong/medium classification of the fault's one device, the case owner's devices only); a WAN
  edge's hub question stays open. Failed reads: `netops_case_priority_eval_fact_read_failures_total{source="roles"}`.
- A link-down on a confirmed WAN interface answers "is this a WAN link" and "is another path up" (another confirmed WAN
  interface at the site or on the device reading up; "none" only when the whole known site reads down). Unconfirmed
  or unlisted ports, and failed reads (`source="wan"`), leave both open.

#### Secret and credential detectors on by default (owner decision 13, 2026-12-19)

- `processors.SeedDefaults` / `DefaultsMarker.SeedAll`: every workspace (platform `global` + each tenant) gets the 10
  secret/auth detectors as enabled rules on syslog, snmptrap, cloudlogs and security (+ applogs for the platform),
  once per `processors.DefaultsRev` (marker `processor_defaults.json` in the platform kv). Existing installs included.
  A detector already run on a lane in any state counts as present; deleted rules are never resurrected; an unreadable
  marker seeds nothing; the 200-rule cap is respected and reported.
- Runs before the processors config writer's first and periodic writes (a new tenant within a minute); one audit row
  per workspace (`SEED`, actor `system:defaults`).
- Guards measured first (`lab-state/evidence-2026-12-19-detector-guards.md`): ≈22 µs/event on the shipped Vector
  (worst case); 30 of 37,596 own app-log lines changed, all Kafka config-dump password keys.
- Tests: processors seeding (once, present/disabled, deletion, unreadable marker, cap, retry, isolation, compiles and
  hides), root wiring with audit rows and a later tenant, PG RLS seeding.

#### Provider-view data handling rules apply (owner decision 13, Q2, 2026-12-19)

- A platform rule (stamped `global` from the Provider view) now matches events with tenant `""` or `global`
  (`processors.tenantGuardVRL` / `tenantGuardEval`, through `internal/owner`); before, it matched only `global`, which
  platform devices never send, so saved platform rules hid nothing. Tenant rules are unchanged.
- Corpus cases I2–I4 run through the shipped Vector image and the preview; I2 fails on the old guard.
  Release note: saved Provider-view rules start applying after the update.

#### Data-handling rules have their own permission (owner decision 14, 2026-12-14)

- Every Processors route (list, read, preview, catalog, clone, history, create, change, delete) needs
  `sensitive_data:write` instead of `administration:admin` (`requireRuleEditor`). Read-level roles are refused too:
  a rule can contain the text it hides. Reveal stays at `sensitive_data:admin`.
- Upgrade without lock-out: at start, a saved role with `administration:admin` and no `sensitive_data` entry gets
  `sensitive_data:write` (never admin), logged per role. An explicit choice, including none, is left alone.
- Processors names the missing permission on a 403; the role grid labels the column "Sensitive data" with what each
  level allows.

#### Every reveal needs a reason (owner decision 14, 2026-12-14)

- `POST /api/pipeline/processors/unseal` refuses a missing, blank or over-512-character `reason` with `400` before any
  key is used, and records the attempt (`refused_no_reason`; the row names the value's tenant only when it is the
  caller's own). Line breaks and tabs are recorded as spaces; nothing is cut.
- `POST /api/quarantine/reattribute` takes the same required `reason` (moving events discloses them to a tenant),
  checked before the identity is resolved, and records it in the restore audit row.
- Sensitive Data Access shows "Refused — no reason given", and "Not recorded" for reveals made before the rule.

#### Incident priority is kept per case, and a person's choice is safe from the evaluator (RCA v3 R4/R10, tracker 551)

- Migration `0090_case_priority.sql`: `case_priorities`, `priority_changes`, `priority_rules`, all `tenant_iso`
  FORCE RLS, with a rollback. Store in `internal/prioritystore` (Postgres + file/memory).
- The evaluator writes only the automatic columns; a person's level needs the revision it read (stale → refused).
  History keeps both, with the class, role and width each change was made in.
- Nothing writes to it yet: the shadow evaluator is the next PR.

#### Incident priority: the rule core (RCA v3, 2026-12-14)

- `internal/casepriority` decides P1–P4 (or "not assessed") from how much service is lost and how widely, as a network
  engineer would. The RCA verdict and the reported severity are not inputs. A fact nobody could establish is named and can
  raise a case to P2 at most. Rules in `docs/design/incident-priority.md`. Not shown or sent anywhere yet.

#### Collection features always run (Features page removal, step 1; owner D1/D3, 2026-12-09)

- `featureflags.Spec.Fixed`: always on. Load writes `true` whatever was saved or installed; Set and Seed refuse
  (`ErrFixed`, PUT 409); the page no longer lists them. A saved record is kept so a one-release rollback restores it.
  An ignored "off" is logged and audited once (`feature_always_on`, `overrides.go`, notice key
  `feature_flags_always_on_notified.json`).
- Always on: SNMP polling, SNMP metrics, gNMI, vendor detection (safe since #522), tunnels, SD-WAN overlay, VRFs,
  NMS integrations, pipeline processors, active verification. Not yet: LLDP, CDP, optics, traps (wait for the rig
  run), path graph (feeds the engine's edge gate and needs `PATH_GRAPH_TENANT`), BMP (read by another container),
  run diagnostic commands (logs in to devices; moves with the device-login consents).
- NETCONF polling removed (D3): it only read an SSH banner on port 830. Collector, switch, compose and Helm values,
  `config.yaml` entry and the banner probe are gone; the `collector!="netconf"` exclusions in the rules stay for the
  series that age out.
- Sensors shows "Always on" for the polling collectors; only SNMP traps keeps a switch there.

#### Data sources clean-up, step 1 (owner, 2026-12-14)

- Deleting an SNMP profile asks first and says how many devices name it. It was one click.
- A tenant administrator no longer sees **Generate Config** (now **Set up a device**), which the server always refused them.
- `POST /api/discovery/refresh` ("Scan now") is platform-administrator only, as its card says; it accepted any tenant caller
  with infrastructure write, who could start the platform's scan.
- Docs no longer describe the removed monitoring switch or the old 5/15-minute device states.

- **Correlation engine keeps no log text (decision 12, tracker 549).** The generic device-alarm net, its three vendor-pack twins and the twelve port-lane rows no longer copy the line into `attrs.text` / `attrs.message`; controller signals drop `message`. `parser_rev` 2026-12-19-no-free-text-attrs. Guard: `test_no_signal_attr_carries_the_lines_free_text`. Rows stored before it lose both keys at every API read of a signal slice (`internal/signaltext`, in `loadCorrSliceAtScope` and the events feed; `TestStoredLogTextNeverLeavesThroughTheSignalReads`).
#### RCA: every fault needs its own recovery (RCA v3 R1, 2026-12-14)

- The report took the latest recovery on any of the incident's entities as the recovery of all of them. A recovery now
  closes only the fault it answers: the same entity, the same state (link, BGP, OSPF, IS-IS, tunnel, or the metric
  episode itself), seen after that fault. Equal timestamps prove no order, so they claim nothing.
- New recovery state `partial` (report JSON `states.recovery`, `recovery_component`, `recovery_service`), with a basis
  that counts the recovered faults and names the open ones. A consistency check refuses "recovered" with `partial`.
- The report now reads recoveries up to 24 h after the case window (`LaterRecoveryQuery`, the caller's tenant scope). The
  window ends at the last fault observation, so the usual recovery was never seen. A failed read is said in the basis.
- The recorded case P-3E0400 used to say anomalies continued "on the same component" after a recovery. They were other
  ports; its reviewed document now says 3 of 6 faults recovered.

#### Alerts, incidents and problems open in the Logs detail panel (owner, 2026-12-14)

- One shared panel (`components/event/RecordDetail.tsx`) for the three lists: header, actions, Overview and Technical
  Details tabs, cards, timeline. Problems rows open it instead of expanding in place.
- Timelines, notes and "muted by" show people's names. The API resolves them only for callers who may see usernames,
  and only for people of their own tenant.
- **Fix:** `high`, `medium` and `low` severities were coloured as Info in the shared severity scale. They are now
  Error, Warning and Notice.

#### A shorter License page that says what really stops (owner, 2026-12-14)

- **Administration → Workspace → License** is three blocks (summary, limits, what is included) and three dialogs
  (install, details, usage report). Choosing a file no longer installs it; the dialog first shows what the file says and
  warns when it has expired, ends sooner than the current one or names another customer.
- Wrong before: removing a license said "nothing stops collecting", while devices past the Community limit do stop being
  monitored; SIEM export and SCIM were ticked as included though neither exists; "Copy command" copied a sentence; a
  server fault read as a refused license. The server's post-grace texts now say that devices past the limit are not
  collected from.
- API: each entry of `features[]` in `GET /api/system/licence` has `available`, false for a capability this release does
  not have. Nothing else changed in the API or in what the license enforces.

#### Encryption and certificates on Stack Health (owner, 2026-12-14)

- New card on **Platform → Tools → Stack Health** (`encryption` in `GET /api/stack/health`, platform administrators only): one row per
  certificate Correlix's services serve, problems first. "No answer" (service down) and "No certificate" (service answers without
  one) are separate; the old page called both "No certificate presented". Encryption off is said outright.
- The dashboard's own certificate is now probed (`dashboard:443`) and alerted on at 21 days (`DashboardCertExpiringSoon`) and 3 days
  (`DashboardCertExpiryCritical`). Nothing warned about it before, and the installer's self-signed one lasts 365 days. The two
  internal expiry alerts exclude it, because their advice (reload the service) is wrong for it.

#### A login kept for the session goes to confirmed devices only (owner, 2026-12-14)

- "Ask once per session" used to send the kept login to any device of the workspace. It now goes only to a device
  whose current SSH key an administrator of that workspace confirmed; any other device asks each time and says why.
  This covers Connect, packet capture, diagnostics, TAC collection and manual verification.
- **Action:** a workspace that asks once per session should confirm its devices under **Administration → Discovery →
  Device Logins → Device fingerprints**. A typed login and the saved login work as before.

#### A device that hangs up on a password has refused it (2026-12-14)

- Some devices end the connection on a wrong password instead of answering. That now counts as a
  refusal: diagnostics, TAC collection and verification stop after it, and a login kept for the
  session is not offered to that device again. They used to go on and could lock the account. A
  capture still signs in once more after such a drop, so that its cleanup reaches the device.
- A login kept for the session is dropped after four refusals in all, not only after two in a row.
- A device login never shows when a value holding it is printed.
- nginx passes `X-Forwarded-Proto` to the device terminal, as it does to its streaming fallback.
- "Use my Correlix sign-in on devices" was built and is not shipped (owner decision).

#### Duplicate readings no longer raise the "events are being rejected" alert (2026-12-14)

- `CorrEventsDroppedRising` leaves out `series_cross_source_dropped`: the second copy of a reading
  that two collection paths both delivered, skipped on purpose. Every other drop counter still
  raises it. The count stays visible as `corr_series_cross_source_dropped_total`.

#### Diagnostics, TAC collection and manual verification ask for a login when none is saved (owner, 2026-12-14)
- A saved device login is used without asking, as before. With none, `POST …/protocol-diagnostics/collect`,
  `…/tac/escalate`, `…/tac/collect` and `…/correlations/{id}/verify` answer 409 `DEVICE_LOGIN_REQUIRED`. Send the same
  request again with `login: {username, password | key, passphrase?}`, or with `without_login: true` to go on without
  signing in. **API clients that relied on a run starting with no login must send `without_login`.**
- The login belongs to that one job and device. In `session` mode it is held like the one Connect and captures use.
- A verification run tries a typed login on one device at a time until one accepts it, and stops at the first rejection.

#### An administrator confirms device fingerprints (owner, 2026-12-14)

- `GET` and `POST /api/config/device-keys` list the SSH keys saved for a workspace's own devices and record which
  fingerprints its administrator compared (`internal/devicekeys`, `/data/device_keys_confirmed.json`). Confirming needs
  `administration:admin` and the elevation step where it is set up, repeats the fingerprints that were on screen (409 and
  nothing recorded if one differs), and writes one `ssh_host_key_confirmed` audit row for each device.
- A confirmation names one exact key at one address in one workspace. Removing a saved key removes it.
- The **Device fingerprints** card on Device Logins selects the devices that match a pasted `ssh-keygen -l` list and
  names those that differ. No connection needs a confirmation; a login kept for the session does (below).

#### A device login typed once per session (owner, 2026-12-13)
- Device sign-in has a third choice, `session`: a login a device accepted is held in the api's memory and shared by
  Connect and packet capture until sign-out, a session time limit, 12 hours or a restart. Keyed by browser session,
  person and the workspace that owns the device; refused without HTTPS; two rejections in a row drop it.
- New `GET/DELETE /api/devices/{id}/device-login` (the caller's own session only). The terminal's connect request takes
  `use_session_login`; the capture capability adds `login_source` and `login_kept`; terminal audit records add
  `login_source`.
- A terminal ticket is bound to the browser session that asked for it: it is refused once that session has ended.

#### A saved account for packet captures (owner, 2026-12-13)
- New workspace setting, **Device sign-in** on Device Logins (`GET/PUT /api/config/device-signin`): `ask` (the
  default, unchanged) or `saved`, with a separate account (`GET/PUT/DELETE /api/config/capture-login`) or the
  workspace's own device login. Changing either needs `administration:admin`; both belong to one workspace, with no
  platform default.
- `POST /api/devices/{id}/pcap` may leave `login` out when an account is saved. A typed login is never replaced by it.
  The capture list reports the account as `capability.saved_login`; the audit record adds `login_source`.
- The saved-login gauges and the unreadable-login alarm cover the new account.

#### A rejected device login is tried once and is not evidence (2026-12-13)
- Active verification: only a device that does not answer is `unreachable` and corroborates a fault. A rejected
  login, a changed host key or a command the device refused is `skipped`; it used to reach the correlation engine
  as HIGH device evidence for link and BGP faults.
- Protocol diagnostics, the state battery and TAC collection offer a rejected login once; each command signs in
  again, so they used to repeat it per command. A TAC collection then says why it stopped.
- Keyboard-interactive sign-in answers password prompts only: not a question shown on screen, not a request for a
  new password, and at most three times.
- Diagnostics and TAC collection now use the passphrase of a saved key.

#### Packet capture asks for the user's own device login (owner, 2026-12-13)
- `POST /api/devices/{id}/pcap` requires `login` (`username` with `password` or `key` + `passphrase`); without
  it the answer is 400. The login stays in memory for that capture and its cleanup, and is never stored, logged
  or returned. The audit record's `device_login` is now the device username.
- Captures no longer use the saved device login, and `PCAP_SSH_USER`, `PCAP_SSH_PASSWORD` and `PCAP_SSH_KEY`
  are removed; a value left in `.env` is ignored.
- A login the device rejects is offered once per capture, also not again for the cleanup: repeats lock accounts.

#### An alarm when saved device logins cannot be read (2026-12-13)
- New gauges `netops_device_login_store_up`, `netops_device_logins_saved` and
  `netops_device_logins_unreadable`, worked out on each scrape by opening every saved login. Counts
  only: no tenant, account or secret.
- New alert `DeviceLoginsUnreadable` after 10 minutes, and a new required deploy check, **Q13**.
  Before this, an API that could read no login at all passed every check.

#### An alert when devices stop accepting the saved login (2026-12-13)

- Every sign-in with a saved device login is counted by result (`netops_device_sign_ins_total`), and each device
  by its last answer (`netops_device_sign_in_devices`). No tenant or device name is in the metrics.
- New alert **DevicesRefuseSavedLogin**: more than half of the devices reject the login or present another SSH
  key for 15 minutes. Before, a password changed on the network showed only when a backup was missing.

#### The rights a packet capture needs are documented (2026-12-13)

- The guides said a read-only login is enough for packet capture. On most platforms it is not; the capture guide lists what each one needs, with the vendors' documentation as the source.

#### Iris action settings keep an early click (2026-12-13)

- A change made in the first moment after the settings appeared was undone when the form finished loading.

#### A finished capture is shown as a file to download (owner, 2026-12-13)
- The history row shows `GigabitEthernet2.pcap` with our own icon, a lens on a packet trace; selecting it downloads
  `<device>-<interface>-<UTC start>.pcap` instead of a name made of two ids. The guide explains how to have the
  computer open it in Wireshark directly. The icon is ours: the Wireshark fin is a registered trademark.

#### The deployment check raises two false alarms less (2026-12-13)
- **Q3** failed on any three rising lag samples, even a second's worth of events. It now fails only when the lag
  is also more than the engine read while it was sampled; an engine that reads nothing still fails on any growth.
- **Q12** gave its probe containers one name, so a slow probe made the next ones collide and the check said the
  front door refused a client. Names are now unique, a probe that did not run is tried again, and then reported
  as not judged, which still does not qualify.

#### Packet capture uses the interface name each platform expects (2026-12-13)

- Arista EOS `tcpdump` knows Linux names (`Ethernet28/1` is `et28_1`) and NX-OS `ethanalyzer` wants
  `front-panel ethernet1/1` or `mgmt`; both got the name the device reports. A vendor profile can now declare
  `pcap_interfaces`, and an interface it does not cover is a 400 before anything is sent to the device.
- The capture guide says that EOS and NX-OS captures see only packets to and from the CPU.

#### Packet capture on Cisco vEdge and Fortinet FortiOS (2026-12-13)

- **FortiOS** captures with `diagnose sniffer packet … 3`; Correlix turns the printed frames into a `.pcap`
  file, with the packet times the device prints. A row it cannot read fails the capture.
- **vEdge** captures with `tcpdump` in the interface's VPN, which Correlix reads from the device and does not
  keep. The result is a text file (`.txt`): vEdge prints packet headers only. The form says so before the start.
- Vendor profiles can declare `pcap_output` (`hex` or `text`) for a command that prints the packets itself, and
  `pcap_vpn_cmd` for a platform that needs the interface's VPN. List and status answers carry `format`.
- Neither command has run on a real device yet (tracker 546).

#### A finished packet capture is shown as Done and can be downloaded (2026-12-13)
- The server reports a finished capture as `stored`; the screen knew only `done` and showed it as
  **Failed** without a download. A test now holds the screen to the server's own status words.

#### Saved device logins can be read again (2026-12-13)
- Since the device login moved into the product earlier in December, the API built its login store before it
  had the encryption key. No saved login could be read or changed, so backup, sync, diagnostics, capture
  and verification could not sign in to devices. Nothing was stored unencrypted: the store refuses to save
  without the key. The server now has the key from the start and the store is not built without it.

#### Packet capture commands corrected (2026-12-13)
- IOS-XE: the template fetched a file nothing had written. The packets are now read with
  `show monitor capture NAME buffer dump` and converted to pcap (`internal/pcap/hexdump.go`, fuzzed). A dump
  with a missing row is refused, never stored as a shorter capture.
- NX-OS: `autostop duration` added; `limit-frame-size 0`, outside the documented range, removed.
- Junos: stopped with Ctrl-C at the end of the window; `size 1514` added.
- `pcap_start_mode` in a vendor profile says whether the start command waits for the capture. Correlix no
  longer waits a second time, and an exit status caused by the time limit is not a failed capture.
- New profile field `pcap_dump_cmd`; a profile whose capture has no time limit is refused at load.
- A command the device rejects fails the capture with the device's own answer.

#### Installer survives a port that is busy for a moment (2026-12-13)
- When a service cannot start because its host port is in use, `install.py` names what holds the port, waits
  up to 30 seconds for it to be released and starts again, at most three times. It used to stop at once and
  blame another process, also when the port was free again a moment later. A port that stays taken still
  stops the install, now with the holder in the message.

#### Packet capture signs in once (2026-12-13)
- All commands of one capture, its file copy and its cleanup share one SSH connection; each used to connect
  and sign in again. A connection the device dropped, or stopped answering on, is replaced. A command that
  may already have run is never sent again.
- `devicessh`: opening a command now ends with the connection and with the command's own time limit. The SSH
  library could wait for ever when the connection ended at that moment.
- A test keeps `golang.org/x/crypto/ssh` out of every package but `internal/devicessh`.

#### Active verification uses the device login (2026-12-13)
- Verification signs in with the login of the device's owner (Administration → Discovery → Device Logins).
  A login saved for verification earlier still wins until it is removed, so an upgrade does not change the
  account. `PUT /api/settings/verification` refuses the old `ssh_*` fields with 400; `clear_ssh` stays.
  The settings answer gains `device_login`.
- It runs on the shared SSH connection. Output cut short because the whole run ended is now marked
  truncated and no longer counted as evidence; before, only a per-command timeout was.

#### Device SSH — saved host keys belong to a tenant (2026-12-13)
- Host-key pins are keyed by (tenant that owns the device, address) instead of address alone. Two tenants
  at one private address no longer share a pin (§3a). Pins written before this still bind every tenant until
  that tenant connects with the matching key or removes it, so an upgrade never re-arms trust on first use.
- `GET/DELETE /api/devices/{id}/ssh-host-key`: read the saved fingerprint (infrastructure read) or remove it
  (infrastructure write, step-up where configured, audited as `ssh_host_key_forgotten` with the old key).
  On the device page: Overview → Saved SSH key.

#### Device SSH — one connection for backup, diagnostics and capture (2026-12-13)
- `internal/devicessh` gained `Connect` with `Exec`, `RunPrompt` (vEdge) and `FetchSCP`. Config backup,
  protocol diagnostics and packet capture had their own copies of the dial, login, host-key check and
  watchdog; they are now thin callers, keeping their command tables and size rules. The terminal shares
  the same host-key decision.
- A device that keeps sending past the size cap is cut off there; the call used to wait for its deadline.
- Unreadable host-key pins are reported as that in all of them, not as a changed device key.

#### BGP session history — the read was refused every time (2026-12-13)
- `bgpEventsSQL` aliased `argMaxIf(reason, …) AS reason`; ClickHouse refuses that (code 174, cyclic
  aliases), so the BGP page never had a stated reason or a case link since it shipped on 12-12 (nor the API `last_down`). The hermetic
  test pinned the text and passed. `internal/igpmon` now runs both its signal reads against a real
  server in the ClickHouse integration job.

#### ClickHouse — a refused read is not a rejected write (2026-12-13)
- `netops_clickhouse_write_outcomes_total` counted every statement, so two refused SELECTs paged
  `ClickHouseWritesRejected` ("rows are being refused"). It now counts writes only; failed reads are
  `netops_clickhouse_read_failures_total`, and both keep their class in `netops_clickhouse_failures_total`.
  A response lost half-way is now counted too; it was not counted at all.

#### Snapshot restorability — no false alarm after a restart (2026-12-13)
- The verdict on record is published at start, before the probe's random delay. The gauge read 0 for up
  to five minutes after every api restart and the watchdog sent "cannot be restored".

#### NETCONF reachability probe — leaves no error on the device (2026-12-13)
- It read the SSH banner and hung up, which the device logs as an error every two minutes. It now
  identifies itself and closes cleanly. Measured on one vEdge: 180 of 969 error lines in six hours.

#### Audit Log — user, role, sign-in method and tenant by name (2026-12-13)
- Records store `role`, `sign_in` and `client` at the time of the action: `audit.Stamped` wraps the store,
  so no writer can forget. Older records show the account's present role, marked `role_is_current`.
- `/api/audit` resolves user, tenant and device names inside the caller's scope, filters by `kind`,
  `account`, `result` and `routine` in the query, and hands the trail over with `format=csv|json`
  (bounded, formula-safe, itself audited).
- The page is rebuilt on the shared kit: server-side filters, row details with before and after values.

#### Snapshot schedule and retention — a deploy no longer undoes the page (2026-12-13)
- `apply-ism.sh` wrote "daily, keep `OPENSEARCH_SNAPSHOT_KEEP`" at every `compose up`. An update now
  repeats what the live policy holds and refuses to write when it cannot read it; the variable only
  seeds a new install.

#### SNMP traps — a BGP session that never came up is summarised (2026-12-13)
- One dead lab peer wrote 27,000 trap documents in three days. After six moves in full, repeats are
  counted and one report every 15 minutes carries `repeats_held` and `repeats_since`
  (`collectors/trap_loop.go`). Only `never_established` and `progressing` reports can be held, which the
  engine already sets aside; a new state, a new BGP error, session up and session lost always pass.
- Metric `collector_traps_held{reason="bgp_never_established"}`.

#### Watchdog — "OpenSearch REJECTED documents" means logs were lost (2026-12-13)
- The phone alarm fired every 20 minutes on a healthy cluster. `doc_status.4xx` also counts
  OpenSearch's index manager deleting config documents that do not exist (10 a sweep, each a 404).
- `scripts/stack-watchdog.sh` now confirms a rise with a Vector OpenSearch sink reporting documents it
  dropped, for up to five minutes after the rise. If that cannot be read, the rise still alarms and
  says it could not be checked. Proof: `tests/test_watchdog_doc_rejects.py`.

#### Audit log — it covers what a signed-in person does, and names them (owner, 2026-12-13)
- **Documents.** The audit middleware records any successful `GET` answered with an attachment, so a
  new download is covered without instrumenting it (`DOWNLOAD`). RCA reports, report artifacts and
  emailed report links served inline say so through `audit.SetNote`; handlers with a fuller record of
  their own call `audit.MarkRecorded`, which can never hide a change or a refusal.
- **Sign-in.** A refused password, MFA, LDAP or TACACS+ sign-in carries the reason and the account, only
  when the account exists; typed text is never stored. Refused SSO gets a record. Sign-out names the
  person and is no longer marked `deny`.
- **Grafana and NetBox.** nginx passes the page being opened to the gate (`X-Original-URI`), which
  records page loads only, once a minute per person and tool.
- **Packet capture.** A failed capture is recorded with who asked; start records say which device
  username was used, diagnostics records which saved login.
- **Old and new values.** Changes to users, roles, security settings, device logins, the sync interval
  and the tenant settings carry `detail.changes` (`internal/audit/change.go`): one entry per field, bounded.
  Call sites pass a view built for the trail, and a field named as a secret is never shown.
- **The page shows people.** Accepted `/api/internal/` deliveries (the alert webhook, about 31,000 rows a
  day on the lab) are left out of the Audit Log page by default and stay in the trail. `GET /api/audit`
  takes `system=show|hide`, default complete. Migration 0088 adds the partial index.
- **Names.** `/api/audit` adds `actor_name`, `account` and `account_name`, resolved inside the event's own
  tenant. The stored row keeps the permanent id.


#### Device logins — one login set in the product for every SSH feature (owner 2026-12-07, 2026-12-13)
- **Administration → Discovery → Device Logins.** Config backup and sync, protocol diagnostics, TAC
  collect, the Iris state battery, advisory show checks and the OS probe resolve their
  SSH login there: the device owner tenant's login, then the platform default, then the feature's env
  variables (support break-glass only), otherwise refused with the page to go to.
- **No login prompt when a signed-in user starts a collection** (owner 2026-12-13): the
  Correlix session identifies the person and the audit log records the act.
- **Automatic backups run.** The first scheduled check is about 3 minutes after start, not a full
  interval later; only devices that are due are backed up; a failed device is retried sooner.
- Unreachable devices get a plain reason.

#### Ingest — container logs come back by themselves after a slow boot (2026-12-12)
- **Vector's `docker_logs` source asks Docker for the container list once, at start.** After a host
  reboot on the lab that call timed out, the source ended, and no container log was collected until
  the aggregator was restarted by hand. The container read `healthy` throughout.
- **`cx-docker-watch.sh`** runs beside Vector in the compose `vector-aggregator`. A live source counts
  every container it follows in `vector_containers_watched_total`, however quiet the container; a dead
  one never exports it. None followed for 5 minutes: stop Vector gracefully, exit 75, let the restart
  policy bring it back. At most 3 restarts an hour, counted on the data volume; no restart if the
  count cannot be written.
- Not enabled on Kubernetes, where a pod has no Docker socket and this source never works.

#### Correlation — a syslog burst is one episode, not a finding every few seconds (2026-12-12)
- **The defect.** The detector fired whenever a host's lines summed to 30 severity points in 60 s
  and then emptied its window. An informational line scores 1, so any device logging more than one
  line every two seconds wrote a warning finding for ever: on the lab four healthy vEdges wrote
  about 41,000 a day, each one a ClickHouse insert awaited inside the syslog handler.
- **Episodes** (`src/correlation/syslog_burst.py`). One finding when a burst opens, at most one an
  hour while it lasts, one (severity `info`) when it ends, with the message count, the busiest
  minute and the duration. It ends after 10 minutes below half the open level; a 30 s sweep in its
  own task closes hosts that went silent, and judges nothing while the consumer is down or behind.
- **Relative to the device.** The open level is `max(30, 3 × usual)`, where usual is that host's own
  busiest minute of the last ten, smoothed. The first version used the mean, and on the lab the four
  vEdges never settled: they log in spikes (mean 34 points a minute, peaks of 168), so a spike
  crossed the close level every few minutes and the episode stayed open for ever (2026-12-13). No usual level is known at first sight, so a real storm is still caught at 30.
- **Routine management sessions score 0** at info and notice (`event_category=management_audit`,
  stamped by the vendor packs). Refusals are `security_audit` and always count.
- **Bounded.** A host holds at most 13 five-second bins whatever its line rate; `CORR_MAX_SYSLOG_HOSTS`
  caps the usual levels and open episodes too, evicting the least recently active host, and an
  evicted open episode is closed with a finding that says tracking stopped.
- Kind, component, device and the `Syslog burst on <host>` prefix are unchanged; the episode facts
  are new `labels`. New metrics `corr_syslog_burst_open`,
  `corr_syslog_burst_hosts` and `corr_syslog_burst_findings_total{phase}`, plus
  `syslog_burst_{evicted,emit_failures}` and
  `syslog_routine_not_weighed` in `/healthz` and `corr_ingest_events`. Findings only: nothing enters the correlation window,
  and ENGINE_SEMVER does not move.
- Docs: [Syslog burst findings](docs-portal/docs/investigate/detected-findings.md), the December
  release notes.

#### Data Protection — the snapshot restore check can reach a verdict again (2026-12-12)
- **On a secured cluster the nightly check restored the copy and then could not compare it.** It listed
  every index on the cluster, which names the security plugin's own indices; the api's role may not see
  those, so OpenSearch refused the whole list (403). The result was filed as "not comparable", which is
  never retried, so `SNAPSHOT_NOT_RESTORABLE` stayed on for copies that restored correctly: on the lab,
  none of the 59 checks recorded since 2026-10-04 could pass. The check now lists `netops-*` only. No
  permission was widened.
- **An index list that cannot be read is now "could not run"**, retried up to three times, with the
  reason in the detail. "Not comparable" again means only that no index was a fair comparison.
- The test clusters now refuse an unscoped index list the way a secured one does.

#### Iris — two starter questions and "See what you can ask" (owner, 2026-12-12)
- **The empty Iris panel offers exactly two questions** instead of two primary chips, two example
  chips and four suggestions (some of which, e.g. Okta SSO setup, were not what an operator opens
  Iris for): **What's going on right now?** (the grounded current-state + focus answer, key-free) and
  **Which BGP sessions are down right now?** (the NL data arm). Without the `ai.nlquery` entitlement
  the second is **Explain the top incident**, because the BGP question would otherwise get the
  "didn't catch that" answer.
- **"See what you can ask"** opens an in-panel catalogue of question TYPES — Problems & cases,
  Devices & interfaces, Routing (BGP, OSPF), Traffic & flows, Changes & config, Correlix setup &
  integrations — 2–5 examples each (`src/frontend/src/iris/questionCatalogue.ts`). Every phrasing was
  checked against the route that answers it: `ai.Classify`, skill selection (`SelectSkill`) or the
  deterministic NL compiler; data-arm questions are hidden from a caller without `ai.nlquery`, so the
  catalogue never lists a question Iris cannot answer for them. A complete example is asked on click;
  one with a `<device>` slot is put in the question box with the slot selected. Also reachable from the
  panel's Help, whose hand-written capability list it replaces. Docked-by-default and slash commands
  unchanged.
- Docs: Ask Iris page gains "What you can ask" (same question types); December release notes; the
  embedded Iris docs corpus re-synced.

#### Sign-in — a failed sign-in reads as a message, not a server reply (owner, 2026-12-12)
- **The login page used to print the api's raw envelope** (`{"error":"invalid username or password"}`)
  in small red text. Every refusal the auth doors actually send is now classified
  (`src/frontend/src/pages/loginFailure.ts`) into an inline alert with a glyph, a plain title and one
  helpful line: wrong credentials, lockout (with the `Retry-After` turned into "about N minutes"),
  failed-login pressure, disabled account / suspended organisation / account policy, wrong or expired
  MFA code, LDAP/TACACS method not set up or directory down, server unreachable (fetch rejected, proxy
  502/504), busy (503 after the one automatic retry) and server error.
- **No enumeration:** a wrong password and an unknown username give the identical title, and BOTH fields
  are marked `aria-invalid` — the UI never implies which part was wrong.
- **Accessibility:** `role="alert"`/`aria-live="assertive"`, re-mounted per failure so a repeat is
  announced; focus returns to the emptied password field (or MFA code); a live "Caps Lock is on" hint
  from `KeyboardEvent.getModifierState`, folded into the refusal; text ≥ 14 px; a 220 ms entrance
  dropped under `prefers-reduced-motion`; forced-colours fallback.
- **Theme tokens only:** the alert is coloured from new `--login-alert-*` tokens (`color-mix` of the
  scene's `--bad`/`--warn`/`--accent`) defined for both the dark and light login scenes.
- `services/api.ts`: a 429 now throws `RateLimitedError` carrying the uncapped `Retry-After`; its message
  is byte-identical to before, so every other caller is unaffected.
- Docs: quickstart sign-in step (what each message means), troubleshooting sign-in problems, December
  release notes.

#### Packet capture — capture from the interface, a tab that matches its siblings, and only where it can run (owner, 2026-12-12)
- **Per-interface entry point.** The device page's **Interfaces** tab now opens with an
  **Interfaces** card: every interface by the name the device itself uses (IF-MIB `ifName`, keyed by
  device id), its description and admin/oper state, and a **Capture packets** action per row that
  opens the **Capture** tab with that interface chosen. The pre-fill is only a choice: the request
  still passes the client grammar and the server's own checks.
- **The Capture tab redesigned on the device card system** (the `.cc-panel` sections Neighbors and
  By VRF use, same 1100 px grid): a numbered **New capture** form (1 interface · 2 filter ·
  3 limits · 4 start) built from the shared form scaffold, a **Capture running** card with elapsed
  time, packets and a progress bar, and a **Capture history** table (time, interface, filter,
  packets/size, duration, status chip, Download .pcap / Delete). Theme tokens only; 14 px body;
  no sideways scroll at 1440 px in either theme. A field's refusal now clears when it is edited.
  Every bound is unchanged: 60 s / 10,000 packets, the filter grammar, bounded polling, escaped text,
  permission gates.
- **Capture is offered only where a platform has capture commands.** `GET /api/devices/{id}/pcap`
  now carries `capability` (`supported`, `filter_supported`, `platform`, `supported_platforms`) —
  the command table's own `Supports` answer, on the same tenant-resolved, read-gated route. A
  platform without a capture command set gets a disabled action and "Packet capture is not
  available for <platform> yet", naming the four that can (Arista EOS, Cisco IOS-XE, Cisco NX-OS,
  Juniper Junos); a platform that cannot filter gets the filter step disabled with the reason.
- **Fix: a vEdge, IOS-XR or ASA is no longer sent IOS-XE capture commands.** The capture-family
  rules end in a bare-vendor fallback (`cisco` → IOS-XE). A device whose platform text names a
  different same-vendor profile with no capture commands (Viptela vEdge, IOS-XR, ASA) is now refused
  with `ErrNoPlatform` by both `Supports` and `For`; a device that reports only its vendor, or an
  IOS-XE/Catalyst/ISR box, still captures. The registry's resolution golden is unchanged.
- Docs: [Capture packets on a device](docs-portal/docs/security/packet-capture.md) (entry point,
  numbered steps, what enables it, supported platforms), the API reference, and the December
  release notes.

#### Correlation — a BGP peer that never comes up can become a case (significance PR 5c, behind `CORR_SIGNIFICANCE`)
- **The polled BGP check (`proactive.bgp.not_established`) is now promotable.** On a deployment with
  `CORR_SIGNIFICANCE` on and the id listed in `CORR_PROACTIVE_LIVE`, a configured, enabled peer that
  has stayed below Established for 5 minutes becomes ONE Problem, re-asserted every 5 minutes while it
  holds and cleared when the session establishes. A peer cycling Idle ↔ Active is one case, never one
  per flap. The trap, syslog and controller lanes keep the rule that only an established session going
  down is a session failure. Off by default; nothing changes unless both settings are made.
- **An operator's shutdown is not a stuck session (owner D8).** The engine now reads the
  `bgpPeerAdminStatus` the collectors have sent since PR 5c-go: a peer the device reports
  administratively stopped opens nothing, and a case already open clears. No admin status, or a stale
  one, leaves the check as it was (fail-open). Tenant-keyed and bounded.
- **A reload is given 10 minutes** (the restart grace the OSPF check already has) before a peer still
  coming up counts as stuck.
- **No root cause is claimed (owner decision 4):** these cases headline "undetermined" — a stuck peer is
  a configuration ticket, not an RCA document. Each carries `never_established` for the ticket wording.
- Engine version unchanged (3.13.0); the flag-off engine and both catalogs are byte-identical; with the
  flag on the significance rules revision is 5.

#### Protocol Monitoring — the BGP tab leads with your routers' own sessions (owner, 2026-12-09; PR 2 of 2)
- **One full-width session table at the top of the BGP tab**, one row per (router, VRF, peer), worst
  first: router, peer, peer AS, state, admin status, how long, last error, prefixes received,
  changes in the window (and the last one), and the session's open case. It replaces the half-width
  card that cut off Learned, Withdrawn and Last change. New read: `GET /api/protocols/bgp/sessions`
  (same module, read path and §3a boundary as the OSPF/IS-IS routes).
- **The state is the FSM state, by name.** Idle, Connect, Active, OpenSent, OpenConfirm and
  Established are no longer folded into "Down". What the state means is the correlation engine's
  rule (`bgp_session_not_established`): below Established is a fault only past the 300 s dwell and a
  device's 600 s restart grace ("coming up" before that), and a peer an operator shut down
  (BGP4-MIB `bgpPeerAdminStatus` = stop, owner D8) is "shut down — not a fault", never red.
- **The reason is on the row**, not in a tooltip: the device's own NOTIFICATION line ("Hold time
  expired (4/0)") from its syslog or trap, up to 7 days back; where the device stated none, the
  usual causes of the state it is parked in. **How long** reads up to 7 days back ("down for 3d",
  "up for 2h"); a flapping session shows its change count and how often it came up.
- **Peers by name.** An iBGP peer on a loopback (or an eBGP peer on a link to one of your routers)
  is named from your own routers' interface addresses or their polled address; the raw address
  stays underneath. §3a: names come only from the caller's visible devices.
- **Cases link per session** — the engine's `<device>:<peer>` case links to exactly that row; a
  case on the router alone links only to the session whose own change event triggered it.
  IPv6 peers (`edge-1:2001:db8::1`) now resolve too, on every protocol tab.
- **Charts and layout.** The peer-state chart labels its axis "Idle … Established" on whole values;
  the table wraps long VRFs, IPv6 peers and reasons so the tab never scrolls sideways at 1440 px.
- **Not collected, said so.** Received prefixes exist only over gNMI (OpenConfig); accepted
  (post-policy) prefixes are not collected on any lane, and the table says that once instead of
  printing zeros. The BMP feed and your carriers stay in their own card (now "Who carries your
  traffic"); the internet view below — RIPEstat, origin checks, paths, reserved addresses,
  approved providers — is unchanged.

#### Protocol Monitoring — OSPF and IS-IS pages read like the engine (owner, 2026-12-09; PR 1 of 2)
- **An adjacency is down only where the correlation engine would call it down.** Each live row
  carries the engine's own verdict (significance PR 5b / 5b.1): OSPF 2-Way is healthy unless the
  collector's `device_ospf_nbr_adjacency_required` says Full is required, so two DROthers on a
  broadcast segment are green, not red; a bad state inside the engine's 300 s dwell (or, for OSPF,
  a device's 600 s restart grace) is *forming*, not down; a neighbour that dropped out of the live
  table while its router still reports is *down* (gone). "Down N", the per-device roll-up and the
  device health counts all use that rule, and Stability is scaled down by stuck adjacencies — a
  router with a neighbour stuck in ExStart for a week no longer scores 100.
- **Every row says how long.** "Below Full / Up since" reads up to 7 days back (beyond the page
  window), so an adjacency stuck for days is never a blank; each row shows its router's uptime and
  last reboot, and flags a reboot in the last day.
- **Routers by name, both ends of a link in one row.** An OSPF neighbour address is named from the
  caller's own interface addresses (IP-MIB), an IS-IS system-id from the LLDP/CDP link on the
  adjacency's port; the raw id stays visible underneath. The two ends of a link are paired where
  that evidence settles it (parallel links without port evidence stay unpaired, never guessed).
  §3a: the name index holds only the caller's visible devices and the module re-checks each one.
- **Cases link per neighbour.** The engine's adjacency entity (`<device>:<neighbour>`) links to
  exactly that row; a case on the router alone links only to the neighbour whose own change event
  triggered it or falls inside it.
- **SPF runs are a rate** (runs per hour over the window, reset-aware); timestamps are human-readable;
  OSPF timers show the interface name, not the `ospfIfTable` index; the state charts label whole
  states by name ("Full", "2-Way") so the axis never repeats "3, 3, 2, 2"; long ids wrap, so no
  sideways scroll at 1440 px; IS-IS Init and the OSPF stuck states hint at the usual causes. No
  topology or graph view was added. The BGP tab is PR 2.

#### Security — Go toolchain 1.26.11 → 1.26.12 (net/http advisories)
- **The API, the mock NMS / ServiceNow images and the graphical installer now build on Go 1.26.12**,
  which fixes three standard-library advisories govulncheck reported as reachable from our HTTP
  clients and handlers (e.g. the egress transport and prober, NetBox discovery, the WebSocket
  upgrade): **GO-2026-7049** / CVE-2026-97053 (`net/http`: an HTTPS-proxy HTTP/2 connection pooled
  under the target's authority), **GO-2026-7051** / CVE-2026-97044 (`net/http`: excessive CPU in IDNA
  processing) and **GO-2026-7052** / CVE-2026-97047 (`net/http/httputil`: excessive CPU in
  `ReverseProxy` forwarding many trailers). Patch release; build-environment change only. The same
  advisories also name `golang.org/x/net` < v0.64.0 (`idna`, `http2`); Correlix imports only its
  `ipv4` and `icmp` packages, govulncheck reports no reachable x/net symbol, and the module stays at
  v0.62.0. The `netops-api` compliance evaluation was re-run against the new build (PASS).

#### Licensing — compliance records pruned to what ships (PQC clean-up)
- **The source-offer pin table, the retained source archives and the licence reviews now describe
  only what a Correlix image carries.** The nginx 1.27-era pins (`geoip`, `gettext` 0.22.5,
  `libgcrypt`, `libgpg-error`, `libidn2`, `libunistring`), the Debian `hostname` / `libseccomp` /
  `netbase` 6.5 / `base-files` 13.8 pins left from `netops-correlation`'s pre-Alpine base, 15
  retained archives and 11 reviews (nginx 1.27.5 + four modules, `aom-libs`, `libjpeg-turbo`,
  `libmd`, `xz-libs 5.6.3-r1`, both `Simple Launcher` spellings) are gone, checked against the
  per-image manifests behind the committed inventory. The release bundle's `source-offer/` drops
  from 35 artifacts to 25; the pins the `alpine:3.21` inherited-layer regression fixture still needs
  stay and say so.
- **`.python-rundeps` states its conclusion.** Its review now records `NONE` (no licence applies) —
  it is a zero-file `apk --virtual` marker — and `verify-source-reviews.py` accepts `NONE` only
  where the package's own apk record names no licence and installs no file. `verify-source-reviews.py`
  now reports 19/19 passing, none needing a human; `.python-rundeps` was then signed on
  the owner's instruction (2026-12-11), so all 19 reviews carry `owner_signoff: true`. The written offer names busybox's shipped r31 packaging.

#### Front door — post-quantum hybrid key exchange (PQC PR B)
- **The HTTPS front door now negotiates ML-KEM hybrid key exchange by default.** TLS 1.3 clients
  that support it (current Chrome, Firefox, Edge, Safari, OpenSSL 3.5, Go 1.24+) get
  `X25519MLKEM768` (or `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`); every other client, TLS 1.2
  included, negotiates X25519 / P-256 / P-384 exactly as before. Before this, a client offering only
  `X25519MLKEM768` was refused with `handshake_failure`: nginx 1.27-alpine carried OpenSSL 3.3.
- **`netops-nginx` and `netops-frontend` move to `nginx:1.30-alpine-slim` (OpenSSL 3.5).** Same nginx
  build, without the dynamic-module packages no Correlix config loads: 21 apk packages instead of
  75 in the edge image, and the compliance inventory for those images falls from 69 components to
  22. Corresponding source re-pinned at the new build commits (distro-exact), which also discharges
  five of `netops-correlation`'s recorded obligations; the `nginx 1.30.9-r1` licence review awaits
  sign-off before a release.
- **One opt-out, TAC only:** `TLS_PQ_KEX=deferred` in `.env` (the same variable the Go services read)
  drops the hybrids at the next nginx start; any other value fails closed to hybrid and is logged.
  Not a customer switch. The negotiated group is in every TLS access-log line (`kex=…`), and the
  container logs its mode at start.
- **`deploy-qualify.sh` Q12** handshakes the published 443: a hybrid-only client must get
  `X25519MLKEM768` and classical / TLS 1.2 clients must still be served (hybrid leg ADVISORY while the
  break-glass is set). `preflight-configs.sh` now validates the TLS front in both modes on the shipped
  OpenSSL. `docs/runbooks/tls-mtls.md` §5a.

#### Security — post-quantum hybrid key exchange on every Go TLS leg (PQC PR A)
- **TLS 1.3 handshakes built through `tlsconfig` now offer ML-KEM hybrids** —
  `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` (the CNSA 2.0-aligned one) — ahead
  of the classical `X25519`/P-256/P-384, which stay as the fallback (hybrid-preferred, not
  hybrid-only). The explicit curve list had been switching off Go 1.26's default hybrids, so the API
  listener, the API's store clients and LDAPS were classical-only. TLS 1.2 and non-PQ peers are
  unaffected. FIPS 140-3 mode keeps all three hybrids (Go drops only `X25519`).
- **Observable.** The api measures the groups its ClientHello really offers at startup and exports
  `netops_tls_pq_kex_hybrid{mode}` (1 = hybrid offered); a classical-only box logs a WARN naming the
  cause, including a `GODEBUG=tlsmlkem=0` that strips the hybrids beneath the policy.
- **TAC-only break-glass `TLS_PQ_KEX=deferred`** for a peer that cannot take the hybrid ClientHello
  (`docs/runbooks/tls-mtls.md` §5a). Not a customer setting; an unrecognised value is ignored with a
  WARN and the hybrids stay on.

#### Engine liveness follow-ups D1–D5 (owner decisions 2026-12-12, incident 2026-12-09)
- **D1 — a 300 s intake progress deadline.** If the correlation engine's Kafka intake makes no
  progress for `CORR_INTAKE_DEADLINE_S` (default 300; 0 disables) — no record handled, no fetch
  round completed (an idle topic's successful empty polls count), no supervision round begun —
  the engine logs `event=intake_progress_deadline`, dumps every thread and asyncio task and exits
  **75**, so the restart policy restarts it. It runs on its own thread (a wedged event loop is
  covered). A Kafka outage does not trip it: the supervisor's start/backoff loop is progress, and a
  running consumer whose broker refuses TCP is deferred (`deferred_broker_unreachable`), not
  exited. New series: `corr_intake_since_progress_seconds`, `corr_intake_deadline_seconds`,
  `corr_intake_deadline_state{state}`, `corr_intake_deadline_deferred_total`; `/healthz` `intake`.
- **D2 — `/healthz` stays 200 by design** (tracker 174); the deadline acts by exiting, not by the
  probe. Documented in the liveness matrix.
- **D3 — the external watchdog stays detect-only**: it never starts, restarts or stops a container;
  now pinned by tests.
- **D4 — reminders.** The watchdog re-pushes "NetOps STILL DOWN" every 30 min
  (`WATCHDOG_REMIND_INTERVAL_S`) while a page-class problem stands, and pauses reminders while ntfy
  refuses pushes (429 / failure: 5 min doubling to 2 h, or the server's `Retry-After`). The stack's
  own delivery already repeats a still-firing page once per `VMALERT_WEBHOOK_COOLDOWN` (30 min);
  that is now pinned by a test.
- **D5 — aiokafka stays on 0.11.0** (the stray-cancel fix exists only in unreleased 0.16.0); the
  pin carries its reason and a tripwire test fails any blind bump.
- No evidence, RCA or ENGINE_SEMVER change. Runbooks: `docs/runbooks/engine-not-consuming.md`
  §3.2.1–3.2.2, `docs/runbooks/engine-liveness-matrix.md`.

#### Correlation engine — the Kafka intake can no longer die silently (incident 2026-12-09)
- **A library's `CancelledError` is no longer taken for a shutdown.** aiokafka 0.11.0's
  `Fetcher.close()` can raise a stray `CancelledError` into `consumer.stop()` after a connection
  failure (fixed upstream only in 0.16.0). The engine's supervisor treated it as the shutdown and
  ended: 2 h with 0 consumer-group members, no log line, `/healthz` 200. It now re-raises only a
  cancellation that was requested of it (`Task.cancelling()`); anything else is a counted consumer
  failure that restarts the round (`corr_consumer_stray_cancel_total{site}`).
- **A loop task that ends while the engine is serving exits the process** (CRITICAL log naming
  the task, every thread's stack on stderr, exit code 70) so Docker's restart policy restarts it.
  A normal shutdown is unaffected.
- **`kill -USR1 <engine pid>` dumps every thread and every asyncio task** for live forensics.
- **`/healthz` `consumer_down_s` and `corr_consumer_down_seconds`**: how long the consumer has not
  been running (0 while it runs). `/healthz` still always answers 200 (tracker 174).
- No evidence, RCA or ENGINE_SEMVER change. Runbook: `docs/runbooks/engine-not-consuming.md` §3.2.1.

#### Data Protection — every state is now true (owner, 2026-12-09)
- **The restore test no longer fails good copies.** The OpenSearch probe compares only an index
  dated BEFORE the snapshot day (today's daily index is still taking writes, so its live count
  always "mismatched"); with nothing comparable the outcome is `not_comparable`, not a failure.
  `VerifyResult.outcome` is `pass | mismatch | could_not_run | not_comparable` (`match` kept,
  derived); a probe that could not run never counts as a failed restore test, and neither stamps
  the failed-restore metric timestamp.
- **Coverage rows carry closed state codes** the page words for itself: `copy_state`,
  `verify_state`, `schedule_state`, `where`, plus per-store `components` on the bundle row
  (ClickHouse tables shipped schema-only read **partial**) and fleet counts on device configs.
- **"Off by choice"**: turning the daily backup off with a reason records who and when (from the
  token); the rows read `off_by_choice` instead of five red rows for one decision.
- **"On, but nothing runs it"**: the host appliers (stack watchdog, and the new
  `scripts/backup-applier-tick.sh`) stamp `data/api/backup-applier.heartbeat.json`; no fresh
  heartbeat reads `not_applied`. `install.py --backup-applier=yes|no` (also offered interactively,
  default No) adds/removes the cron line; `install-correlix.sh uninstall` removes it. One applier
  per host: whichever stamped the heartbeat in the last 3 minutes keeps the role.
- **Device configurations carry their real capture date**, read from the version register (newest
  success/failure, devices whose newest capture failed — tracker 247).
- The hard-coded "outside jobs" list is gone (it was partly wrong); `external` stays an empty list.
- **The page is rebuilt as a readable status page** (owner: "lots of drill failed and red text … it
  looks so raw"): one headline (Protected / At risk / Not protected / Off by choice) with one
  sentence and one button; three numbered setup steps while the appliance has never been backed
  up; ONE three-row table (appliance backup with its stores as chips, log & event search copies,
  device configurations) with last good copy · age against target · last test restore · where kept
  · next step; fixed words and colours per state (red only for a real failure); restore points and
  a grouped activity list behind disclosures; 14 px minimum. The measured bytes-on-disk section
  moved to **Stack Health**; the tenant read-only banner (unreachable on a platform-only page) is
  gone.

### 2026-10

#### Discovery & SNMP credentials
- **SNMP credentials live in one place: SNMP Profiles** (Administration → Data sources → SNMP
  Profiles, `/api/snmp/credentials`). Subnet discovery lost its own community field; the sweep tries
  the **platform-owned** v1/v2c and v3 profiles in profile-name order per host until one answers
  (tenant-owned profiles are never used — a scanned device is platform-owned until assigned). With
  no platform profile the sweep is refused (**Last scan stopped** / `last_error`) instead of probing with
  `public`. `SNMP_COMMUNITY` stays only as the poller's last-resort fallback for unbound devices.
- **A discovered device is bound to the profile that answered** — its `credential_ref` is set at
  discovery, so polling uses the credential discovery proved works.
- **Fix:** the credential sentinel's adopted profile ("credential override adopted") now applies to
  polling even for a device with no `credential_ref`; previously such a device kept polling with
  `SNMP_COMMUNITY`/`public` and stayed down. The verification runner's SNMP target gets the same fix.
- **Upgrade migration:** a stored discovery community is moved once into a platform-owned v2c
  profile "Migrated discovery community" (a comma-separated list becomes one profile per community:
  "… community", "… community 2", …), sealed like any profile secret; the discovery config is
  re-saved without it and an info line `discovery community migrated to SNMP profile` names the
  profiles (never the secret). Idempotent.
- **UI:** Subnet Discovery moved from Infrastructure → Discovery & NMS to **Administration → Data
  sources → Subnet Discovery** (`#/admin/discovery`), a numbered-steps page (1 SNMP credentials —
  with a link to SNMP Profiles and a count of profiles the scan will try · 2 subnets · 3 turn on,
  save / scan now) whose results show which profile each device answered with. Infrastructure keeps
  a plain **NMS Integrations** leaf (`#/infrastructure/nms`). Old links redirect
  (`#/infrastructure/discovery[/discovery]` → `#/admin/discovery`, `#/infrastructure/discovery/nms`
  → `#/infrastructure/nms`). The Sensors page no longer shows the discovery card.

### 2026-09 (1–3) · 108 commits

#### Security & CTEM
- **Security became a product section**: Overview with a funnel, coverage honesty and trend;
  Exposures with facets and an Inspector; Exposure Stories reusing the RCA workspace; Threat
  Detection; Compliance; Rules and saved views.
- The **findings lane went live end to end** — `netops.security` → a per-tenant OpenSearch index via
  vector-router with deterministic document identity, index template, ISM policy and router ACL —
  behind a read API (list / get / facets / trend / posture / exposure-stories / rules / views) with
  Postgres FORCE-RLS control-plane state.
- **Config Backup** — sealed, captured over the SSH gateway, per-vendor normalisation and redaction,
  content-addressed versions, a golden config and a bounded diff — plus **Config Sync/Drift** raising
  findings, a device Configuration tab and a fleet-wide Config Drift list.
- **Packet Capture** — bounded on-device capture over the SSH gateway with a closed BPF grammar,
  sealed blobs, one capture per device and an audited download. The UI enforces 60 s / 10 000-packet
  caps and refuses BPF injection.
- A **vendor-profile registry**: one embedded declarative profile per vendor/platform (detection,
  dialect, capture commands, advisory binding, hardening binding, threat tags) that the collector,
  hardening, advisory and threat lanes all resolve through, with byte-identical goldens.
- Microsoft Teams and Amazon SNS as managed notification channels (sealed webhooks, severity floors,
  platform-owner gate).

#### Troubleshooting & Iris
- A **symptom-first Investigation surface** — verdict header, honest evidence lanes, an Iris lane and
  seam-owned handoff.
- **Iris gained a skills layer**: troubleshooting method expressed as data, server-planned read-only
  gathering, bounded skill chaining, a show-first live-state battery with a deterministic parser
  library, read-only BGP tools, and tenant-scoped investigation memory with feedback IDs.
- **Operator verdict feedback** — a "Was this verdict right?" control on the RCA header, a feedback
  API, a tenant summary with false-positive rate, a 30-day tile on the NOC scorecard, and the verdict
  line in the PDF export.
- **Security evidence became a fourth correlation modality** with no security-specific engine code:
  generic evidence-event intake, Exposure Story templates, and a removable-module proof.
- The telemetry catalogue is now the parser's executor — 38 catalogue rules in a guard/extract/emit
  DSL compiled into a generated interpreter, replacing branch code. Every signal carries
  parser-rule provenance.
- Live SSH collection for protocol diagnostics, with multi-line PEM private keys redacted by a
  stateful, fail-closed block scanner.

#### BGP & routing
- **BGP depth**: RPKI, honest ASPA, geofeed, an AS-path graph, a near-live feed, an RFC 7854 **BMP
  receiver**, and per-device interfaces grouped by routing instance.
- **BGP alerting** on route leaks, hijacks and outages with a single classifier, a Peers tab and
  bogon detection.
- **IGP depth**: IS-IS LSDB / area / SPF / hold-time over gNMI (lab-verified on SR Linux) and
  OSPF-MIB LSDB / area / SPF / timers over SNMP.
- A protocol-diagnostics panel: a BGP/OSPF/IS-IS issue matrix from the catalogue, a device picker,
  Collect (with an honest 503 when not wired), Analyze with matched-signature and no-match states,
  and a redacted TAC bundle download.

#### Scale & performance
- **Release qualification became one command** — `release-qualify` with a three-valued verdict, a
  machine-readable `storm-s11` baseline and a preflight disk/quiet gate.
- A ground-truth **time-to-useful-RCA** instrument with a formal definition of "useful", and tail
  classification across 15 dimensions.
- OpenSearch flood-stage blocking now degrades to **DELAYED, never LOST**: partial-bulk retry, a
  bounded 43-minute envelope, block-on-full router sinks and three alerts. *(Built 09-02; deployment
  pending owner approval — tracker 209.)*

#### Ops & reliability
- **The engine-down class was closed**: an optional evidence lane can never block the engine, alerts
  are delivered over mTLS on TLS installs, liveness rules are tiered, the watchdog gained
  consumer-group probes, and a deploy-qualification step was added.
- Platform alerts now page the host-monitoring channel, so Correlix's own health goes where the
  watchdog already pages.
- A pilot support bundle with two-pass secret redaction, plus an install-timing instrument.

#### Licensing & third-party compliance
- **The whole third-party inventory became derived rather than remembered.** `scripts/license-audit.py`
  rebuilds it from the tree (Go vendor, both npm lockfiles, the pip pins, every compose/Dockerfile
  image pin and the hand-copied in-tree content), classifies each licence, and fails the build on an
  unreviewed arrival. `docs/THIRD_PARTY_LICENSES.md` is generated from it, served by the product at
  `/licenses/`, baked into the frontend and correlation images and shipped as the bundle's
  `LICENSES.md` — replacing a hand-written heredoc that listed 14 images, zero libraries, and stated
  syslog-ng's licence wrongly.
- Five outstanding attribution obligations closed: elkjs (EPL-2.0), four OFL-1.1 font families,
  the Feather/Lucide icon path data, certifi (MPL-2.0) and the bundle notice itself.
- **All six owner licence decisions ruled on (2026-09-04).**
  - **Grafana stays**, as an optional unmodified add-on. To make "unmodified" true, the nginx proxy
    no longer injects a stylesheet into Grafana's pages — it had been repainting the interface and
    hiding the Grafana logo. The embedded Grafana now looks like Grafana.
  - **syslog-ng's GPL source now ships with the binaries.** Every bundle carries
    `source-offer/syslog-ng-4.7.1.tar.gz`, fetched against a checked-in checksum pin, covered by
    `SHA256SUMS`, and the build fails rather than ship without it.
  - **The Cisco-copyright MIB extracts were replaced with the canonical IETF RFC text**, and the
    **Arista MIBs are fetched at build time instead of redistributed.**
  - **The AWS, Azure and Google Cloud trademark files are gone**, replaced by original Correlix
    cloud glyphs.
  - **The Red Hat UBI EULA that Keycloak ships under is accepted and stated** in the notices, in
    `NOTICE` and in the customer documentation.
  - **Gotenberg can no longer reach a bundle** — the rule became a build failure.

---

### 2026-08 · 589 commits

#### Security & CTEM — the month's dominant theme (100 commits)
- The TLS/mTLS mesh, store by store (see *Breaking* above): Postgres, ClickHouse, VictoriaMetrics
  behind `vmauth`, Valkey, OpenSearch with its security plugin enabled and a minimal five-identity
  role model, and Kafka from anonymous to authenticated-and-authorised.
- A second-pass security review wave that found and fixed real vulnerabilities rather than lint.
- **CTEM foundations**: an owned normalised security-finding model, a security-as-producer bus seam,
  a vendor-advisory provider seam (offline / mock / Cisco), a compliance lane, a network-device
  hardening rule engine and a MITRE-tagged threat-detection lane.
- SSO/Keycloak: GUI-configurable identity providers, PKCE S256 with nonce and single-use login
  transactions, and IdP-initiated/Okta-bookmark login repaired without reopening the login-CSRF hole.

#### Troubleshooting & Iris
- **Correlation-engine boundedness** was the month's engineering spine: a bounded-cohort scheduler,
  an open-object cap with defined at-bound behaviour, ingest-priority scheduling, storm-mode
  hysteresis, sub-linear continuation indexing, capacity-driven evidence shedding separated from age
  pruning, and per-tenant retention running on stream time with an RCA horizon derived from scoring
  rather than declared.
- **Explicit storm mode** — dedup / prioritise / aggregate / preserve.
- The memory programme: a cross-epoch rank memo (content-addressed, proven-sound key), compact
  ~1.2 KiB entries (22× smaller) so all storm keys fit, and an async Evidence plane with cross-version
  write batching (28.8× fewer inserts).
- **Incident identity now survives partition handoff** — durable continuation seeding on assignment,
  flush-and-release on revoke, ownership guards at persist and admission, and a flush before
  `LeaveGroup` on graceful shutdown.
- A structural role-grounding gate suppresses RCA verdicts the topology cannot support.
- A rejected ClickHouse write is retried rather than silently lost; deterministic RCA report
  regeneration finally reproduces.
- **Protocol diagnostics** began: a collect→analyze backend for BGP/OSPF/IS-IS and its HTTP API.

#### Scale & performance
- ClickHouse sized to its cgroup and made merge-safe by construction: a 6-slot merge pool, per-table
  merge caps, a 1.5 GiB soft limit, vertical merges and bounded system logs.
- Hypotheses storage moved to ZSTD(3) — 89.7× compression versus 13.9× with LZ4 — with a size-gated
  resumable repartition migration.
- Time-intelligence backfill became watermarked and budgeted, degrading and resuming instead of
  stalling.
- A self-judging nightly **scale mini-ladder** regression harness, 5k/10k ladder profiles, and an
  unattended resumable A/B leg driver.
- Discovery persistence went from an O(N²) whole-fleet rewrite to O(1) per-device writes.
- Per-event work in the engine's `handle()` cut so throughput went 1 261 → 1 785 ev/s; window
  eviction 770 ms → 60 ms.

#### BGP & routing
- **Consolidated BGP operations**: a tenant watchlist, a RIPEstat/RDAP data spine and a one-screen
  outage page.
- A VRF/routing-instance vendor-dialect abstraction so routing concepts are expressed once across
  vendors.

#### Ops & reliability
- **The stack watchdog shipped as a product feature** with enterprise notification channels and an
  installer-GUI handover; it probes every replica of scaled services, checks TLS rotation heartbeats,
  separates ClickHouse health from container-runtime health and guards against PID-cgroup saturation.
- A loop-independent health/metrics sidecar for the correlation service.
- Ratified workload profiles for the qualification harness, a realistic six-kind event mix,
  tenant-keyed injection and a 72-hour soak profile.
- GA gate suites: cost-budget, failure-accounting, counter-exposure and error-swallow guards, plus a
  guard against a vacuous PASS (promtool reports zero resolved rules as SUCCESS).
- Snapshot policy control plane with a full-backup run report in the Backup & DR page.

#### Productization
- Installer robustness on real hosts: the API owns its data tree and follows `CORRELIX_UID`, root
  installs can mint again, cold-boot seal ordering with honest mint-timeout evidence, and
  reset/reinstall hardening learned from a clean-slate rebuild.
- **Fresh installs no longer boot auth-dead** — the Kafka ACL matrix is applied during install.
- The customer bundle got slimmer (OpenSearch image 920 MB → 385 MB) and moved off a daily cron to
  event-driven rebuilds.

#### Platform & UI
- A **network digital twin**: scenario DSL, fault stories with ground truth, an accuracy scorer,
  snmpsim agents, trap and NetFlow emitters and a gNMI target mode.
- **Navigation redesign** to an 8-section information architecture, a frontend performance wave, and
  a copy pass stripping instructional chrome from operator surfaces.

---

### 2026-07 · 814 commits

#### Productization
- **The offline appliance installer**, end to end: a one-command installer with licensing guards,
  hardened host preparation behind a hard preflight gate, a setup console, an `install-correlix` PATH
  alias and a full install transcript.
- **VM appliance images** (qcow2 / vmdk / vhdx) with nightly lockstep, a bundle staleness gate and
  forbidden-image guards.
- A **graphical installer wizard** (`correlix-setup`) for the customer bundle, a post-install
  admin-credential self-test and password-recovery docs.
- **Correlix brand identity** across the shell, and the in-app assistant renamed to **Iris AI**.
- An in-app documentation portal behind a "?" Help drawer; a cloud-connector onboarding wizard with
  resume; org-level multi-account cloud onboarding.
- **Build provenance**, so "deployed ≠ committed" is detectable.

#### Troubleshooting & Iris — 153 commits
- **The RCA document was rebuilt around honesty.** "Incident at a glance" leads the report — where,
  what possibly happened, possible owners, and the causality path with the broken hop in red. Causes
  read "possibly because of X" with an evidence state instead of a bare "not identified", and every
  "observed / not observed" render was removed.
- **Seam ownership replaced the hardcoded "NOC"** — a per-tenant registry maps owner class to the
  actually responsible party, and every case carries engine-derived attribution.
- RCA documents are produced only for **promoted real outages**; candidates stay a separate tier.
- Report immutability: an integrity block, a tenant-scoped revision register, deterministic PDF
  attestation and a 12-section SRE-postmortem layout.
- **Path causality**: a segment/device classifier, path discovery fusing multiple sources into typed
  causal paths, on-path restriction of RCA candidates, and a report that draws the path.
- **Active verification**: a closed read-only command allowlist, a bounded parallel command battery,
  per-tenant opt-in, and an `active_verification` evidence modality with corroborate/refute scoring.
- The v1 NOC **failure-signature catalogue** — 32 owner-specified fault families with a voice contract
  and specificity ranking, then two further waves, with golden-wire fixtures and a live-fire drill
  proving every enabled signature triggers on the deployed engine.
- **Iris AI**: a product-knowledge retriever giving accurate key-free answers, per-tenant BYO provider
  keys sealed with the tenant DEK, Gemini as a first-class provider, a bounded governed agent loop
  (dormant), and a golden-set eval harness with retrieval floors, citation correctness and
  prompt-injection evals.
- **Port Intelligence**: 23 physical-layer signatures, a universal DOM/DDM optics collector,
  per-vendor adapters, a port-health scorer and an Interfaces/Ports/Optics workbench.

#### Ops & reliability
- **Alert episodes** — Active Alerts grouped by episode with a triage panel, a fold/close/flap store
  and notification-suppression seams.
- **Maintenance windows** — planned work stops paging and stops polluting MTBF.
- **ITSM and notification lanes**: ServiceNow, Jira, PagerDuty and Slack as tenant-scoped RCA policy
  destinations, with human display IDs, a "notified via" column, and alert-resolution propagation
  that auto-closes PagerDuty incidents.
- **Disaster recovery**: a restore drill that proves a backup is actually restored and
  content-verified, ClickHouse and OpenSearch restore legs, and a Data Protection UI.
- Self-healing: an appliance self-health guard that recovers ingest after disk pressure,
  threshold-driven host hygiene with OpenSearch block healing, and an orphaned-open sweep.
- The watchdog learned to detect **telemetry silence**, not just container liveness.

#### Scale & performance
- Capacity planning became a product surface: a resource planner with a 26-scenario suite and golden
  plans, installer flags, and installs that size themselves to the detected host.
- **Pipeline Processors** — registries, managed rules, versioning and metrics — with a per-tenant
  processor editor.
- A free **Sensitive Data Scanner** with 16 managed detectors and hash/tag/key-scoped actions.
- The ClickHouse write path hardened with insert dedup tokens, bounded retry with jitter and
  per-outcome write metrics — because an HTTP 200 can still be a write failure.
- Silent log loss closed: timestamps normalised across all log lanes, a dead-letter path added, and
  clock skew flagged per device and lane.
- Correlation read-path storms behind Command Center 502s fixed with a `corr_current` hot projection,
  per-endpoint read budgets and a per-query memory cap.

#### BGP & routing
- **Service Path Graph contract v1** — a measured, end-to-end RCA spine.
- A dying path now states its drop point, with a ladder fold, a terminal statement and a history seam
  hint.
- A canonical segment taxonomy and a discovery-driven device-role classifier with NOC-facing labels.

#### Platform & UI
- **Cloud observability** built out in waves: API discovery and route-table egress topology on AWS,
  Azure and GCP; multi-source S3 and Azure blob log ingestion; a service map from observed traffic;
  per-tenant SLOs and error budgets; monitor authoring; cost ingestion (with an honest GCP gap); and
  console deep-links on every cloud row.
- **Wireless** phases 1–8: canonical model, Catalyst 9800 read-only ingestion, correlation
  integration, sessions and onboarding episodes, a multi-vendor architecture proof, the Iris wireless
  module, the Wireless UI, and guarded remediation with five gates that fail closed.
- A **WCAG AA accessibility pass** across shell, forms, tables, dialogs, dashboards and the RCA
  workspace.
- A shared frontend time authority with a Local/UTC contract, and pipeline timezone pinning.
- Eighty commits of internal Go package decomposition (`internal/rca`, `internal/tenant`,
  `internal/rbac`, `internal/vault`, `internal/platformdb` and more) with no user-visible change.

---

[0.9.0-rc1]: https://github.com/RaoRakurty/NetOps_Observability/commits/main
