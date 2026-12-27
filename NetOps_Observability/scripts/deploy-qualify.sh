#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

#
# deploy-qualify.sh — the post-deploy gate that proves the platform is DOING
# WORK, not merely running.
#
# WHY THIS EXISTS
# ---------------
# `docker compose up` exiting 0 is not evidence. Neither is a clean
# `docker compose ps`, nor a green healthcheck, nor a green external watchdog.
# We have now paid for that lesson twice:
#
#   * 2026-09-02 — the correlation engine's Kafka consumer never started. Its
#     subscribe() raised TopicAuthorizationFailedError and then
#     UnknownTopicOrPartitionError on ONE optional topic (netops.security), and
#     kafka-python abandoned the WHOLE 14-topic subscription. The engine sat
#     there for three hours consuming nothing. Every container reported
#     "healthy", `docker compose ps` was clean, and the off-host watchdog was
#     green the entire time.
#
#   * 2026-08-16 — vector-router and correlation went auth-dead for ~80 minutes
#     after a `data/kafka` wipe emptied the KRaft ACL store (the store IS the
#     authorization state since SEC-007.2 flipped
#     allow.everyone.if.no.acl.found to false). Lag froze, nothing moved, and
#     again every healthcheck stayed green.
#
# Both failures share one shape: liveness was perfect and the pipeline was
# dead. A healthcheck answers "is the process up"; nothing in the stack asked
# "is the engine actually consuming and producing". This script is that missing
# question, asked as a gate.
#
# It does two things after a deploy:
#   PHASE 1  runs the bootstraps a fresh install needs (Kafka ACL matrix, topic
#            pre-creation, OpenSearch ISM/snapshot policy) — each documented
#            idempotent, each invoked so that re-running is a no-op, each with
#            its output CAPTURED and REPORTED on failure (§16.1: never
#            `>/dev/null 2>&1 || true` — that exact pattern is what let the
#            2026-08-16 incident run for 80 minutes).
#   PHASE 2  proves, inside a bounded wait, that the top-tier engines have
#            joined their consumer groups, that lag is draining rather than
#            piling up, that both Vector tiers are emitting, that neither
#            correlation nor vector-router logged a bootstrap-class Kafka
#            authorization/topic error, and that the API is serving.
#
# SAFETY: this script never restarts, recreates, scales or deletes any
# LONG-LIVED service, and never touches a data volume. Phase 1 recreates only
# the `restart: "no"` ONE-SHOT bootstrap containers (kafka-init,
# opensearch-init) — whose entire purpose is to run once and exit — and only
# when their work is actually outstanding. Everything else only READS.
#
# USAGE / EXIT CODES: see --help.
#
# Style contract: scripts/CLAUDE.md §16.1 (never swallow an error), §16.2
# (hostile minimal environment: explicit PATH, nothing sourced from a shell
# profile), §16.3 (set -euo pipefail, quoted expansions, bounded external
# calls, idempotent), §16.5 (no secrets, no lab fixtures — this file SHIPS in
# the customer bundle; it is not export-ignored and not in make-installer.sh's
# LAB_PATHS).

set -euo pipefail

# §16.2: cron/CI PATH is `/usr/bin:/bin` only. Name it explicitly rather than
# inheriting whatever the caller happened to have.
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
COMPOSE_DIR="$REPO_ROOT/deployment/docker"
ACL_SCRIPT="$COMPOSE_DIR/kafka/apply-acls.sh"

# ---------------------------------------------------------------------------
# Presentation. A SKIP must never look like a PASS (a skipped required check is
# an un-answered question, not a good answer), so each verdict gets its own
# glyph AND its own colour, and colour is dropped entirely when stdout is not a
# terminal so a CI log stays readable.
# ---------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_OK=$'\033[32m'; C_BAD=$'\033[31m'; C_SKIP=$'\033[33m'
  C_ADV=$'\033[36m'; C_BOLD=$'\033[1m'; C_OFF=$'\033[0m'
else
  C_OK=''; C_BAD=''; C_SKIP=''; C_ADV=''; C_BOLD=''; C_OFF=''
fi

say()  { printf '%s\n' "$*"; }
warn() { printf '%s! %s%s\n' "$C_SKIP" "$*" "$C_OFF" >&2; }
# fd 3 = the operator's stderr, opened once here. A helper that runs inside a
# caller's `$(... 2>&1)` (vm_body under vm_scalar) reports on fd 3 so its notice
# reaches the terminal instead of being merged into the value being captured.
exec 3>&2
notice() { printf '%s! %s%s\n' "$C_SKIP" "$*" "$C_OFF" >&3; }

# ---------------------------------------------------------------------------
# Result ledger. Every check lands here exactly once with a verdict; the final
# block prints all of them. PASS/FAIL/SKIP/ADVISORY are the only verdicts.
# ---------------------------------------------------------------------------
RESULTS=()          # "VERDICT<TAB>REQ|ADV<TAB>label<TAB>detail"
N_PASS=0; N_FAIL=0; N_SKIP_REQ=0; N_SKIP_ADV=0; N_ADV=0

record() {  # verdict, class(REQUIRED|ADVISORY), label, detail
  RESULTS+=("$1"$'\t'"$2"$'\t'"$3"$'\t'"$4")
  case "$1/$2" in
    PASS/*)         N_PASS=$((N_PASS + 1)) ;;
    FAIL/*)         N_FAIL=$((N_FAIL + 1)) ;;
    SKIP/REQUIRED)  N_SKIP_REQ=$((N_SKIP_REQ + 1)) ;;
    SKIP/ADVISORY)  N_SKIP_ADV=$((N_SKIP_ADV + 1)) ;;
    ADVISORY/*)     N_ADV=$((N_ADV + 1)) ;;
  esac
  case "$1" in
    PASS)     printf '  %s✓ PASS%s      %s — %s\n' "$C_OK"   "$C_OFF" "$3" "$4" ;;
    FAIL)     printf '  %s✗ FAIL%s      %s — %s\n' "$C_BAD"  "$C_OFF" "$3" "$4" >&2 ;;
    SKIP)     printf '  %s— SKIPPED%s   %s — %s\n' "$C_SKIP" "$C_OFF" "$3" "$4" ;;
    ADVISORY) printf '  %s· ADVISORY%s  %s — %s\n' "$C_ADV"  "$C_OFF" "$3" "$4" ;;
  esac
}

usage() {
  cat <<'EOF'
deploy-qualify.sh — prove a deployed Correlix stack is actually consuming and
producing, not merely "running". Run it after every deploy.

USAGE
  scripts/deploy-qualify.sh [--timeout SECONDS] [--project NAME]
                            [--no-bootstrap] [--help]

OPTIONS
  --timeout SECONDS  Qualification window for PHASE 2 (default 300). Every
                     assertion polls inside this ONE shared window, so the
                     whole phase is bounded by it. Once the window closes each
                     remaining assertion still gets one final evaluation, so it
                     reports a real verdict rather than vanishing.
  --project NAME     Compose project name. Default: discovered from the running
                     containers' com.docker.compose.project label, falling back
                     to COMPOSE_PROJECT_NAME / COMPOSE_PROJECT, then "netops".
  --no-bootstrap     Skip PHASE 1 entirely (qualification only).
  --help             This text. Exits 0 and contacts nothing.

WHAT IT DOES
  PHASE 1 (bootstraps — idempotent, skippable)
    B1  Kafka ACL matrix        deployment/docker/kafka/apply-acls.sh, piped
                                into the running kafka container. Applied ONLY
                                on a TLS/mTLS broker; skipped, loudly, on a
                                pre-TLS plaintext broker where minting a first
                                ACL would start denying everyone.
    B2  Kafka topic creation    one-shot kafka-init (create --if-not-exists,
                                partition increase-only).
    B3  OpenSearch ISM policy   one-shot opensearch-init (apply-ism.sh; PUTs
                                replace, so re-running converges).
    B4  Router lanes writable   READ-ONLY audit (bootstrap-opensearch.sh
                                --verify): every index pattern vector-router
                                sinks to is covered by svc_router's
                                `netops_writer` role, and every declared index
                                template exists in the live cluster. Writes
                                nothing. An upgrade that adds a lane but not
                                its role entry makes that lane silently
                                write-dead (netops-secfindings, 2026-09-03).
    B2 is CHECK-FIRST: it reads the topic list and re-runs the one-shot only
    when a topic is actually missing (an unconditional re-run costs ~40 JVM
    starts to change nothing). Verdicts come from the topic list, never from
    the exit code alone. One-shots run detached + `docker wait` so the bound is
    enforceable and no orphan container survives a killed run. No long-lived
    container is restarted or removed; no data volume is touched.

  PHASE 2 (qualification)
    REQUIRED
      Q1  correlation consumer joined its group
      Q1b every REQUIRED correlation lane is subscribable — the engine's own
          per-lane authorization report (corr_required_topic_unavailable).
          Membership alone cannot see this: aiokafka resolves the whole
          subscription at start(), so ONE refused lane means the engine
          consumes nothing on all of them (tracker 309)
      Q2  every netops-router-* consumer group has a live member
      Q2c every netops-router-* group AND netops-correlation is CONSUMING,
          judged per partition from the broker's offsets (kafka-exporter):
          the committed offset advanced, or the partition had no new records
          and no backlog. Records arriving while the committed offset stays
          put FAILS — membership alone passed during the 2026-10-17 router
          wedge (tracker 353, upstream vectordotdev/vector#22006)
      Q3  correlation lag is draining, not strictly increasing
      Q4  vector-aggregator sinks are emitting events
      Q5  vector-router sinks are emitting events
      Q6  no bootstrap-class Kafka errors in correlation / vector-router logs
          (window floored at the Kafka ACL matrix's application: an installer
           starts the stack before it can apply the matrix, so the errors in
           that gap are the install's own and would fail the gate by
           construction on a healthy fresh appliance)
      Q7  the API answers 200 with a non-empty body
      Q12 the HTTPS front door negotiates post-quantum HYBRID key exchange
          (X25519MLKEM768) for a client offering only that, AND still serves a
          classical-only TLS 1.3 client and a TLS 1.2 client — real handshakes
          against the published 443, by a throwaway OpenSSL >= 3.5 client
          (DQ_PQ_PROBE_IMAGE > host openssl > the kafka service's image; never
          pulled, never exec'd into a stack container). The hybrid leg is
          ADVISORY while the TAC break-glass TLS_PQ_KEX=deferred is set; the
          classical legs stay REQUIRED. No TLS front (the declared-plaintext
          baseline) is an ADVISORY skip
      Q9r OpenSearch cluster status is not RED
      Q11 the MONITORED DEVICES are reporting: when the inventory holds at
          least one device, some lane (SNMP/NETCONF polling, syslog, SNMP
          traps, NetFlow/IPFIX) carried device telemetry within the last
          DQ_SOURCES_WINDOW minutes. Every other check proves the pipeline
          can move data; this one proves data is arriving. On 2026-11-14 the
          lab gateway went down for 24 h, nothing from any device arrived,
          and this gate still said QUALIFIED. When every lane went quiet at
          the same moment it says so: the path to the devices (gateway,
          route), not the pipeline, is the likely cause. No devices in the
          inventory (a fresh install) is an ADVISORY skip, not a failure
      Q13 the api can read the SAVED DEVICE LOGINS: the login store is up and
          every login in it can be decrypted, on a sample taken after the api
          started. Counts only; no login is ever shown. On 2026-12-13 an api
          that could read none of them passed every other check
    ADVISORY (reported, never fatal)
      Q8  alert-delivery heartbeat is fresh
      Q9  OpenSearch cluster status is present and green/yellow
      Q10 how much of each lane was actually parsed over the last hour. Reads
          the VALUE of parser_status (present on 100 % of records even when it
          says unparsed). Never fatal: the records are stored either way
      Q14 which optional engine policies are in force, read from the running engine,
          and whether one that was on in the last 7 days is off now. Never fatal

EXIT CODES
  0  every REQUIRED check PASSED.
  1  at least one REQUIRED check FAILED. The platform is not qualified.
  2  INCOMPLETE — no required check failed, but at least one could not be
     evaluated (e.g. kafka-exporter lives behind the optional "self-monitoring"
     compose profile, so the consumer-group metrics do not exist). "We could
     not check" is not "it passed"; the summary names each one and its remedy.
  3  Precondition failure — docker, the compose project or the repo layout is
     not usable. Nothing was qualified.

CONFIG (all optional; a bare checkout works with the defaults)
  The same env file scripts/stack-watchdog.sh reads is sourced when present:
    $WATCHDOG_ENV  >  scripts/stack-watchdog.env  >  /etc/correlix/stack-watchdog.env
  Recognised keys: COMPOSE_PROJECT_NAME / COMPOSE_PROJECT, APP_URL,
  API_PROBE_URL, APP_CACERT. Additional knobs read from the environment:
    DQ_POLL_INTERVAL       seconds between polls              (default 10)
    DQ_LAG_SAMPLES         correlation lag samples to take    (default 3)
    DQ_LAG_INTERVAL        seconds between lag samples        (default 20)
    DQ_LOG_WINDOW          log window for Q6, docker syntax   (default 20m)
    DQ_LOG_TAIL            max log lines pulled per service   (default 4000)
    DQ_ACL_MARKER          file recording when the Kafka ACL matrix was
                           applied; Q6 will not blame an install for the
                           errors it necessarily logged before that instant
                           (default <repo>/data/.kafka-acls-applied)
    DQ_ACL_SETTLE          grace after the matrix lands, for the clients'
                           resubscribe backoff                (default 120)
    DQ_Q6_MIN_OBSERVE      minimum seconds of post-matrix logs Q6 will pass
                           on; it waits for them              (default 60)
    DQ_BOOTSTRAP_TIMEOUT   per-bootstrap wall-clock bound     (default 600)
    DQ_DOCKER_TIMEOUT      bound on ordinary docker calls     (default 30)
    DQ_VM_QUERY_ATTEMPTS   tries per VictoriaMetrics query before a transport
                           failure becomes a SKIP; backoff + jitter, inside
                           the global deadline                (default 3)
    DQ_AGG_INSTANCE        Vector aggregator scrape instance  (vector-aggregator:9598)
    DQ_ROUTER_INSTANCE     Vector router scrape instance      (vector-router:9598)
    DQ_HEARTBEAT_MAX_AGE   Q8 freshness bound, seconds        (default 900)
    DQ_SOURCES_WINDOW      Q11: device telemetry must be newer than this
                           many MINUTES                       (default 15)
    DQ_Q2_MIN_OBSERVE      Q2c: seconds a quiet partition is watched before
                           it counts as idle; extends the window if needed,
                           within the global deadline        (default 120)
    DQ_Q2_COMMIT_GRACE     Q2c: records newer than this are not yet expected
                           to be committed (commit cadence + one scrape)
                                                              (default 60)
    DQ_Q2_IDLE_LAG_MAX     Q2c: unread records an input-less partition may
                           hold and still count as idle       (default 100)
    DQ_Q2_MAX_STALENESS    Q2c: maximum age of kafka-exporter's newest
                           offset sample, seconds             (default 120)
    DQ_PQ_PROBE_IMAGE      Q12: a local image whose `openssl` is >= 3.5, used
                           as the handshake client       (default: host
                           openssl if >= 3.5, else the kafka service's image)
    DQ_TLS_TARGET          Q12: host:port of the HTTPS front door
                           (default: nginx's published 8443, i.e. 127.0.0.1:443)
EOF
}

# ---------------------------------------------------------------------------
# Arguments. Parsed BEFORE anything touches docker so --help is free.
# ---------------------------------------------------------------------------
TIMEOUT_SEC=300
PROJECT_OPT=''
RUN_BOOTSTRAP=1

while [ "$#" -gt 0 ]; do
  case "$1" in
    --timeout)
      [ "$#" -ge 2 ] || { warn "--timeout needs a value"; usage >&2; exit 3; }
      TIMEOUT_SEC="$2"; shift 2 ;;
    --timeout=*) TIMEOUT_SEC="${1#*=}"; shift ;;
    --project)
      [ "$#" -ge 2 ] || { warn "--project needs a value"; usage >&2; exit 3; }
      PROJECT_OPT="$2"; shift 2 ;;
    --project=*) PROJECT_OPT="${1#*=}"; shift ;;
    --no-bootstrap) RUN_BOOTSTRAP=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) warn "unknown argument: $1"; usage >&2; exit 3 ;;
  esac
done

case "$TIMEOUT_SEC" in
  ''|*[!0-9]*) warn "--timeout must be a whole number of seconds, got '$TIMEOUT_SEC'"; exit 3 ;;
esac
[ "$TIMEOUT_SEC" -ge 10 ] || { warn "--timeout must be at least 10s, got ${TIMEOUT_SEC}s"; exit 3; }

# ---------------------------------------------------------------------------
# Optional config file — shared with stack-watchdog.sh so an operator configures
# APP_URL / project name once. Its ABSENCE is normal, not an error (§16.2: the
# script must work on a bare checkout).
# ---------------------------------------------------------------------------
SYSTEM_ENV_FILE="/etc/correlix/stack-watchdog.env"
if [ -n "${WATCHDOG_ENV:-}" ]; then
  ENV_FILE="$WATCHDOG_ENV"
elif [ -f "$SCRIPT_DIR/stack-watchdog.env" ]; then
  ENV_FILE="$SCRIPT_DIR/stack-watchdog.env"
else
  ENV_FILE="$SYSTEM_ENV_FILE"
fi
ENV_FILE_USED=''
# -r, not -f: the packaged install writes /etc/correlix/stack-watchdog.env
# root-owned 0600, so a non-root run finds a file it cannot read. Under
# `set -e` a failed `.` would abort the whole gate with a bare "Permission
# denied"; name it instead and carry on with defaults (§16.1 — the degraded
# condition is reported, not swallowed).
if [ -f "$ENV_FILE" ] && [ ! -r "$ENV_FILE" ]; then
  warn "config file $ENV_FILE exists but is not readable by this user — continuing with built-in defaults."
fi
# shellcheck disable=SC1090  # operator-supplied config path; resolved at runtime, not statically
[ -r "$ENV_FILE" ] && { set -a; . "$ENV_FILE"; set +a; ENV_FILE_USED="$ENV_FILE"; }

POLL_INTERVAL="${DQ_POLL_INTERVAL:-10}"
LAG_SAMPLES="${DQ_LAG_SAMPLES:-3}"
LAG_INTERVAL="${DQ_LAG_INTERVAL:-20}"
LOG_WINDOW="${DQ_LOG_WINDOW:-20m}"
LOG_TAIL="${DQ_LOG_TAIL:-4000}"
# Q6's window FLOOR (fresh-install acceptance 2026-09-06, DEFECT-10). Q6 used a
# fixed wall-clock window, which makes it fail BY CONSTRUCTION for the first
# twenty minutes of an appliance's life: the installer must start the stack
# before it can apply the Kafka ACL matrix, so the consumers spend the gap
# logging exactly the authorization errors Q6 hunts for, and then recover. Run
# right after an install — which is when an operator runs it — the gate said
# NOT QUALIFIED about a stack that was working.
#
# install.py stamps the instant the matrix was applied AND verified into
# $ACL_MARKER_FILE (and B1 below does the same when it applies the matrix
# itself). Q6 starts its window at the LATER of that instant and the ordinary
# fixed window, so steady-state behaviour is byte-identical and only the
# minutes after a bootstrap are affected.
ACL_MARKER_FILE="${DQ_ACL_MARKER:-$REPO_ROOT/data/.kafka-acls-applied}"
# Grace after the matrix lands, for the clients' own metadata refresh + retry
# backoff: a consumer that was denied a second before the grant can emit one
# more error while it re-subscribes. Bounded and reported, never open-ended.
ACL_SETTLE="${DQ_ACL_SETTLE:-120}"
# The floor must never shrink Q6's window to nothing: a PASS has to be backed
# by at least this many seconds of actually-observed post-ACL logs. If the
# matrix landed more recently than that, Q6 WAITS for the difference rather
# than passing on an empty window.
Q6_MIN_OBSERVE="${DQ_Q6_MIN_OBSERVE:-60}"
# Per-bootstrap ceiling. Lowered 600 -> 240 on 2026-09-03: the old value was
# large enough that a slow-but-progressing bootstrap looked like a hang, and
# three of them in series could hold a deploy for 30 minutes. B2 no longer
# re-runs the expensive loop when the topics are already correct (see below),
# so 240s is generous for the case that genuinely has work to do.
BOOTSTRAP_TIMEOUT="${DQ_BOOTSTRAP_TIMEOUT:-240}"
# B1 only. apply-acls.sh issues 13 kafka-acls.sh --add calls plus two read-backs
# and each one is a JVM start against the mTLS listener (~5-6s measured), so it
# is structurally the slowest bootstrap. It is normally SKIPPED outright by the
# check-first read below; this bound applies only when the matrix really has to
# be (re)applied.
ACL_TIMEOUT="${DQ_ACL_TIMEOUT:-600}"
DOCKER_TIMEOUT="${DQ_DOCKER_TIMEOUT:-30}"
AGG_INSTANCE="${DQ_AGG_INSTANCE:-vector-aggregator:9598}"
ROUTER_INSTANCE="${DQ_ROUTER_INSTANCE:-vector-router:9598}"
HEARTBEAT_MAX_AGE="${DQ_HEARTBEAT_MAX_AGE:-900}"
# Q11: how recent a device's telemetry must be, in MINUTES. Whole number only;
# anything else falls back to the default with a warning (a typo must not
# silently turn the check off).
SOURCES_WINDOW_MIN="${DQ_SOURCES_WINDOW:-15}"
case "$SOURCES_WINDOW_MIN" in
  ''|*[!0-9]*|0)
    warn "DQ_SOURCES_WINDOW='$SOURCES_WINDOW_MIN' is not a whole number of minutes > 0 — using 15"
    SOURCES_WINDOW_MIN=15 ;;
esac
APP_URL="${APP_URL:-http://localhost:8000/}"
API_PROBE_URL="${API_PROBE_URL:-${APP_URL%/}/admin/version}"
APP_CACERT="${APP_CACERT:-}"
API_PROBE_TIMEOUT="${API_PROBE_TIMEOUT:-10}"

# ---------------------------------------------------------------------------
# Bounded external calls (§16.3/§9). A wedged dockerd must never hang this gate
# — a hung qualifier is indistinguishable from a passing one, which is the
# whole defect class this script exists for.
# ---------------------------------------------------------------------------
if command -v timeout >/dev/null 2>&1; then
  HAVE_TIMEOUT=1
  # `-k`: plain `timeout N cmd` sends SIGTERM and then WAITS FOREVER if the
  # child ignores it. `docker compose` traps SIGTERM to run its own graceful
  # shutdown, so the bound was advisory, not binding — the 2026-09-03 B2 hang
  # ran ~15 minutes against a 600s "timeout". SIGKILL 10s later makes the bound
  # real. Every caller passes the duration as $1, so -k must precede "$@".
  bound() { timeout -k 10s "$@"; }
else
  HAVE_TIMEOUT=0
  warn "'timeout' is not on PATH — docker calls will run UNBOUNDED this run, and PHASE 1 will be skipped (apply-ism.sh waits for OpenSearch in an unbounded loop)."
  bound() { shift; "$@"; }
fi

dkr() { bound "$DOCKER_TIMEOUT" docker "$@"; }

# ---------------------------------------------------------------------------
# GLOBAL DEADLINE (§9/§16.1). A deploy gate that can hang IS the outage it is
# meant to catch: CI blocks, an operator kills it, and the deploy ships
# unqualified — which is worse than not running it, because someone believes it
# ran. Every bound below is additionally clamped to what is left of this budget,
# so the WHOLE script is bounded, not just each call inside it.
#
# Budget = the qualification window (--timeout) + the bootstrap allowance +
# slack for docker itself. DQ_GLOBAL_TIMEOUT overrides it outright.
# ---------------------------------------------------------------------------
GLOBAL_BUDGET="${DQ_GLOBAL_TIMEOUT:-$(( TIMEOUT_SEC + ACL_TIMEOUT + BOOTSTRAP_TIMEOUT * 2 + 120 ))}"
START_EPOCH="$(date +%s)"
GLOBAL_DEADLINE=$(( START_EPOCH + GLOBAL_BUDGET ))

remaining() {  # seconds left in the global budget; never negative
  local left=$(( GLOBAL_DEADLINE - $(date +%s) ))
  [ "$left" -lt 0 ] && left=0
  printf '%s' "$left"
}

# Clamp a requested bound to the global budget. A phase may be given less time
# than it asked for; it may never be given more.
clamp() {  # $1 = requested seconds -> the smaller of it and what remains
  local want="$1" left
  left="$(remaining)"
  if [ "$left" -lt "$want" ]; then printf '%s' "$left"; else printf '%s' "$want"; fi
}

# Returns 0 while there is usable time left. Callers that get non-zero must
# record SKIP REQUIRED — "we ran out of time" is NOT "it passed" (the summary
# turns any required SKIP into exit 2).
have_time() { [ "$(remaining)" -gt 5 ]; }

deadline_skip() {  # $1 = label
  record SKIP REQUIRED "$1" \
    "global ${GLOBAL_BUDGET}s deadline reached before this check could run — raise --timeout / DQ_GLOBAL_TIMEOUT, or fix what is slow. Not evaluated is not passed."
}

COMPOSE_ARGS=()
dc() {  # $1 = wall-clock bound (seconds); rest = docker compose arguments
  local t="$1"; shift
  ( cd "$COMPOSE_DIR" && bound "$t" docker compose ${COMPOSE_ARGS[@]+"${COMPOSE_ARGS[@]}"} "$@" )
}

# ---------------------------------------------------------------------------
# §8/§16.5: nothing this script prints may carry a credential. Log excerpts and
# bootstrap output are external text we did not write, so redact before echoing.
# A redaction FAILURE withholds the text and says so — it never falls through to
# printing the raw bytes.
# ---------------------------------------------------------------------------
redact() {  # reads stdin, writes redacted stdout
  local input out
  input="$(cat)"
  # Rule order matters. The Bearer/Basic rule runs FIRST: the key=value rule
  # below would otherwise consume "Authorization: Bearer" and leave the token
  # itself in the clear. `_` is a valid PRECEDING character so the common
  # CLICKHOUSE_PASSWORD= / INGEST_TOKEN= shapes are caught; a preceding LETTER
  # is not, so the key rule is anchored on a real word boundary
  # ((^|[^A-Za-z0-9])) so that "TopicAuthorizationFailedError: netops.security"
  # keeps its topic name — over-redaction destroys the diagnostic this check
  # exists to hand the operator, and the topic name is not a secret.
  if out="$(printf '%s\n' "$input" | sed -E \
        -e 's/(Bearer|Basic)[[:space:]]+[A-Za-z0-9._~+\/=-]{8,}/<redacted>/Ig' \
        -e 's/(^|[^A-Za-z0-9])(PASS|PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|API_KEY|CREDENTIAL|AUTHORIZATION)([A-Za-z0-9_]*[[:space:]]*[=:][[:space:]]*)[^[:space:],;")]+/\1\2\3<redacted>/Ig' \
        -e 's#(://)[^/[:space:]@]+@#\1<redacted>@#g' 2>&1)"; then
    printf '%s\n' "$out"
  else
    printf '(output withheld: redaction failed — %s)\n' "$(printf '%s' "$out" | tr '\n' ' ' | cut -c1-120)"
  fi
}

# One-line, length-capped, redacted rendering for a detail field.
oneline() { printf '%s' "$1" | redact | tr '\n' ' ' | tr -s ' ' | cut -c1-"${2:-220}"; }

# ---------------------------------------------------------------------------
# Preconditions.
# ---------------------------------------------------------------------------
say ""
say "${C_BOLD}deploy-qualify — post-deploy qualification gate${C_OFF}"
say "  repo:            $REPO_ROOT"
say "  compose dir:     $COMPOSE_DIR"
[ -n "$ENV_FILE_USED" ] && say "  config:          $ENV_FILE_USED"
say "  window:          ${TIMEOUT_SEC}s (poll every ${POLL_INTERVAL}s)"
say ""

if ! command -v docker >/dev/null 2>&1; then
  warn "docker is not on PATH — nothing can be qualified."
  exit 3
fi
if [ ! -f "$COMPOSE_DIR/docker-compose.yml" ]; then
  warn "no docker-compose.yml under $COMPOSE_DIR — run this from a Correlix checkout."
  exit 3
fi
if ! dkr version >/dev/null 2>&1; then
  warn "the docker daemon did not answer within ${DOCKER_TIMEOUT}s — nothing can be qualified."
  exit 3
fi

# Project name. Prefer what the RUNNING containers say over anything we could
# guess: passing the wrong -p silently addresses an empty project, and every
# check would then report "not running" for a perfectly healthy stack.
PROJECT=''
if [ -n "$PROJECT_OPT" ]; then
  PROJECT="$PROJECT_OPT"
elif [ -n "${COMPOSE_PROJECT_NAME:-}" ]; then
  PROJECT="$COMPOSE_PROJECT_NAME"
elif [ -n "${COMPOSE_PROJECT:-}" ]; then
  PROJECT="$COMPOSE_PROJECT"
else
  # `|| DISCOVER_CID=''`: "no container matched" is a legitimate answer here
  # (nothing deployed yet), not an error to abort on — the empty case is
  # handled and named two lines below, never swallowed.
  DISCOVER_CID="$(dc "$DOCKER_TIMEOUT" ps --quiet 2>/dev/null | head -1)" || DISCOVER_CID=''
  if [ -n "$DISCOVER_CID" ]; then
    PROJECT="$(dkr inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$DISCOVER_CID" 2>/dev/null)" || PROJECT=''
  fi
  if [ -z "$PROJECT" ]; then
    PROJECT="netops"
    warn "could not discover the compose project from any running container — assuming '$PROJECT'. Pass --project NAME if that is wrong."
  fi
fi
[ -n "$PROJECT_OPT" ] && COMPOSE_ARGS=(-p "$PROJECT_OPT")
say "  compose project: $PROJECT"
say ""

svc_cid() {  # compose service name -> container id (empty when not running)
  # A no-match `docker ps` is the ANSWER ("that service is not running"), which
  # every caller handles explicitly and reports; it is not a failure to abort
  # on. A genuinely broken daemon was already caught by the `docker version`
  # precondition above.
  dkr ps -q --filter "label=com.docker.compose.project=$PROJECT" \
           --filter "label=com.docker.compose.service=$1" 2>/dev/null | head -1 || true
}

KAFKA_CID="$(svc_cid kafka)"
OPENSEARCH_CID="$(svc_cid opensearch)"
VICTORIA_CID="$(svc_cid victoria)"
EXPORTER_CID="$(svc_cid kafka-exporter)"

# ===========================================================================
# PHASE 1 — BOOTSTRAPS
#
# Everything here is documented-idempotent and verified so from the source in
# this repo (not assumed):
#   * apply-acls.sh — its header: "kafka-acls --add of an existing ACL is a
#     no-op and --remove --force of an absent one is too, so re-running
#     converges"; it also reads the matrix BACK and fails loudly on a partial
#     apply. Piped in on stdin rather than exec'd by path, because the
#     /acls/apply-acls.sh mount exists only under compose.tls.yml.
#   * kafka-init — entrypoint uses `kafka-topics.sh --create --if-not-exists`
#     and only ALTERs partitions when the current count is BELOW the target
#     (Kafka cannot shrink), so a second run changes nothing. `restart: "no"`.
#   * opensearch-init — runs apply-ism.sh, whose header states "Idempotent (PUT
#     replaces; add is best-effort)"; the policy/template/snapshot writes are
#     all PUTs. `restart: "no"`.
#
# B1 is piped into the RUNNING broker (docker exec). B2/B3 recreate their own
# `restart: "no"` one-shot container detached (`up -d --no-deps
# --force-recreate`) and then `docker wait` on it under a bound. That is
# deliberately NOT `docker compose run --rm`: `run` creates a SECOND,
# differently-named container that KEEPS RUNNING when the CLI is killed, which
# is exactly the orphan found on the box after the 2026-09-03 hang. --no-deps
# keeps compose from starting anything else.
# ===========================================================================
# ---------------------------------------------------------------------------
# The canonical netops.* topic set. MUST match kafka-init's entrypoint list in
# deployment/docker/docker-compose.yml (and the compose.tls.yml override, which
# restates it). tests/test_deploy_qualify.py pins the two against each other so
# this copy cannot drift silently — a topic added there and missed here would
# make B2 report a green "all topics present" while a lane is unbootstrapped.
# ---------------------------------------------------------------------------
CANONICAL_TOPICS=(
  netops.applogs netops.syslog netops.syslog.control
  netops.flows netops.flows.raw
  netops.snmptrap
  netops.probes netops.metrics netops.cloud netops.app.identities.v1
  netops.controller_events netops.app.edge netops.verification
  netops.cloudlogs netops.cloudcosts netops.deadletter
  netops.wireless_sessions netops.wireless_events
  netops.security netops.security.audit netops.bgp netops.experience
)

# Names the topics that are absent, one line, space separated. Prints the
# broker error and returns 1 when the list cannot be read at all — "I could not
# look" must never be reported as "nothing is missing" (§16.1).
kafka_missing_topics() {
  local t out rc=0 missing='' topic
  local -a cfg=()
  t="$(clamp "$DOCKER_TIMEOUT")"
  [ "$t" -le 5 ] && { printf 'global deadline reached before the topic list could be read'; return 1; }
  # Same connection choice apply-acls.sh makes: the admin properties staged by
  # tls-entrypoint.sh mean the mTLS listener; without them this is a pre-TLS
  # plaintext lab broker.
  if dkr exec "$KAFKA_CID" test -f /tmp/kafka-tls/admin.properties >/dev/null 2>&1; then
    cfg=(--bootstrap-server kafka:9094 --command-config /tmp/kafka-tls/admin.properties)
  else
    cfg=(--bootstrap-server localhost:9092)
  fi
  out="$(bound "$t" docker exec "$KAFKA_CID" /opt/kafka/bin/kafka-topics.sh "${cfg[@]}" --list 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s' "$(oneline "$out")"
    return 1
  fi
  for topic in "${CANONICAL_TOPICS[@]}"; do
    grep -qx -- "$topic" <<<"$out" || missing="$missing $topic"
  done
  printf '%s' "${missing# }"
  return 0
}

# ---------------------------------------------------------------------------
# Kafka-ACL bootstrap marker (Q6's window floor). See ACL_SETTLE above.
# ---------------------------------------------------------------------------

# Write the marker install.py's record_bus_authorization_time() writes, in the
# same format. Advisory: a marker we cannot write costs Q6 its floor and
# nothing else, so it warns rather than failing the gate — but it never
# pretends to have written one (§16.1).
stamp_acl_marker() {
  local now utc dir
  now="$(date +%s)"
  utc="$(date -u -d "@$now" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'unknown')"
  dir="$(dirname "$ACL_MARKER_FILE")"
  if ! mkdir -p "$dir" 2>/dev/null; then
    warn "could not create $dir to record the ACL-application time — Q6 will use its fixed ${LOG_WINDOW} window."
    return 0
  fi
  if ! { printf '# The SEC-007 Kafka ACL matrix was applied and verified at this\n'
         printf '# moment by scripts/deploy-qualify.sh. Read by Q6 to floor its log\n'
         printf '# window; safe to delete.\n'
         printf 'applied_epoch=%s\n' "$now"
         printf 'applied_utc=%s\n' "$utc"; } > "$ACL_MARKER_FILE" 2>/dev/null; then
    warn "could not write $ACL_MARKER_FILE — Q6 will use its fixed ${LOG_WINDOW} window."
    return 0
  fi
  return 0
}

# The epoch second the ACL matrix was applied, or empty when unknown. An
# unreadable, absent or malformed marker is the "unknown" case: Q6 then behaves
# exactly as it did before this existed.
acl_applied_epoch() {
  local raw
  [ -r "$ACL_MARKER_FILE" ] || return 0
  raw="$(sed -n 's/^applied_epoch=//p' "$ACL_MARKER_FILE" 2>/dev/null | head -1)"
  case "$raw" in
    ''|*[!0-9]*) return 0 ;;
  esac
  printf '%s' "$raw"
}

# Docker's --since duration syntax ("20m", "2h", "90s", "1h30m") as seconds.
# Prints nothing for anything it does not fully understand, so the caller keeps
# the literal string and the pre-existing behaviour rather than guessing.
duration_seconds() {
  local spec="$1" total=0 num unit rest
  case "$spec" in ''|*[!0-9smh]*) return 0 ;; esac
  rest="$spec"
  while [ -n "$rest" ]; do
    num="${rest%%[smh]*}"
    case "$num" in ''|*[!0-9]*) return 0 ;; esac
    rest="${rest#"$num"}"
    unit="${rest%"${rest#?}"}"
    rest="${rest#?}"
    case "$unit" in
      s) total=$(( total + num )) ;;
      m) total=$(( total + num * 60 )) ;;
      h) total=$(( total + num * 3600 )) ;;
      *) return 0 ;;
    esac
  done
  printf '%s' "$total"
}

# Is the ACL matrix already applied? Mirrors apply-acls.sh's OWN definition of
# "verified" (it reads the store back and asserts the router grant plus a >=40
# entry floor), so this cannot drift into a weaker claim than the applier makes.
# Prints "<count>" on success; prints the broker error and returns 1 when the
# store cannot be read; returns 2 when it is readable but NOT yet applied.
KAFKA_ACL_FLOOR="${DQ_KAFKA_ACL_FLOOR:-40}"
kafka_acl_applied() {
  local t out rc=0 count
  local -a cfg=()
  t="$(clamp "$DOCKER_TIMEOUT")"
  [ "$t" -le 5 ] && { printf 'global deadline reached before the ACL store could be read'; return 1; }
  cfg=(--bootstrap-server kafka:9094 --command-config /tmp/kafka-tls/admin.properties)
  out="$(bound "$t" docker exec "$KAFKA_CID" /opt/kafka/bin/kafka-acls.sh "${cfg[@]}" --list 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s' "$(oneline "$out")"
    return 1
  fi
  count="$(printf '%s\n' "$out" | grep -c 'principal=' || true)"
  printf '%s' "$count"
  # Both conditions, exactly as the applier asserts them: a count floor over the
  # whole store AND the load-bearing router grant actually present. A high count
  # with no router grant is a partial matrix, and a partial matrix is an
  # auth-dead bus (the 2026-08-16 incident).
  [ "$count" -ge "$KAFKA_ACL_FLOOR" ] || return 2
  grep -q 'vector-router' <<<"$out" || return 2
  return 0
}

# A killed `docker compose run` leaves its container RUNNING and orphaned
# (`<project>-<service>-run-<hash>`). One was found alive on the box after the
# 2026-09-03 incident. Sweep them, and SAY SO — a silent cleanup would hide the
# very evidence that a previous gate run was killed.
kafka_sweep_orphans() {  # $1 = id, for the log line
  local ids
  ids="$(dkr ps -aq --filter "label=com.docker.compose.project=$PROJECT" \
                    --filter "label=com.docker.compose.service=kafka-init" \
                    --filter "name=-run-" 2>/dev/null || true)"
  [ -z "$ids" ] && return 0
  warn "$1: found orphaned kafka-init 'compose run' container(s) from a previous killed run — removing: $(printf '%s' "$ids" | tr '\n' ' ')"
  printf '%s\n' "$ids" | while IFS= read -r oid; do
    [ -n "$oid" ] || continue
    dkr rm -f "$oid" >/dev/null 2>&1 ||
      warn "$1: could not remove orphan container $oid — remove it by hand before the next run"
  done
  return 0
}

# A `compose up --force-recreate` killed mid-way (a docker call past its bound
# on a loaded host) leaves the OLD container renamed `<12-hex>_<name>` and never
# removed. Every later recreate of that service then fails ("Container … Recreate")
# — one interrupted run broke every following qualify on 2026-11-23 (B3,
# opensearch-init). Sweep that debris, and SAY SO, like kafka_sweep_orphans.
# Only a one-shot's debris is touched: same project + service labels, a
# `<12-hex>_` name prefix, and not running.
oneshot_sweep_recreate_debris() {  # $1 = id, $2 = compose service
  local rows oid oname ostate
  if ! rows="$(dkr ps -a --filter "label=com.docker.compose.project=$PROJECT" \
                         --filter "label=com.docker.compose.service=$2" \
                         --format '{{.ID}} {{.Names}} {{.State}}' 2>&1)"; then
    warn "$1: could not list $2 containers to sweep recreate debris: $(oneline "$rows" 160)"
    return 0
  fi
  while read -r oid oname ostate; do
    [ -n "$oid" ] || continue
    case "$oname" in [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]_*) : ;; *) continue ;; esac
    [ "$ostate" = "running" ] && continue
    warn "$1: found $oname ($ostate), left by a recreate that was killed mid-way — removing it so $2 can be recreated"
    dkr rm -f "$oid" >/dev/null 2>&1 ||
      warn "$1: could not remove $oname — remove it by hand: docker rm -f $oid"
  done <<<"$rows"
  return 0
}

# Run a `restart: "no"` one-shot service to completion, BOUNDED, with no
# orphan. Deliberately NOT `docker compose run --rm`: that creates a second,
# differently-named container which survives the CLI being killed. Starting the
# service container detached and then `docker wait`-ing on it means the bound is
# enforced on a container we can name, stop and report on.
# The container id of the last one-shot run_oneshot started. A one-shot that
# EXITS 0 has proved nothing on its own (that is this whole script's premise),
# so the caller has to be able to read what it actually printed.
ONESHOT_CID=""

run_oneshot() {  # $1 = id, $2 = label, $3 = compose service, $4.. = TOP-LEVEL compose flags
  local id="$1" label="$2" service="$3"; shift 3
  local t out rc=0 cid wait_rc
  ONESHOT_CID=""
  t="$(clamp "$BOOTSTRAP_TIMEOUT")"
  if [ "$t" -le 5 ]; then
    record SKIP REQUIRED "$id $label" \
      "global ${GLOBAL_BUDGET}s deadline reached before the bootstrap could start — not evaluated is not passed"
    return 1
  fi
  oneshot_sweep_recreate_debris "$id" "$service"
  # --force-recreate: the one-shot has usually already exited from install; a
  # plain `up -d` would consider it satisfied and do nothing.
  if ! out="$(dc "$t" "$@" up -d --no-deps --force-recreate "$service" 2>&1)"; then
    record FAIL REQUIRED "$id $label" "could not start the one-shot: $(oneline "$out")"
    return 1
  fi
  cid="$(dc "$(clamp "$DOCKER_TIMEOUT")" "$@" ps -aq "$service" 2>/dev/null | head -1)"
  if [ -z "$cid" ]; then
    record FAIL REQUIRED "$id $label" "started the one-shot but could not resolve its container id"
    return 1
  fi
  ONESHOT_CID="$cid"
  # `docker wait` prints the container's exit code on stdout and blocks until
  # it stops — the bound is what makes that safe.
  wait_rc="$(bound "$t" docker wait "$cid" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    # Timed out (or wait failed). STOP the container: leaving it running is the
    # orphan bug in a different costume.
    dkr stop -t 5 "$cid" >/dev/null 2>&1 ||
      warn "$id: could not stop container $cid after the bound expired — check it by hand"
    record FAIL REQUIRED "$id $label" "TIMED OUT after ${t}s (container stopped)"
    say "    ---- $id output (redacted) ----"
    dkr logs --tail 40 "$cid" 2>&1 | redact | sed 's/^/    | /' || true
    say "    ---- end $id output ----"
    return 1
  fi
  case "$wait_rc" in
    0) return 0 ;;
    *)
      record FAIL REQUIRED "$id $label" "one-shot exited $wait_rc"
      say "    ---- $id output (redacted) ----"
      dkr logs --tail 40 "$cid" 2>&1 | redact | sed 's/^/    | /' || true
      say "    ---- end $id output ----"
      return 1 ;;
  esac
}

say "${C_BOLD}PHASE 1 — bootstraps${C_OFF}"
if [ "$RUN_BOOTSTRAP" -eq 0 ]; then
  record SKIP ADVISORY "B1 kafka ACL matrix"    "--no-bootstrap was passed"
  record SKIP ADVISORY "B2 kafka-init topics"   "--no-bootstrap was passed"
  record SKIP ADVISORY "B3 opensearch-init ISM" "--no-bootstrap was passed"
  record SKIP ADVISORY "B4 router lanes writable" "--no-bootstrap was passed"
elif [ "$HAVE_TIMEOUT" -eq 0 ]; then
  # apply-ism.sh blocks in `until curl -sf .../_cluster/health; do sleep 5; done`
  # with no ceiling of its own. Without `timeout` there is nothing to bound it,
  # and a bootstrap that can hang forever is not a bootstrap this gate may run.
  record SKIP REQUIRED "B1 kafka ACL matrix"    "'timeout' not on PATH — refusing to run an unbounded bootstrap"
  record SKIP REQUIRED "B2 kafka-init topics"   "'timeout' not on PATH — refusing to run an unbounded bootstrap"
  record SKIP REQUIRED "B3 opensearch-init ISM" "'timeout' not on PATH — refusing to run an unbounded bootstrap"
  record SKIP REQUIRED "B4 router lanes writable" "'timeout' not on PATH — refusing to run an unbounded check"
else
  # ---- B1: the Kafka ACL matrix -------------------------------------------
  if ! have_time; then
    deadline_skip "B1 kafka ACL matrix"
  elif [ -z "$KAFKA_CID" ]; then
    record SKIP ADVISORY "B1 kafka ACL matrix" \
      "no running 'kafka' container in project '$PROJECT' — this stack uses an external broker (BROKER_URLS) or the embedded-bus profile is off; the ACL matrix belongs to that broker's operator"
  elif [ ! -r "$ACL_SCRIPT" ]; then
    record FAIL REQUIRED "B1 kafka ACL matrix" \
      "$ACL_SCRIPT is missing or unreadable — the ACL matrix cannot be applied"
  elif ! dkr exec "$KAFKA_CID" test -f /tmp/kafka-tls/admin.properties >/dev/null 2>&1; then
    # NOT applicable, and applying it anyway would be actively harmful: ACLs are
    # PER-RESOURCE, so minting the first ACL on a topic starts denying every
    # principal not named on it. On a plaintext lab broker every client is
    # ANONYMOUS, so that would auth-dead the whole bus (the 2026-08-05 lesson,
    # recorded in apply-acls.sh). ACLs land with TLS phase B, not here.
    record SKIP ADVISORY "B1 kafka ACL matrix" \
      "broker has no /tmp/kafka-tls/admin.properties — pre-TLS plaintext broker. Applying the matrix would create the FIRST ACL on those resources and immediately deny every ANONYMOUS client. Apply it with TLS enablement (install.py TLS phase B / docs/runbooks/tls-enforce-wave.md)."
  else
    # Piped on stdin: /acls/apply-acls.sh is mounted only by compose.tls.yml, so
    # exec'ing that path is a bet on the deployment variant. `sh -s` reads the
    # repo copy — one code path for every layout. Connection defaults are the
    # script's own (admin.properties present => mTLS listener kafka:9094).
    # CHECK FIRST, same lesson as B2 (2026-09-03): re-applying an idempotent
    # matrix costs 13 kafka-acls.sh JVM starts (~240s+ measured, which is what
    # timed this phase out) to change nothing. One read tells us whether there
    # is anything to do, and it uses the applier's own success criteria.
    b1_state=0
    b1_count="$(kafka_acl_applied)" || b1_state=$?
    if [ "$b1_state" -eq 0 ]; then
      record PASS REQUIRED "B1 kafka ACL matrix" \
        "already applied and verified — $b1_count ACL entries live (>= ${KAFKA_ACL_FLOOR} floor) including the load-bearing vector-router grant; the matrix was NOT re-applied (idempotent, and a re-apply costs 13 JVM starts to change nothing)"
    elif [ "$b1_state" -eq 1 ]; then
      record FAIL REQUIRED "B1 kafka ACL matrix" \
        "could not read the ACL store: $b1_count"
    else
    say "  ACL matrix not yet applied ($b1_count entries) — running B1 (piped into container $KAFKA_CID) ..."
    b1_rc=0
    b1_bound="$(clamp "$ACL_TIMEOUT")"
    b1_out="$(bound "$b1_bound" docker exec -i "$KAFKA_CID" sh -s < "$ACL_SCRIPT" 2>&1)" || b1_rc=$?
    if [ "$b1_rc" -eq 0 ]; then
      # Same stamp install.py writes, for the same reason: whatever consumers
      # logged before this instant, they logged without a matrix to authorize
      # them. Q6 reads it below.
      stamp_acl_marker
      record PASS REQUIRED "B1 kafka ACL matrix" \
        "applied and verified: $(oneline "$(printf '%s\n' "$b1_out" | grep -i 'matrix applied' | tail -1)" 120)"
    elif [ "$b1_rc" -eq 124 ]; then
      record FAIL REQUIRED "B1 kafka ACL matrix" "TIMED OUT after ${b1_bound}s"
    else
      record FAIL REQUIRED "B1 kafka ACL matrix" "exit $b1_rc: $(oneline "$b1_out")"
    fi
    if [ "$b1_rc" -ne 0 ]; then
      say "    ---- B1 output (redacted) ----"
      printf '%s\n' "$b1_out" | tail -40 | redact | sed 's/^/    | /'
      say "    ---- end B1 output ----"
    fi
    fi
  fi

  # ---- B2: canonical topic pre-creation ------------------------------------
  #
  # 2026-09-03 BUG FIX. This used to be a bare
  #   docker compose run --rm --no-deps -T kafka-init
  # and it appeared to HANG a real deploy (killed at ~15 min). Diagnosis, from
  # measurement rather than inspection:
  #
  #   * kafka-init's entrypoint runs kafka-topics.sh TWICE per topic (--create
  #     then --describe) over 20 canonical topics = 40 JVM starts. On this stack
  #     one such call is ~5 s (JVM boot + mTLS handshake to kafka:9094), so an
  #     unconditional run costs 200 s MINIMUM and considerably more under load.
  #     It was never hung. It was doing 40 JVM starts to discover that all 20
  #     topics already existed.
  #   * `timeout` without `-k` sent SIGTERM, which the compose CLI traps, so the
  #     600 s bound never actually fired (fixed in bound(), above).
  #   * killing the compose CLI does NOT stop the container it started:
  #     `compose run` leaves a `<project>-kafka-init-run-<hash>` container
  #     RUNNING and then orphaned. One was found alive on the box afterwards.
  #
  # The fix is to stop treating "run the bootstrap" as the check. The CHECK is
  # the topic list; the run is only the remedy when the check fails. So:
  #   1. read the topic list (ONE kafka-topics.sh call, ~5 s);
  #   2. if every canonical topic is present -> PASS without re-running. The
  #      entrypoint is documented-idempotent, so re-running it is a guaranteed
  #      no-op that costs minutes;
  #   3. only if something is missing, run the one-shot BOUNDED, then re-read
  #      the list and judge on THAT. The exit code alone is never the verdict —
  #      it is exactly what "up succeeded but nothing works" hides behind.
  if [ -z "$KAFKA_CID" ]; then
    record SKIP ADVISORY "B2 kafka-init topics" \
      "no running 'kafka' container in project '$PROJECT' — topics live on the external broker"
  elif ! have_time; then
    deadline_skip "B2 kafka-init topics"
  else
    kafka_sweep_orphans "B2"
    b2_missing="$(kafka_missing_topics)"; b2_rc=$?
    if [ "$b2_rc" -ne 0 ]; then
      record FAIL REQUIRED "B2 kafka-init topics" \
        "could not read the topic list from the broker: $(oneline "$b2_missing")"
    elif [ -z "$b2_missing" ]; then
      record PASS REQUIRED "B2 kafka-init topics" \
        "all ${#CANONICAL_TOPICS[@]} canonical topics present on the broker — the one-shot is a documented no-op here and was NOT re-run (it costs ~40 JVM starts to change nothing)"
    else
      say "  missing topic(s): $b2_missing"
      say "  running B2 (kafka-init one-shot) ..."
      if run_oneshot "B2" "kafka-init topics" kafka-init --profile embedded-bus; then :; fi
      # Judge on the LIST, not on the exit code — always, including after a
      # "successful" run.
      b2_missing="$(kafka_missing_topics)"; b2_rc=$?
      if [ "$b2_rc" -ne 0 ]; then
        record FAIL REQUIRED "B2 kafka-init topics" \
          "topic list unreadable after the bootstrap ran: $(oneline "$b2_missing")"
      elif [ -n "$b2_missing" ]; then
        record FAIL REQUIRED "B2 kafka-init topics" \
          "still missing after the bootstrap ran: $b2_missing — producers to these topics fail LOUD (broker auto-create is OFF by design)"
      else
        record PASS REQUIRED "B2 kafka-init topics" \
          "bootstrap ran; all ${#CANONICAL_TOPICS[@]} canonical topics now present (verified by kafka-topics --list, not by exit code)"
      fi
    fi
  fi

  # ---- B3: OpenSearch ISM retention + snapshot policy ----------------------
  if [ -z "$OPENSEARCH_CID" ]; then
    record SKIP REQUIRED "B3 opensearch-init ISM" \
      "no running 'opensearch' container in project '$PROJECT' — apply-ism.sh would block waiting for a cluster that is not there"
  elif ! have_time; then
    deadline_skip "B3 opensearch-init ISM"
  else
    # Same one-shot machinery as B2: `compose run` would leak an orphaned
    # container if this gate is killed, and apply-ism.sh has no ceiling of its
    # own (it blocks in `until curl -sf .../_cluster/health`). Unlike B2 there is
    # no cheap "already applied?" read — the ISM/template/snapshot writes are
    # PUTs with no single queryable summary — so this one always runs, bounded.
    #
    # run_oneshot records a verdict on FAILURE only. B3 used to add nothing on
    # success, so a bootstrap that RAN and one that never ran produced the same
    # thing: no row. That is "docker compose up exited 0" one level up — the
    # exact confidence this gate exists to refuse — and it is worse than a gap,
    # because the summary counted B3 among the steps it had "no failures" for.
    #
    # There is still no queryable summary to read back, so the verdict comes
    # from the bootstrap's OWN output, which is evidence it produced rather
    # than a status it returned: apply-ism.sh prints one marker per step it
    # completed, and the coverage line is printed only if it reached the end.
    # A run that exits 0 having stopped halfway (an OpenSearch that 4xx'd every
    # PUT, a curl that could not resolve the cluster) is caught here.
    if run_oneshot "B3" "opensearch-init ISM" opensearch-init; then
      b3_cid="$ONESHOT_CID"
      b3_log="$(dkr logs --tail 400 "$b3_cid" 2>&1)" || b3_log=""
      b3_missing=""
      for b3_marker in "retention policy applied" \
                       "quarantine retention applied" \
                       "coverage check"; do
        grep -qF "ism: $b3_marker" <<<"$b3_log" ||
          b3_missing="$b3_missing '$b3_marker'"
      done
      b3_bad="$(printf '%s\n' "$b3_log" | grep -E 'ism: (WARNING|ERROR|REFUSING)' || true)"
      if [ -z "$b3_log" ]; then
        record FAIL REQUIRED "B3 opensearch-init ISM" \
          "the one-shot exited 0 but its log ($b3_cid) could not be read — NOTHING proves the retention/snapshot policies were applied, and an unmanaged index grows until the disk fills"
      elif [ -n "$b3_missing" ]; then
        record FAIL REQUIRED "B3 opensearch-init ISM" \
          "the one-shot exited 0 but apply-ism.sh never reported:$b3_missing — retention is NOT proven applied. It said: $(oneline "$b3_bad" 200)"
      elif [ -n "$b3_bad" ]; then
        # Every step completed, but apply-ism.sh named a problem of its own
        # (an unregistered snapshot repository, a refused second writer, a
        # policy PUT that did not take). Retention is applied, so this is not a
        # REQUIRED failure — but it must never vanish into a bare PASS.
        record ADVISORY ADVISORY "B3 opensearch-init ISM" \
          "retention, quarantine retention and the coverage report all completed, but apply-ism.sh reported $(printf '%s\n' "$b3_bad" | grep -c .) problem(s): $(oneline "$b3_bad" 220)"
      else
        record PASS REQUIRED "B3 opensearch-init ISM" \
          "apply-ism.sh ran to completion — retention policy, quarantine retention and the ISM coverage report all reported, with no warnings (verified from the bootstrap's own output, not from its exit code)"
      fi
    fi
  fi

  # ---- B4: every router sink lane is WRITABLE and has its template ---------
  # 2026-09-03, found on the lab while attesting the security findings lane:
  # an UPGRADE that adds a lane adds a vector-router sink and an index template,
  # but the OpenSearch ROLE that lets svc_router create that index is a separate
  # file applied by a separate one-shot. netops-secfindings-* was missing from
  # `netops_writer`, so every bulk write 403'd on `indices:admin/create`, Vector
  # classed it non-retriable and DROPPED the batch — no index, no consumer lag,
  # nothing red. B1/B2/B3 all passed on that stack. This is the check that would
  # not have.
  #
  # READ-ONLY: it PUTs nothing and restarts nothing. The work lives in
  # bootstrap-opensearch.sh --verify so the gate and the bootstrap cannot
  # disagree about what a healthy lane looks like; that script detects the TLS
  # variant from COMPOSE_FILE and authenticates as svc_bootstrap, CA-verified.
  # Bounded like B1/B2 (`bound`, clamped to the global budget).
  OS_VERIFY="$REPO_ROOT/scripts/bootstrap-opensearch.sh"
  if [ -z "$OPENSEARCH_CID" ]; then
    record SKIP REQUIRED "B4 router lanes writable" \
      "no running 'opensearch' container in project '$PROJECT' — lane writability is UNKNOWN, not proven"
  elif [ ! -f "$OS_VERIFY" ]; then
    record SKIP REQUIRED "B4 router lanes writable" \
      "scripts/bootstrap-opensearch.sh is missing from $REPO_ROOT — cannot audit lane writability"
  elif ! have_time; then
    deadline_skip "B4 router lanes writable"
  else
    b4_bound="$(clamp 120)"
    set +e
    b4_out="$(bound "$b4_bound" bash "$OS_VERIFY" --verify 2>&1)"
    b4_rc=$?
    set -e
    if [ "$b4_rc" -eq 0 ]; then
      record PASS REQUIRED "B4 router lanes writable" \
        "$(printf '%s' "$b4_out" | grep -c '^  role: COVERED') lane(s) covered by netops_writer; $(printf '%s' "$b4_out" | grep -c '^  template: PRESENT') template(s) present"
    elif [ "$b4_rc" -eq 124 ] || [ "$b4_rc" -eq 137 ]; then
      record FAIL REQUIRED "B4 router lanes writable" "TIMED OUT after ${b4_bound}s"
    else
      record FAIL REQUIRED "B4 router lanes writable" \
        "exit $b4_rc: $(oneline "$(printf '%s' "$b4_out" | grep -E '^(  role: UNCOVERED|  template: MISSING|!!|FATAL)' | head -4)")"
      say "    ---- B4 output (redacted) ----"
      printf '%s\n' "$b4_out" | redact | sed 's/^/    /'
      say "    ---- end B4 output ----"
    fi
  fi
fi
say ""

# ===========================================================================
# PHASE 2 — QUALIFICATION
# ===========================================================================
# Phase 2's own polling window, clamped to the GLOBAL budget. If Phase 1 ate
# most of the budget, Phase 2 gets what is left rather than extending past it —
# a gate that overruns its stated window is a gate someone will kill, and a
# killed gate is a deploy that ships unqualified.
DEADLINE=$(( $(date +%s) + TIMEOUT_SEC ))
[ "$DEADLINE" -gt "$GLOBAL_DEADLINE" ] && DEADLINE="$GLOBAL_DEADLINE"
PROBE_DETAIL=''

# ---- VictoriaMetrics query plumbing ---------------------------------------
# Established repo idiom (stack-watchdog.sh): docker exec into a container on
# the netops network and speak HTTP to the store. From INSIDE the victoria
# container the address must be 127.0.0.1 — the VM image is minimal and does not
# resolve "localhost" (its own healthcheck uses 127.0.0.1 for the same reason).
urlencode() {  # RFC3986-unreserved passthrough; everything else percent-encoded
  local s="$1" i c out=''
  for (( i = 0; i < ${#s}; i++ )); do
    c="${s:i:1}"
    case "$c" in
      [a-zA-Z0-9.~_-]) out="$out$c" ;;
      *) out="$out$(printf '%%%02X' "'$c")" ;;
    esac
  done
  printf '%s' "$out"
}

# A transport failure is retried (§9: backoff + jitter) before it becomes the
# caller's SKIP. One 8 s wget timeout on a loaded host used to turn a healthy
# required check into SKIPPED and the whole run INCOMPLETE (2026-11-23: Q2c,
# "wget: download timed out"). A 4xx is the query's fault and is not retried.
# Every retry fits inside the global budget, or it is not attempted.
VM_QUERY_ATTEMPTS="${DQ_VM_QUERY_ATTEMPTS:-3}"
VM_QUERY_TIMEOUT=8
vm_body() {  # $1 = PromQL -> raw JSON on stdout; last failure on stdout + rc
  local url out rc=0 attempt=1 delay_ms
  url="http://127.0.0.1:8428/api/v1/query?query=$(urlencode "$1")"
  while :; do
    out="$(dkr exec "$VICTORIA_CID" wget -qO- --timeout="$VM_QUERY_TIMEOUT" "$url" 2>&1)" && {
      printf '%s' "$out"; return 0; }
    rc=$?
    case "$out" in *'HTTP/1.1 4'*|*'HTTP/1.0 4'*) printf '%s' "$out"; return "$rc" ;; esac
    if [ "$attempt" -ge "$VM_QUERY_ATTEMPTS" ]; then
      printf '%s (after %d attempt(s))' "$out" "$attempt"; return "$rc"
    fi
    delay_ms=$(( attempt * 1000 + RANDOM % 1000 ))   # 1-2 s, then 2-3 s
    if [ "$(remaining)" -le $(( delay_ms / 1000 + 1 + VM_QUERY_TIMEOUT + 5 )) ]; then
      printf '%s (after %d attempt(s); no budget left to retry)' "$out" "$attempt"; return "$rc"
    fi
    notice "VictoriaMetrics query attempt $attempt/$VM_QUERY_ATTEMPTS failed ($(oneline "$out" 100)) — retrying"
    sleep "$(( delay_ms / 1000 )).$(printf '%03d' $(( delay_ms % 1000 )))"
    attempt=$(( attempt + 1 ))
  done
}

# On success: the first sample value on stdout, nothing on stderr.
# On failure: the REASON on stderr and a non-zero status. The reason travels on
# stderr rather than in a variable because every caller invokes this inside a
# command substitution — a subshell — where an assignment to a shared variable
# would be discarded and the caller would report a failure with no diagnostic.
# Callers therefore use:  if ! v="$(vm_scalar "$expr" 2>&1)"; then ... "$v" ...
vm_scalar() {  # $1 = PromQL
  local body value
  if ! body="$(vm_body "$1")"; then
    printf 'VictoriaMetrics query transport failed: %s\n' "$(oneline "$body" 140)" >&2
    return 1
  fi
  case "$body" in
    *'"status":"success"'*) : ;;
    *) printf 'VictoriaMetrics returned a non-success response: %s\n' "$(oneline "$body" 140)" >&2
       return 1 ;;
  esac
  value="$(printf '%s' "$body" | sed -n 's/.*"value":\[[^,]*,"\([^"]*\)".*/\1/p' | head -1)"
  if [ -z "$value" ]; then
    printf 'empty result set — the series does not exist (yet)\n' >&2
    return 1
  fi
  printf '%s' "$value"
}

# shellcheck disable=SC2329  # called from probe_q2, which shellcheck cannot see is invoked
vm_labels() {  # $1 = PromQL, $2 = label name -> one distinct label value per line
  local body
  body="$(vm_body "$1")" || return 1
  printf '%s' "$body" | tr ',' '\n' |
    sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p" | sort -u
}

is_num() { grep -qE '^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$' <<<"$1"; }
num_ge() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 >= b + 0) }'; }
# shellcheck disable=SC2329  # called from probe_vector, which shellcheck cannot see is invoked
num_gt() { awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 >  b + 0) }'; }

# ---- bounded polling -------------------------------------------------------
poll_until() {  # $1 = short label, rest = predicate command (sets PROBE_DETAIL)
  local label="$1"; shift
  local attempt=0 now left
  while :; do
    attempt=$((attempt + 1))
    if "$@"; then return 0; fi
    now="$(date +%s)"
    left=$(( DEADLINE - now ))
    if [ "$left" -le 0 ]; then return 1; fi
    printf '    %s… %s: not satisfied yet (attempt %d, %ds of the window left) — %s%s\n' \
      "$C_SKIP" "$label" "$attempt" "$left" "${PROBE_DETAIL:-no detail}" "$C_OFF"
    if [ "$left" -lt "$POLL_INTERVAL" ]; then sleep "$left"; else sleep "$POLL_INTERVAL"; fi
  done
}

say "${C_BOLD}PHASE 2 — qualification (is the platform doing work?)${C_OFF}"

# The consumer-group metrics (Q1/Q2/Q3) come from kafka-exporter, which lives
# behind the OPTIONAL "self-monitoring" compose profile. Its absence is not a
# pass and not a failure: it is an un-answered question, and it is named as one.
EXPORTER_SKIP_REASON="kafka-exporter is not running in project '$PROJECT'. It lives behind the optional 'self-monitoring' compose profile, so kafka_consumergroup_* does not exist and consumer-group liveness CANNOT be evaluated. Remedy: add self-monitoring to COMPOSE_PROFILES in deployment/docker/.env and redeploy, then re-run this gate."
VICTORIA_SKIP_REASON="no running 'victoria' container in project '$PROJECT' — VictoriaMetrics is the only query surface this gate has, so no metric assertion can be evaluated."

METRICS_OK=1
if [ -z "$VICTORIA_CID" ]; then
  METRICS_OK=0
fi

# --- Q1: correlation consumer joined its group ------------------------------
Q1_EXPR='max(kafka_consumergroup_members{consumergroup="netops-correlation"})'
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q1() {
  local v
  if ! v="$(vm_scalar "$Q1_EXPR" 2>&1)"; then
    PROBE_DETAIL="$v"
    return 1
  fi
  if ! is_num "$v"; then PROBE_DETAIL="non-numeric value '$v'"; return 1; fi
  if num_ge "$v" 1; then PROBE_DETAIL="$v member(s)"; return 0; fi
  PROBE_DETAIL="group exists but has $v members — the engine has not joined"
  return 1
}
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "Q1 correlation consumer joined" "$VICTORIA_SKIP_REASON"
elif [ -z "$EXPORTER_CID" ]; then
  record SKIP REQUIRED "Q1 correlation consumer joined" "$EXPORTER_SKIP_REASON"
elif poll_until "Q1 correlation consumer" probe_q1; then
  record PASS REQUIRED "Q1 correlation consumer joined" \
    "kafka_consumergroup_members{consumergroup=\"netops-correlation\"} = $PROBE_DETAIL"
else
  record FAIL REQUIRED "Q1 correlation consumer joined" \
    "no live member of consumer group 'netops-correlation' within ${TIMEOUT_SEC}s ($PROBE_DETAIL). This is the exact 2026-09-02 shape: the container is 'healthy' and the engine is consuming NOTHING. Check its logs for TopicAuthorizationFailedError / UnknownTopicOrPartitionError — one bad topic abandons the whole subscription."
fi

# --- Q1b: every REQUIRED correlation lane is AUTHORIZED ---------------------
# Q1 proves a member joined the group. That is necessary and not sufficient: the
# engine resolves its whole subscription at start(), and aiokafka's
# `_wait_topics` is all-or-nothing — so a single REQUIRED lane the broker refuses
# means the engine consumes NOTHING while the group looks alive on the next
# successful round. The measured case is tracker 309:
# `TopicAuthorizationFailedError: [Error 29] ... netops.controller_events` in the
# scale-miniladder nightly, which NOTHING judged — not the harness, not a rule,
# not this gate. Q6 greps the logs for it afterwards, but a log grep is floored
# out of the install's own bootstrap window and says nothing about the state NOW.
#
# The engine publishes the state directly (tracker 309):
#   corr_required_topic_unavailable{topic,reason}   one series per refused lane,
#                                                   absent when healthy;
#   corr_required_topic_unavailable_count           ALWAYS published, 0 = healthy.
# The count is what makes a PASS meaningful: the labelled gauge is absent both
# when nothing is wrong and when the deployed image predates it, and a gate that
# could not tell those apart would rubber-stamp the second. So absence of the
# count is a SKIP with the reason named, never a PASS.
Q1B_COUNT='max(corr_required_topic_unavailable_count)'
Q1B_TOPICS='corr_required_topic_unavailable > 0'
Q1B_BLOCKED=''
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q1b() {
  local v
  if ! v="$(vm_scalar "$Q1B_COUNT" 2>&1)"; then
    PROBE_DETAIL="$v"
    return 1
  fi
  if ! is_num "$v"; then PROBE_DETAIL="non-numeric value '$v'"; return 1; fi
  if [ "${v%%.*}" = "0" ]; then
    Q1B_BLOCKED=''
    PROBE_DETAIL="$v"
    return 0
  fi
  # Name them. `|| true` only neutralizes an empty label read; the FAIL detail
  # below says "<could not read>" rather than pretending the set is empty.
  Q1B_BLOCKED="$(vm_labels "$Q1B_TOPICS" topic | tr '\n' ' ')" || Q1B_BLOCKED=''
  PROBE_DETAIL="$v refused lane(s): ${Q1B_BLOCKED:-<could not read the topic labels>}"
  return 1
}
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "Q1b correlation lanes authorized" "$VICTORIA_SKIP_REASON"
elif ! vm_scalar "$Q1B_COUNT" >/dev/null 2>&1; then
  # Deliberately BEFORE the poll: polling for a series that structurally does not
  # exist would burn the whole window and then report a timeout, which reads as a
  # fault in the engine rather than in what we can see.
  record SKIP REQUIRED "Q1b correlation lanes authorized" \
    "corr_required_topic_unavailable_count does not exist in VictoriaMetrics. Either the deployed correlation image predates tracker 309 (the gauge ships with it) or VM is not scraping job=\"correlation\" — check src/config/vmscrape*.yml. Per-lane authorization CANNOT be evaluated; 'I could not look' is not 'nothing is wrong'."
elif poll_until "Q1b correlation lane authorization" probe_q1b; then
  record PASS REQUIRED "Q1b correlation lanes authorized" \
    "the engine reports every REQUIRED lane subscribable — corr_required_topic_unavailable_count = $PROBE_DETAIL"
else
  record FAIL REQUIRED "Q1b correlation lanes authorized" \
    "the correlation engine cannot subscribe to $PROBE_DETAIL after ${TIMEOUT_SEC}s. aiokafka resolves the whole subscription at start(), so ONE refused REQUIRED lane means the engine consumes NOTHING on ANY lane — the 2026-08-16 / 2026-09-02 shape, and tracker 309's netops.controller_events. reason=unauthorized: the correlation principal has no Read+Describe grant — apply the SEC-007 matrix again by piping deployment/docker/kafka/apply-acls.sh into the broker (idempotent, and it now reads every correlation grant back; PHASE 1 of this very script does it). reason=absent: the topic was never created, which is kafka-init's job. The engine's /healthz consumer.subscription.principal names the principal the broker refused."
fi

# --- Q2: every netops-router-* group has a member ---------------------------
# The group list is DISCOVERED from the metric, never hardcoded: the router's
# lane set changes with the pipeline (9 today) and a hardcoded list would go
# stale silently. A count of ZERO discovered groups is itself a failure.
Q2_ALL='kafka_consumergroup_members{consumergroup=~"netops-router-.*"}'
Q2_JOINED='kafka_consumergroup_members{consumergroup=~"netops-router-.*"} >= 1'
Q2_FOUND=0
Q2_LIVE=0
Q2_MISSING=''
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q2() {
  local all joined
  if ! all="$(vm_labels "$Q2_ALL" consumergroup)"; then
    PROBE_DETAIL="VictoriaMetrics query failed for $Q2_ALL"
    return 1
  fi
  if [ -z "$all" ]; then
    Q2_FOUND=0; Q2_LIVE=0; Q2_MISSING=''
    PROBE_DETAIL="no netops-router-* consumer group exists at all"
    return 1
  fi
  joined="$(vm_labels "$Q2_JOINED" consumergroup)" || joined=''
  Q2_FOUND="$(printf '%s\n' "$all" | grep -c .)"
  if [ -n "$joined" ]; then Q2_LIVE="$(printf '%s\n' "$joined" | grep -c .)"; else Q2_LIVE=0; fi
  Q2_MISSING="$(comm -23 <(printf '%s\n' "$all") <(printf '%s\n' "$joined") | tr '\n' ' ')"
  if [ "$Q2_LIVE" -gt 0 ] && [ "$Q2_LIVE" -eq "$Q2_FOUND" ]; then
    PROBE_DETAIL="$Q2_LIVE/$Q2_FOUND groups have a live member"
    return 0
  fi
  PROBE_DETAIL="$Q2_LIVE/$Q2_FOUND groups joined; still memberless: ${Q2_MISSING:-<none>}"
  return 1
}
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "Q2 router consumers joined" "$VICTORIA_SKIP_REASON"
elif [ -z "$EXPORTER_CID" ]; then
  record SKIP REQUIRED "Q2 router consumers joined" "$EXPORTER_SKIP_REASON"
elif poll_until "Q2 router consumers" probe_q2; then
  record PASS REQUIRED "Q2 router consumers joined" \
    "discovered $Q2_FOUND netops-router-* group(s), all $Q2_LIVE with a live member"
elif [ "$Q2_FOUND" -eq 0 ]; then
  record FAIL REQUIRED "Q2 router consumers joined" \
    "ZERO netops-router-* consumer groups exist. The router has never joined the bus — see the 2026-08-16 incident (empty KRaft ACL store after a data/kafka wipe left vector-router auth-dead for 80 minutes with every healthcheck green)."
else
  record FAIL REQUIRED "Q2 router consumers joined" \
    "only $Q2_LIVE of $Q2_FOUND discovered netops-router-* groups have a live member after ${TIMEOUT_SEC}s. Memberless: ${Q2_MISSING:-<none>}"
fi

# --- Q2c: every consumer group is CONSUMING, not merely joined (tracker 353) --
# Q2 proves a member is in each router group. On 2026-10-17 (and again on
# 2026-10-30) that was TRUE while netops-router-applogs consumed nothing for
# over an hour: Vector 0.40's kafka source can lose its per-partition consumer
# task across a rebalance (upstream vectordotdev/vector#22006, open, reported
# still present on 0.54/0.55), and the group member stays joined, heartbeating
# and owning the partition while nothing reads it. Q2 PASSED during the stall.
# Membership is not consumption.
#
# So this check reads the BROKER's view, per partition, through kafka-exporter
# (which talks to whatever BROKER_URLS names — the embedded bus or an external
# Kafka-compatible service, same as every other consumer-group check here):
#   C = the group's COMMITTED offset  kafka_consumergroup_current_offset
#   E = the partition's END offset    kafka_topic_partition_current_offset
# and judges each (group, topic, partition) over the qualification window:
#   CONSUMING  C advanced.
#   IDLE       E did not advance (no input) and the backlog E - C is within
#              DQ_Q2_IDLE_LAG_MAX — a quiet lane is not a failure.
#   STALLED    E advanced (records arrived) while C did not move — FAIL. The
#              end-offset rise must be visible at least DQ_Q2_COMMIT_GRACE
#              seconds before the last sample, so a record that lands in the
#              final moments (commit cadence 5 s + one 30 s scrape) is never
#              mistaken for a stall.
#   FROZEN     no input, nothing committed, and a backlog above the tolerance —
#              FAIL: a consumer sitting on unread records is not idle.
#   PENDING    not observed long enough yet (DQ_Q2_MIN_OBSERVE).
# Every router lane AND the correlation group are judged; a partition-level
# wedge cannot hide behind a sibling partition that is moving, because nothing
# is summed. A committed offset that moves BACKWARDS (group reset) re-baselines
# that partition rather than reading as progress.
Q2C_GROUPS='netops-router-.*|netops-correlation'
Q2C_COMMITTED="kafka_consumergroup_current_offset{consumergroup=~\"$Q2C_GROUPS\"}"
Q2C_END='kafka_topic_partition_current_offset'
Q2C_FRESH="time() - max(timestamp(kafka_consumergroup_current_offset{consumergroup=~\"$Q2C_GROUPS\"}))"
Q2C_MIN_OBSERVE="${DQ_Q2_MIN_OBSERVE:-120}"
Q2C_GRACE="${DQ_Q2_COMMIT_GRACE:-60}"
Q2C_IDLE_LAG_MAX="${DQ_Q2_IDLE_LAG_MAX:-100}"
Q2C_MAX_STALENESS="${DQ_Q2_MAX_STALENESS:-120}"
Q2C_LABEL="Q2c consumer groups consuming"

# vm_rows: one TAB-separated row per series — the requested label values in
# order, then the sample value. A series missing any requested label is
# skipped (it cannot be keyed). Failure reasons go to stderr, like vm_scalar.
# shellcheck disable=SC2329  # called from q2c_sample, which shellcheck cannot see is invoked
vm_rows() {  # $1 = PromQL, $2.. = label names
  local expr="$1" body
  shift
  if ! body="$(vm_body "$expr")"; then
    printf 'VictoriaMetrics query transport failed: %s\n' "$(oneline "$body" 140)" >&2
    return 1
  fi
  case "$body" in
    *'"status":"success"'*) : ;;
    *) printf 'VictoriaMetrics returned a non-success response: %s\n' "$(oneline "$body" 140)" >&2
       return 1 ;;
  esac
  printf '%s' "$body" | awk -v want="$*" '
    BEGIN { RS = "\\{\"metric\":"; n = split(want, L, " ") }
    NR > 1 {
      row = ""
      for (i = 1; i <= n; i++) {
        pat = "\"" L[i] "\":\"[^\"]*\""
        if (!match($0, pat)) next
        v = substr($0, RSTART, RLENGTH); sub(/^"[^"]*":"/, "", v); sub(/"$/, "", v)
        row = row v "\t"
      }
      if (!match($0, /"value":\[[^,]*,"[^"]*"/)) next
      s = substr($0, RSTART, RLENGTH); sub(/.*,"/, "", s); sub(/"$/, "", s)
      print row s
    }'
}

# One observation: "epoch<TAB>group<TAB>topic<TAB>partition<TAB>C<TAB>E" per
# partition the groups hold. E comes from the topic side, joined on
# (topic, partition); a group partition with no end-offset series is dropped
# rather than guessed.
# shellcheck disable=SC2329  # called from the Q2c loop below
q2c_sample() {
  local now committed end
  now="$(date +%s)"
  committed="$(vm_rows "$Q2C_COMMITTED" consumergroup topic partition)" || return 1
  end="$(vm_rows "$Q2C_END" topic partition)" || return 1
  # NF guards: an empty query result arrives as one blank line, which must not
  # become a bogus key.
  awk -F '\t' -v OFS='\t' -v now="$now" '
    NR == FNR { if (NF >= 3) e[$1 SUBSEP $2] = $3; next }
    NF < 4 { next }
    ($2 SUBSEP $3) in e { print now, $1, $2, $3, $4, e[$2 SUBSEP $3] }
  ' <(printf '%s\n' "$end") <(printf '%s\n' "$committed")
}

# The judge. PURE: reads every sample row so far on stdin, prints one verdict
# row per (group, topic, partition):
#   group<TAB>topic<TAB>partition<TAB>VERDICT<TAB>detail
# $1 = min observe (s), $2 = commit grace (s), $3 = idle lag tolerance,
# $4 = 1 on the final evaluation (PENDING partitions with enough history are
#      then decided from the evidence that predates the grace period).
q2c_judge() {
  awk -F '\t' -v OFS='\t' -v minobs="$1" -v grace="$2" -v tol="$3" -v final="$4" '
    function lagtxt(e, c) { return (c < 0) ? "unknown (never committed)" : (e - c) }
    {
      n++; ep[n] = $1 + 0; key[n] = $2 SUBSEP $3 SUBSEP $4
      cc[n] = $5 + 0; ee[n] = $6 + 0
      if ($1 + 0 > last) last = $1 + 0
    }
    END {
      cut = last - grace
      for (i = 1; i <= n; i++) {
        k = key[i]
        if (!(k in bep) || cc[i] < lc[k]) {
          # first sight, or the committed offset went BACKWARDS: re-baseline
          bep[k] = ep[i]; bc[k] = cc[i]; be[k] = ee[i]; mep[k] = ""
          if (!(k in order)) { order[k] = ++nk; keys[nk] = k }
        }
        lep[k] = ep[i]; lc[k] = cc[i]; le[k] = ee[i]
        if (ep[i] <= cut && ep[i] > bep[k]) { mep[k] = ep[i]; mc[k] = cc[i]; me[k] = ee[i] }
      }
      for (j = 1; j <= nk; j++) {
        k = keys[j]; split(k, part, SUBSEP)
        span = lep[k] - bep[k]
        dc = lc[k] - bc[k]; de = le[k] - be[k]
        if (dc > 0) {
          v = "CONSUMING"; d = "committed +" dc " in " span "s"
        } else if (span < minobs) {
          v = "PENDING"; d = "observed " span "s of the " minobs "s needed"
        } else if (mep[k] != "" && me[k] > be[k]) {
          v = "STALLED"
          d = "end offset +" (me[k] - be[k]) " (already by " (lep[k] - mep[k]) "s before the last sample) while the committed offset stayed at " lc[k] " for " span "s; lag now " lagtxt(le[k], lc[k])
        } else if (de == 0) {
          if (lc[k] >= 0 && le[k] - lc[k] > tol) {
            v = "FROZEN"; d = "no new records and nothing committed in " span "s, with " (le[k] - lc[k]) " records still unread (tolerance " tol ")"
          } else {
            v = "IDLE"; d = "no new records in " span "s; lag " lagtxt(le[k], lc[k])
          }
        } else if (final == 1 && mep[k] != "") {
          # Records arrived only inside the grace period: too recent to expect
          # a commit. Judge the part of the window that predates them.
          if (lc[k] >= 0 && me[k] - lc[k] > tol) {
            v = "FROZEN"; d = "nothing committed in " span "s with " (me[k] - lc[k]) " records unread before the latest arrivals (tolerance " tol ")"
          } else {
            v = "IDLE"; d = "quiet for " (mep[k] - bep[k]) "s; records arrived only in the last " grace "s, too recent to expect a commit"
          }
        } else {
          v = "PENDING"; d = "records arrived in the last " grace "s; waiting for the commit"
        }
        print part[1], part[2], part[3], v, d
      }
    }'
}

q2c_numeric_ok=1
for q2c_knob in "DQ_Q2_MIN_OBSERVE=$Q2C_MIN_OBSERVE" "DQ_Q2_COMMIT_GRACE=$Q2C_GRACE" \
                "DQ_Q2_IDLE_LAG_MAX=$Q2C_IDLE_LAG_MAX" "DQ_Q2_MAX_STALENESS=$Q2C_MAX_STALENESS"; do
  case "${q2c_knob#*=}" in
    ''|*[!0-9]*) warn "${q2c_knob%%=*} must be a whole number, got '${q2c_knob#*=}'"; q2c_numeric_ok=0 ;;
  esac
done
if [ "$q2c_numeric_ok" -eq 1 ] && [ "$Q2C_MIN_OBSERVE" -le "$Q2C_GRACE" ]; then
  # A stall is only provable from a sample taken before the grace period, so
  # the observation must be longer than the grace. Say so instead of quietly
  # judging nothing.
  warn "DQ_Q2_MIN_OBSERVE (${Q2C_MIN_OBSERVE}s) must exceed DQ_Q2_COMMIT_GRACE (${Q2C_GRACE}s) — raising it to $(( Q2C_GRACE + 60 ))s."
  Q2C_MIN_OBSERVE=$(( Q2C_GRACE + 60 ))
fi

# q2c_fresh: 0 when kafka-exporter's offsets are recent; reason on stderr
# otherwise. A dead exporter leaves the LAST values in VictoriaMetrics, and
# frozen numbers would read as "idle" — the exact rubber stamp this check
# exists to remove.
# shellcheck disable=SC2329  # called below
q2c_fresh() {
  local age
  if ! age="$(vm_scalar "$Q2C_FRESH" 2>&1)"; then
    printf 'cannot read the committed-offset series age: %s\n' "$age" >&2
    return 1
  fi
  if ! is_num "$age"; then printf 'non-numeric series age %s\n' "$age" >&2; return 1; fi
  if num_gt "$age" "$Q2C_MAX_STALENESS"; then
    printf 'the newest committed-offset sample is %ss old (limit %ss) — kafka-exporter or its scrape is not current, so frozen numbers would read as idle lanes\n' "${age%%.*}" "$Q2C_MAX_STALENESS" >&2
    return 1
  fi
  return 0
}

if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "$Q2C_LABEL" "$VICTORIA_SKIP_REASON"
elif [ -z "$EXPORTER_CID" ]; then
  record SKIP REQUIRED "$Q2C_LABEL" "$EXPORTER_SKIP_REASON"
elif [ "$q2c_numeric_ok" -eq 0 ]; then
  record SKIP REQUIRED "$Q2C_LABEL" "a DQ_Q2_* knob is not a whole number (see the warning above) — consumption was not evaluated"
elif ! have_time; then
  deadline_skip "$Q2C_LABEL"
elif ! q2c_why="$(q2c_fresh 2>&1)"; then
  record SKIP REQUIRED "$Q2C_LABEL" "$q2c_why"
else
  # The observation must span at least MIN_OBSERVE (+ one poll, so the last
  # sample lands past it) even when earlier checks used up the shared window —
  # bounded by the global budget, never beyond it (§9).
  q2c_start="$(date +%s)"
  q2c_until="$DEADLINE"
  q2c_need=$(( q2c_start + Q2C_MIN_OBSERVE + POLL_INTERVAL ))
  [ "$q2c_until" -lt "$q2c_need" ] && q2c_until="$q2c_need"
  [ "$q2c_until" -gt "$(( GLOBAL_DEADLINE - 5 ))" ] && q2c_until=$(( GLOBAL_DEADLINE - 5 ))
  q2c_rows=''
  q2c_err=''
  q2c_verdicts=''
  q2c_final=0
  while :; do
    if ! q2c_s="$(q2c_sample 2>&1)"; then
      q2c_err="$q2c_s"
      break
    fi
    [ -n "$q2c_s" ] && q2c_rows="${q2c_rows:+$q2c_rows$'\n'}$q2c_s"
    q2c_now="$(date +%s)"
    [ "$q2c_now" -ge "$q2c_until" ] && q2c_final=1
    q2c_verdicts=''
    if [ -n "$q2c_rows" ] && ! q2c_verdicts="$(printf '%s\n' "$q2c_rows" |
          q2c_judge "$Q2C_MIN_OBSERVE" "$Q2C_GRACE" "$Q2C_IDLE_LAG_MAX" "$q2c_final" 2>&1)"; then
      q2c_err="the Q2c judge itself failed: $q2c_verdicts"
      q2c_verdicts=''
      break
    fi
    # Early PASS: every partition already CONSUMING or IDLE. A STALLED/FROZEN
    # partition keeps the poll going — a late commit turns it CONSUMING.
    # Counted with awk rather than `grep -q` on purpose: under pipefail an
    # early-exiting grep SIGPIPEs its writer and the pipeline's status lies.
    q2c_open="$(printf '%s\n' "$q2c_verdicts" | awk -F '\t' 'NF >= 4 && $4 != "CONSUMING" && $4 != "IDLE" { n++ } END { print n + 0 }')"
    if [ -n "$q2c_verdicts" ] && [ "$q2c_open" -eq 0 ]; then
      break
    fi
    [ "$q2c_final" -eq 1 ] && break
    q2c_left=$(( q2c_until - q2c_now ))
    printf '    %s… Q2c consumption: not decided yet (%ds left) — %s%s\n' "$C_SKIP" "$q2c_left" \
      "$(printf '%s\n' "$q2c_verdicts" | cut -f4 | sort | uniq -c | tr -s ' ' | tr '\n' ' ')" "$C_OFF"
    if [ "$q2c_left" -lt "$POLL_INTERVAL" ]; then sleep "$q2c_left"; else sleep "$POLL_INTERVAL"; fi
  done

  q2c_bad="$(printf '%s\n' "$q2c_verdicts" | awk -F '\t' '$4 == "STALLED" || $4 == "FROZEN" { printf "%s %s[%s] %s: %s; ", $4, $1, $3, $2, $5 }')"
  q2c_pending="$(printf '%s\n' "$q2c_verdicts" | awk -F '\t' '$4 == "PENDING" { printf "%s[%s] %s: %s; ", $1, $3, $2, $5 }')"
  q2c_summary="$(printf '%s\n' "$q2c_verdicts" | awk -F '\t' '
    NF >= 4 { g[$1] = 1; v[$4]++; if ($4 == "CONSUMING") cg[$1] = 1 }
    END {
      ng = 0; for (x in g) ng++
      ncg = 0; for (x in cg) ncg++
      printf "%d group(s): %d partition(s) consuming (in %d group(s)), %d idle", ng, v["CONSUMING"] + 0, ncg, v["IDLE"] + 0
    }')"
  # Freshness is re-read at the END: a verdict resting on samples that went
  # stale during the window (exporter died mid-run) is not a verdict — frozen
  # numbers read as FROZEN/IDLE, never as the truth.
  q2c_stale=''
  if [ -z "$q2c_err" ] && [ -n "$q2c_verdicts" ] && ! q2c_why="$(q2c_fresh 2>&1)"; then
    q2c_stale="$q2c_why"
  fi
  if [ -n "$q2c_err" ]; then
    record SKIP REQUIRED "$Q2C_LABEL" "an offset sample could not be read: $(oneline "$q2c_err" 200)"
  elif [ -n "$q2c_stale" ]; then
    record SKIP REQUIRED "$Q2C_LABEL" "at the end of the window: $q2c_stale"
  elif [ -z "$q2c_verdicts" ]; then
    record SKIP REQUIRED "$Q2C_LABEL" "kafka-exporter exports no committed-offset series for any netops-router-* or netops-correlation group — consumption CANNOT be evaluated (Q1/Q2 say whether the groups exist at all)."
  elif [ -n "$q2c_bad" ]; then
    record FAIL REQUIRED "$Q2C_LABEL" \
      "$(oneline "$q2c_bad" 900)— a joined group that does not commit is not consuming (the 2026-10-17 / 2026-10-30 router wedge, upstream vectordotdev/vector#22006). If OpenSearch/ClickHouse is refusing writes the lane is back-pressured instead (check OpenSearchFloodStageBlock / VectorSinkBufferFilling first); otherwise the router's cx-lane-watch self-heal should restart it within ~5 minutes — re-run this gate after it has. Runbook: docs/runbooks/engine-not-consuming.md §3.4. ($q2c_summary)"
  elif [ -n "$q2c_pending" ]; then
    record SKIP REQUIRED "$Q2C_LABEL" \
      "the window closed before these partitions could be judged: $(oneline "$q2c_pending" 400)— raise --timeout / DQ_GLOBAL_TIMEOUT. Not evaluated is not passed. ($q2c_summary)"
  else
    record PASS REQUIRED "$Q2C_LABEL" "$q2c_summary — every partition either committed new offsets or had no new records to consume"
  fi
fi

# --- Q3: correlation lag is DRAINING, not merely present --------------------
# "Lag exists" proves nothing; a frozen or climbing lag is the signature of a
# consumer that joined and then stopped making progress. Sample repeatedly and
# fail only on a STRICTLY increasing series (a flat or falling series is fine,
# and so is a legitimately idle 0) that is also more than the engine read while
# we watched: three rising samples of a second's worth of events are noise
# (2026-12-13: 21, 59, 92 at 50 events/s), while an engine that reads nothing
# fails on any growth.
q3_judge() {  # $1 = "lag lag …", $2 = events read between first and last sample ('' = unknown)
  awk -v s="$1" -v moved="$2" 'BEGIN {
    n = split(s, a, " ");
    for (i = 2; i <= n; i++) if (!(a[i] + 0 > a[i-1] + 0)) { print "PASS not strictly increasing"; exit }
    if (moved != "" && a[n] + 0 <= moved + 0) { print "PASS rising, but less than the " moved + 0 " events it read meanwhile"; exit }
    print "FAIL" }'
}
Q3_OFFSET_EXPR='sum(kafka_consumergroup_current_offset{consumergroup="netops-correlation"})'
Q3_EXPR='sum(kafka_consumergroup_lag_sum{consumergroup="netops-correlation"})'
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "Q3 correlation lag draining" "$VICTORIA_SKIP_REASON"
elif [ -z "$EXPORTER_CID" ]; then
  record SKIP REQUIRED "Q3 correlation lag draining" "$EXPORTER_SKIP_REASON"
else
  lag_samples=''
  lag_err=''
  taken=0
  q3_from="$(vm_scalar "$Q3_OFFSET_EXPR" 2>&1)" && is_num "$q3_from" || q3_from=''
  while [ "$taken" -lt "$LAG_SAMPLES" ]; do
    if s="$(vm_scalar "$Q3_EXPR" 2>&1)" && is_num "$s"; then
      lag_samples="${lag_samples:+$lag_samples }$s"
      taken=$((taken + 1))
      say "    · Q3 lag sample $taken/$LAG_SAMPLES: $s"
    else
      lag_err="${s:-no diagnostic emitted}"
      break
    fi
    [ "$taken" -lt "$LAG_SAMPLES" ] || break
    remaining=$(( DEADLINE - $(date +%s) ))
    if [ "$remaining" -le 0 ]; then
      # A TREND needs two points. If an earlier assertion spent the whole
      # window, stopping here would report "could not evaluate" for a check
      # that is one sample away from an answer. Allow exactly one extra
      # interval so a second sample is always taken — the overrun is bounded
      # by DQ_LAG_INTERVAL and by nothing else.
      if [ "$taken" -ge 2 ]; then break; fi
      say "    · Q3: window closed after $taken sample(s); taking one more ${LAG_INTERVAL}s apart so a trend can be judged"
      sleep "$LAG_INTERVAL"
    elif [ "$remaining" -lt "$LAG_INTERVAL" ]; then
      sleep "$remaining"
    else
      sleep "$LAG_INTERVAL"
    fi
  done

  if [ "$taken" -eq 0 ]; then
    record SKIP REQUIRED "Q3 correlation lag draining" \
      "no lag sample could be read: ${lag_err:-unknown}"
  elif [ "$taken" -lt 2 ]; then
    record SKIP REQUIRED "Q3 correlation lag draining" \
      "only $taken lag sample was taken (the window closed first) — a trend needs at least two. Raise --timeout or lower DQ_LAG_INTERVAL."
  else
    lag_first="${lag_samples%% *}"
    lag_last="${lag_samples##* }"
    q3_to="$(vm_scalar "$Q3_OFFSET_EXPR" 2>&1)" && is_num "$q3_to" || q3_to=''
    q3_moved=''
    if [ -n "$q3_from" ] && [ -n "$q3_to" ]; then
      q3_moved="$(awk -v a="$q3_from" -v b="$q3_to" 'BEGIN { printf "%.0f", b - a }')"
    fi
    q3_verdict="$(q3_judge "$lag_samples" "$q3_moved")"
    if [ "$q3_verdict" = FAIL ]; then
      record FAIL REQUIRED "Q3 correlation lag draining" \
        "lag is STRICTLY INCREASING across $taken samples: [$lag_samples] (first=$lag_first last=$lag_last). It read ${q3_moved:-an unknown number of} events meanwhile. The engine is falling behind, not draining."
    else
      record PASS REQUIRED "Q3 correlation lag draining" \
        "$taken samples, first=$lag_first last=$lag_last (${q3_verdict#PASS }): [$lag_samples]"
    fi
  fi
fi

# --- Q4 / Q5: the Vector tiers are actually EMITTING ------------------------
# component_kind="sink" is the output side: a tier that receives but emits
# nothing is exactly the silent stall this gate exists to catch. The instance
# label is the scrape target from src/config/vmscrape.yml's 'vector' job.
vector_emit_check() {  # $1 = check id, $2 = human label, $3 = instance label
  local id="$1" label="$2" inst="$3" expr
  expr="sum(increase(vector_component_sent_events_total{component_kind=\"sink\",instance=\"$inst\"}[5m]))"
  # shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
  probe_vector() {
    local v
    if ! v="$(vm_scalar "$expr" 2>&1)"; then PROBE_DETAIL="$v"; return 1; fi
    if ! is_num "$v"; then PROBE_DETAIL="non-numeric value '$v'"; return 1; fi
    if num_gt "$v" 0; then PROBE_DETAIL="$v events in the last 5m"; return 0; fi
    PROBE_DETAIL="0 events sent by any sink in the last 5m"
    return 1
  }
  if [ "$METRICS_OK" -eq 0 ]; then
    record SKIP REQUIRED "$id $label" "$VICTORIA_SKIP_REASON"
  elif poll_until "$id $label" probe_vector; then
    record PASS REQUIRED "$id $label" "instance=$inst — $PROBE_DETAIL"
  else
    record FAIL REQUIRED "$id $label" \
      "instance=$inst emitted NOTHING from any sink within ${TIMEOUT_SEC}s ($PROBE_DETAIL). A running-but-silent Vector tier is a dead pipeline with a green healthcheck."
  fi
}
vector_emit_check "Q4" "vector-aggregator emitting" "$AGG_INSTANCE"
vector_emit_check "Q5" "vector-router emitting"     "$ROUTER_INSTANCE"

# --- Q6: no bootstrap-class Kafka errors in the logs ------------------------
# THE direct regression guard for both incidents. Evaluated once, at the end of
# the window, so it covers everything that happened during qualification. It is
# deliberately NOT a poll: these errors do not "clear" — a subscription
# abandoned at bootstrap stays abandoned until the process restarts.
#
# WINDOW FLOOR (DEFECT-10, 2026-09-06). "The last 20 minutes" is the right
# window for a steady-state deploy and the WRONG one for the first minutes of
# an appliance's life. An install cannot apply the Kafka ACL matrix before the
# broker exists, so phases A and B necessarily run with an empty ACL store and
# the consumers necessarily log GroupAuthorizationFailed /
# TopicAuthorizationFailedError until the matrix lands — then join their groups
# and stay. Those lines are the install's own bootstrap, not a fault, and
# grepping a fixed window guarantees the gate fails on a healthy new appliance.
#
# So Q6 starts its window at the LATER of (now - LOG_WINDOW) and (the moment
# the matrix was applied and verified + ACL_SETTLE). Three properties matter:
#   * steady state is UNCHANGED — the marker is then older than the window, the
#     max() picks the window, and the check is byte-identical to before;
#   * a raised floor is only ever reachable within LOG_WINDOW of a real ACL
#     bootstrap, and it is REPORTED, including how many pre-floor lines were
#     excluded, so nothing is quietly dropped;
#   * a PASS is never granted on an empty window: if the matrix landed less
#     than Q6_MIN_OBSERVE seconds ago, Q6 waits for the difference first.
Q6_PATTERN='TopicAuthorizationFailedError|UnknownTopicOrPartitionError|TOPIC_AUTHORIZATION_FAILED|UNKNOWN_TOPIC_OR_PARTITION|GroupAuthorizationFailed'
Q6_SINCE="$LOG_WINDOW"          # what is handed to `docker logs --since`
Q6_WINDOW_DESC="the last $LOG_WINDOW"
Q6_FLOOR_NOTE=''                # non-empty only when the floor was raised
Q6_SHORT=''                     # non-empty when the post-matrix window is too
                                # short to judge on — a SKIP, never a PASS

q6_acl_at="$(acl_applied_epoch)"
q6_window_s="$(duration_seconds "$LOG_WINDOW")"
if [ -z "$q6_window_s" ]; then
  warn "DQ_LOG_WINDOW='$LOG_WINDOW' is not a duration this script can convert to seconds — Q6 keeps the fixed window and no bootstrap floor is applied."
elif [ -n "$q6_acl_at" ]; then
  q6_now="$(date +%s)"
  q6_floor=$(( q6_acl_at + ACL_SETTLE ))
  if [ "$q6_floor" -gt $(( q6_now - q6_window_s )) ]; then
    # A bootstrap happened inside the window. Make sure we will have looked at
    # a real slice of post-matrix logs before we are willing to say PASS.
    q6_wait=$(( Q6_MIN_OBSERVE - (q6_now - q6_floor) ))
    if [ "$q6_wait" -gt 0 ]; then
      q6_wait_bound="$(clamp "$q6_wait")"
      if [ "$q6_wait_bound" -le 0 ]; then
        warn "the global deadline leaves no room to observe ${Q6_MIN_OBSERVE}s of post-ACL logs for Q6."
      else
        say "  Q6: the Kafka ACL matrix landed $(( q6_now - q6_acl_at ))s ago — waiting ${q6_wait_bound}s so the verdict rests on at least ${Q6_MIN_OBSERVE}s of post-matrix logs ..."
        sleep "$q6_wait_bound"
      fi
    fi
    # Re-read the clock: the wait above is CLAMPED to the global budget, so it
    # can end early. If it did, the window we are about to grep is shorter than
    # the minimum a verdict may rest on — and a `--since` in the future would
    # return no lines at all, i.e. a rubber-stamp PASS. Record that here and
    # downgrade the no-hits verdict to SKIP below: "we could not look long
    # enough" is not "nothing was wrong" (the doctrine in the exit-code table).
    q6_now="$(date +%s)"
    q6_observed=$(( q6_now - q6_floor ))
    if [ "$q6_observed" -lt "$Q6_MIN_OBSERVE" ]; then
      Q6_SHORT="only ${q6_observed}s of post-matrix log time was available and a verdict needs ${Q6_MIN_OBSERVE}s — the global deadline (DQ_GLOBAL_TIMEOUT) left no room to wait for the rest. Re-run once the stack has been up a few minutes."
    fi
    Q6_SINCE="$(date -u -d "@$q6_floor" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$LOG_WINDOW")"
    if [ "$Q6_SINCE" = "$LOG_WINDOW" ]; then
      warn "could not format the ACL-bootstrap floor as a timestamp (no GNU date?) — Q6 keeps the fixed window."
    else
      Q6_WINDOW_DESC="since $Q6_SINCE"
      Q6_FLOOR_NOTE="window floored at the Kafka ACL matrix's application ($(date -u -d "@$q6_acl_at" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf 'epoch %s' "$q6_acl_at")) plus a ${ACL_SETTLE}s client-resubscribe grace: an installer necessarily starts the stack before it can apply the matrix, so everything before that instant was logged with no ACLs to authorize it"
    fi
  fi
fi

q6_rc=0
q6_logs="$(dc "$DOCKER_TIMEOUT" logs --no-color --since "$Q6_SINCE" --tail "$LOG_TAIL" \
             correlation vector-router 2>&1)" || q6_rc=$?
if [ "$q6_rc" -ne 0 ]; then
  record SKIP REQUIRED "Q6 no bootstrap-class Kafka errors" \
    "could not read logs for correlation/vector-router (exit $q6_rc): $(oneline "$q6_logs" 180)"
else
  # `|| true` neutralizes grep's documented exit-1-on-no-match ONLY; the
  # no-match case is the PASS branch immediately below, not a swallowed error.
  q6_hits="$(printf '%s\n' "$q6_logs" | grep -E "$Q6_PATTERN" || true)"
  # When the floor is in effect, say out loud how much was excluded by it —
  # a floor whose size is invisible is a floor nobody can audit.
  q6_excluded=''
  if [ -n "$Q6_FLOOR_NOTE" ]; then
    q6_full_rc=0
    q6_full="$(dc "$DOCKER_TIMEOUT" logs --no-color --since "$LOG_WINDOW" --tail "$LOG_TAIL" \
                 correlation vector-router 2>&1)" || q6_full_rc=$?
    if [ "$q6_full_rc" -eq 0 ]; then
      q6_excluded="$(printf '%s\n' "$q6_full" | grep -Ec "$Q6_PATTERN" || true)"
    fi
  fi
  if [ -z "$q6_hits" ]; then
    q6_detail="none of TopicAuthorizationFailedError / UnknownTopicOrPartitionError / TOPIC_AUTHORIZATION_FAILED / UNKNOWN_TOPIC_OR_PARTITION / GroupAuthorizationFailed in $Q6_WINDOW_DESC"
    if [ -n "$Q6_FLOOR_NOTE" ]; then
      q6_detail="$q6_detail. $Q6_FLOOR_NOTE"
      [ -n "$q6_excluded" ] && [ "$q6_excluded" != "0" ] && \
        q6_detail="$q6_detail; $q6_excluded pre-matrix line(s) in the wider ${LOG_WINDOW} window were excluded on that basis"
    fi
    if [ -n "$Q6_SHORT" ]; then
      record SKIP REQUIRED "Q6 no bootstrap-class Kafka errors" \
        "$q6_detail — but $Q6_SHORT"
    else
      record PASS REQUIRED "Q6 no bootstrap-class Kafka errors" "$q6_detail"
    fi
  else
    q6_count="$(printf '%s\n' "$q6_hits" | grep -c .)"
    q6_detail="$q6_count matching line(s) in $Q6_WINDOW_DESC — a Kafka authorization/topic fault at subscribe() abandons the ENTIRE subscription, not just the offending lane (2026-09-02, 2026-08-16)."
    [ -n "$Q6_FLOOR_NOTE" ] && \
      q6_detail="$q6_detail These are AFTER the ACL matrix was applied, so they are not install bootstrap noise."
    record FAIL REQUIRED "Q6 no bootstrap-class Kafka errors" "$q6_detail"
    say "    ---- first 5 matching log lines (redacted, truncated) ----"
    printf '%s\n' "$q6_hits" | head -5 | redact | cut -c1-240 | sed 's/^/    | /'
    say "    ---- end matching log lines ----"
  fi
fi

# --- Q7: the API is SERVING ------------------------------------------------
# Same convention as stack-watchdog.sh: a 200 with a NON-EMPTY body. An empty
# 200 is not a serving api, and /admin/version is the one route only the api
# binary can answer (nginx `location /` falls through to the SPA).
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q7() {
  local out rc=0 code body
  if ! command -v curl >/dev/null 2>&1; then
    PROBE_DETAIL="curl is not on PATH"
    return 1
  fi
  out="$(curl -sS -m "$API_PROBE_TIMEOUT" ${APP_CACERT:+--cacert "$APP_CACERT"} \
          -w '\nHTTP:%{http_code}' "$API_PROBE_URL" 2>&1)" || rc=$?
  code="$(printf '%s' "$out" | sed -n 's/.*HTTP:\([0-9]*\).*/\1/p' | tail -1)"
  body="$(printf '%s' "$out" | sed 's/HTTP:[0-9]*//' | tr -d '[:space:]')"
  if [ "$rc" -eq 0 ] && [ "${code:-}" = "200" ] && [ -n "$body" ]; then
    PROBE_DETAIL="HTTP 200 with a non-empty body"
    return 0
  fi
  if [ -z "$body" ] && [ "${code:-}" = "200" ]; then
    PROBE_DETAIL="HTTP 200 but an EMPTY body — not a serving api"
  else
    PROBE_DETAIL="curl rc=$rc HTTP=${code:-none}: $(oneline "$out" 140)"
  fi
  return 1
}
if poll_until "Q7 api serving" probe_q7; then
  record PASS REQUIRED "Q7 api serving" "$API_PROBE_URL — $PROBE_DETAIL"
else
  record FAIL REQUIRED "Q7 api serving" "$API_PROBE_URL — $PROBE_DETAIL"
fi

# --- Q12: the HTTPS front door negotiates POST-QUANTUM HYBRID key exchange ---
# nginx/tls.conf offers X25519MLKEM768 (+ SecP256r1MLKEM768, SecP384r1MLKEM1024)
# ahead of the classical groups by default; the TAC-only TLS_PQ_KEX=deferred
# break-glass removes the hybrids (docs/runbooks/tls-mtls.md §5a). A config line
# is not evidence, so this check makes real handshakes against the published
# 443 listener:
#   hybrid   a client offering ONLY X25519MLKEM768 must negotiate it
#   classic  a client offering ONLY X25519 (TLS 1.3) must still be served
#   tls12    a TLS 1.2 client must still be served
# Hybrids PREFERRED, never required: the classical and TLS 1.2 legs are REQUIRED
# whatever the knob says (a front door that locks out an ordinary browser is
# broken). The hybrid leg is REQUIRED by default and ADVISORY while
# TLS_PQ_KEX=deferred — TAC turned it off on purpose, and the verdict says so.
#
# THE CLIENT. Neither the stock nginx image nor most hosts ship an OpenSSL CLI
# that knows ML-KEM (OpenSSL >= 3.5). In order: DQ_PQ_PROBE_IMAGE (any image
# with OpenSSL >= 3.5), the host's own openssl if it is >= 3.5, then the image
# the running `kafka` service was started from (apache/kafka 4.1 carries 3.5).
# The image is run as a THROWAWAY client — `docker run --rm --pull never
# --network host --read-only --cap-drop ALL` — never exec'd into a stack
# container, and never pulled (an air-gapped appliance must not reach out).
#
# pq_parse_mode: TLS_PQ_KEX exactly as tlsconfig.readPQKexSetting and the
# nginx entrypoint parse it -> hybrid | deferred | invalid.
pq_parse_mode() {
  local v
  v="$(printf '%s' "$1" | tr '\n\r\t' '   ' | sed -e 's/^ *//' -e 's/ *$//' | cut -c1-32 | tr '[:upper:]' '[:lower:]')"
  case "$v" in
    ''|hybrid) printf 'hybrid' ;;
    deferred)  printf 'deferred' ;;
    *)         printf 'invalid' ;;
  esac
}

# pq_group: one `openssl s_client -brief` transcript -> "ok:<group>" or
# "fail:<reason>". OpenSSL 3.5 prints a provider (hybrid) group as
# "Negotiated TLS1.3 group: X25519MLKEM768" and a classical one as
# "Peer Temp Key: X25519, 253 bits" / "Peer Temp Key: ECDH, prime256v1, 256 bits".
pq_group() {
  local out="$1" g
  if ! grep -q 'CONNECTION ESTABLISHED' <<<"$out"; then
    # The first line that says why — but never the self-signed-certificate
    # notice s_client prints for every handshake it does not verify.
    g="$(awk 'tolower($0) !~ /^(verify error|verification error)/ && tolower($0) ~ /alert|error|refused|unknown|invalid|timed out/ { print; exit }' <<<"$out")"
    # "28BB…:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake
    # failure:ssl/record/…" -> "refused: ssl/tls alert handshake failure"
    case "$g" in
      *':error:'*':SSL routines:'*)
        g="refused: $(sed -E 's/^.*:SSL routines:[^:]*:([^:]*).*$/\1/' <<<"$g")" ;;
    esac
    g="$(oneline "${g:-no handshake and no error line from s_client}" 120)"
    printf 'fail:%s' "${g% }"
    return 0
  fi
  g="$(printf '%s\n' "$out" | sed -n 's/^Negotiated TLS1\.3 group: *\([A-Za-z0-9_-]*\).*/\1/p' | head -1)"
  if [ -z "$g" ]; then
    g="$(printf '%s\n' "$out" | sed -n 's/^\(Peer\|Server\) Temp Key: *\(ECDH, *\)\{0,1\}\([A-Za-z0-9_-]*\).*/\3/p' | head -1)"
  fi
  printf 'ok:%s' "${g:-unknown-group}"
}

# pq_judge: mode + the three leg results -> "VERDICT CLASS<TAB>detail".
pq_judge() {  # $1 mode (hybrid|deferred|invalid), $2 hybrid leg, $3 classic leg, $4 tls12 leg
  local mode="$1" hyb="$2" cls="$3" t12="$4" legs
  legs="hybrid-only client: ${hyb#*:}; X25519-only client: ${cls#*:}; TLS 1.2 client: ${t12#*:}"
  case "$cls" in ok:*|unrun:*) ;; *)
    printf 'FAIL REQUIRED\tthe front door REFUSED a classical-only TLS 1.3 client — hybrids must be preferred, never required. %s' "$legs"; return 0 ;;
  esac
  case "$t12" in ok:*|unrun:*) ;; *)
    printf 'FAIL REQUIRED\tthe front door REFUSED a TLS 1.2 client. %s' "$legs"; return 0 ;;
  esac
  # A client that never ran says nothing about the front door.
  case "$hyb $cls $t12" in *unrun:*)
    printf 'SKIP REQUIRED\ta probe client did not finish, so the front door was not judged. Run this again. %s' "$legs"; return 0 ;;
  esac
  if [ "$mode" = deferred ]; then
    case "$hyb" in
      ok:*) printf 'ADVISORY ADVISORY\tTLS_PQ_KEX=deferred is set but the front door STILL negotiates %s — the break-glass did not apply; read the nginx container log (component=nginx-tls-pq-kex). %s' "${hyb#ok:}" "$legs" ;;
      *)    printf 'ADVISORY ADVISORY\tTLS_PQ_KEX=deferred (TAC break-glass): post-quantum hybrid key exchange is OFF, classical clients served. Remove the line from .env and recreate nginx to restore it. %s' "$legs" ;;
    esac
    return 0
  fi
  local typo=''
  [ "$mode" = invalid ] && typo=' (TLS_PQ_KEX holds an unrecognised value; it fails closed to hybrid, as here)'
  case "$hyb" in
    ok:X25519MLKEM768)
      printf 'PASS REQUIRED\thybrid X25519MLKEM768 negotiated, classical and TLS 1.2 clients still served%s. %s' "$typo" "$legs" ;;
    ok:*)
      printf 'FAIL REQUIRED\ta client offering ONLY X25519MLKEM768 negotiated %s — not the hybrid. %s' "${hyb#ok:}" "$legs" ;;
    *)
      printf 'FAIL REQUIRED\tthe front door REFUSED a post-quantum hybrid client%s — classical-only key exchange. Check the nginx image carries OpenSSL >= 3.5 (docker run --rm <image> nginx -V) and the container log line component=nginx-tls-pq-kex. %s' "$typo" "$legs" ;;
  esac
}

# pq_openssl_ok: "OpenSSL 3.5.4 30 Sep 2025 ..." -> 0 when >= 3.5.
pq_openssl_ok() {
  local maj min
  maj="$(printf '%s' "$1" | sed -n 's/^OpenSSL \([0-9]*\)\.\([0-9]*\).*/\1/p' | head -1)"
  min="$(printf '%s' "$1" | sed -n 's/^OpenSSL \([0-9]*\)\.\([0-9]*\).*/\2/p' | head -1)"
  [ -n "$maj" ] && [ -n "$min" ] || return 1
  [ "$maj" -gt 3 ] || { [ "$maj" -eq 3 ] && [ "$min" -ge 5 ]; }
}

PQ_IMAGE=''      # empty = the host's own openssl is the client
PQ_TOOL_DESC=''
# pq_openssl: run `openssl "$@"` with the resolved client, bounded. In an image
# it is a NAMED throwaway container; if the bound fires, the docker CLI dies but
# the container would not, so it is force-removed by name and the removal's
# own failure is reported, never swallowed (the 2026-09-03 orphan lesson).
pq_openssl() {  # $1 = image ('' = host), $2 = bound seconds, rest = openssl args
  local img="$1" secs="$2" name out rc=0 rmout; shift 2
  if [ -z "$img" ]; then
    out="$(bound "$(clamp "$secs")" openssl "$@" </dev/null 2>&1)" || rc=$?
    printf '%s' "$out"; return "$rc"
  fi
  # Every call runs in a $(…) subshell, so a counter would never advance: the
  # subshell's own pid is what differs from probe to probe.
  name="dq-pq-probe-$$-$BASHPID"
  out="$(bound "$(clamp "$secs")" docker run --rm --name "$name" --pull never --network host \
          --read-only --cap-drop ALL --security-opt no-new-privileges:true \
          --entrypoint openssl "$img" "$@" </dev/null 2>&1)" || rc=$?
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    rmout="$(dkr rm -f "$name" 2>&1)" || out="$out (and the probe container $name could not be removed: $(oneline "$rmout" 100))"
  fi
  printf '%s' "$out"; return "$rc"
}

pq_short() { awk '{ print $1, $2; exit }' <<<"$1"; }  # "OpenSSL 3.5.4 30 Sep…" -> "OpenSSL 3.5.4"

pq_resolve_tool() {  # sets PQ_IMAGE / PQ_TOOL_DESC; returns 1 with PQ_TOOL_DESC = why not
  local img v tried=''
  if [ -n "${DQ_PQ_PROBE_IMAGE:-}" ]; then
    v="$(pq_openssl "$DQ_PQ_PROBE_IMAGE" "$DOCKER_TIMEOUT" version)" || v="(failed) $v"
    if pq_openssl_ok "$v"; then PQ_IMAGE="$DQ_PQ_PROBE_IMAGE"; PQ_TOOL_DESC="$DQ_PQ_PROBE_IMAGE ($(pq_short "$v"))"; return 0; fi
    PQ_TOOL_DESC="DQ_PQ_PROBE_IMAGE=$DQ_PQ_PROBE_IMAGE has no OpenSSL >= 3.5: $(oneline "$v" 100)"
    return 1
  fi
  if command -v openssl >/dev/null 2>&1; then
    v="$(pq_openssl '' 10 version)" || v="(failed) $v"
    if pq_openssl_ok "$v"; then PQ_IMAGE=''; PQ_TOOL_DESC="host openssl ($(pq_short "$v"))"; return 0; fi
    tried="host openssl is '$(oneline "$v" 40)'"
  else
    tried="no openssl on the host"
  fi
  if [ -n "$KAFKA_CID" ]; then
    img="$(dkr inspect -f '{{.Config.Image}}' "$KAFKA_CID" 2>&1)" || img=''
    if [ -n "$img" ]; then
      v="$(pq_openssl "$img" "$DOCKER_TIMEOUT" version)" || v="(failed) $v"
      if pq_openssl_ok "$v"; then PQ_IMAGE="$img"; PQ_TOOL_DESC="${img%%@*} ($(pq_short "$v"))"; return 0; fi
      tried="$tried; the kafka image $img answered '$(oneline "$v" 60)'"
    fi
  else
    tried="$tried; no running kafka container to borrow a client from"
  fi
  PQ_TOOL_DESC="no OpenSSL >= 3.5 client available ($tried). Remedy: set DQ_PQ_PROBE_IMAGE to any local image whose openssl is >= 3.5, or install OpenSSL >= 3.5 on the host."
  return 1
}

pq_leg() {  # $1 target host:port, rest = s_client options -> "ok:<group>" | "fail:<reason>" | "unrun:<reason>"
  local target="$1" out rc try; shift
  for try in 1 2; do
    rc=0
    out="$(pq_openssl "$PQ_IMAGE" 20 s_client -connect "$target" -servername localhost -brief "$@")" || rc=$?
    case "$rc" in
      124|137) out="no answer in 20 s (try $try)" ;;
      125|126|127) out="the client could not start (try $try): $(oneline "$out" 160)" ;;
      *) pq_group "$out"; return 0 ;;  # s_client exits 1 on a refused handshake; the transcript is the verdict
    esac
  done
  printf 'unrun:%s' "$out"
}

Q12_LABEL="Q12 TLS front door: post-quantum hybrid key exchange"
NGINX_CID="$(svc_cid nginx)"
if [ -z "$NGINX_CID" ]; then
  record SKIP REQUIRED "$Q12_LABEL" "no running 'nginx' container in project '$PROJECT' — the front door cannot be probed."
elif ! have_time; then
  deadline_skip "$Q12_LABEL"
else
  q12_mounts="$(dkr inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' "$NGINX_CID" 2>&1)" || q12_mounts="(inspect failed) $q12_mounts"
  if ! grep -qx '/etc/nginx/conf.d/tls.conf' <<<"$q12_mounts"; then
    case "$q12_mounts" in
      '(inspect failed)'*) record SKIP REQUIRED "$Q12_LABEL" "could not read the nginx container's mounts: $(oneline "$q12_mounts" 140)" ;;
      *) record SKIP ADVISORY "$Q12_LABEL" "no TLS front on this install (tls.conf is not mounted: the declared-plaintext baseline) — nothing to qualify." ;;
    esac
  else
    # Only TLS_PQ_KEX is extracted from the container's environment; nothing
    # else in it is kept or printed. An unreadable environment reads as unset,
    # i.e. the hybrid default — the STRICTER expectation, so a failed inspect
    # can never excuse a classical-only front door.
    q12_raw="$(dkr inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$NGINX_CID" 2>&1 | sed -n 's/^TLS_PQ_KEX=//p' | head -1)" || q12_raw=''
    q12_mode="$(pq_parse_mode "$q12_raw")"
    q12_class=REQUIRED
    [ "$q12_mode" = deferred ] && q12_class=ADVISORY
    q12_target="${DQ_TLS_TARGET:-}"
    if [ -z "$q12_target" ]; then
      q12_ports="$(dkr port "$NGINX_CID" 8443/tcp 2>&1)" || q12_ports=''  # unpublished = no answer; named below as "not published"
      q12_port="$(grep -m1 -E '^[0-9.]+:[0-9]+$' <<<"$q12_ports" || true)"  # no IPv4 binding = empty, handled below
      case "$q12_port" in
        '')        ;;
        0.0.0.0:*) q12_target="127.0.0.1:${q12_port##*:}" ;;
        *)         q12_target="$q12_port" ;;
      esac
    fi
    if [ -z "$q12_target" ]; then
      record SKIP "$q12_class" "$Q12_LABEL" "tls.conf is mounted but nginx's 8443 is not published on an IPv4 address — set DQ_TLS_TARGET=host:port to probe it."
    elif ! pq_resolve_tool; then
      record SKIP "$q12_class" "$Q12_LABEL" "$PQ_TOOL_DESC"
    else
      q12_out="$(pq_judge "$q12_mode" \
        "$(pq_leg "$q12_target" -groups X25519MLKEM768 -tls1_3)" \
        "$(pq_leg "$q12_target" -groups X25519 -tls1_3)" \
        "$(pq_leg "$q12_target" -tls1_2)")"
      q12_head="${q12_out%%$'\t'*}"
      record "${q12_head% *}" "${q12_head#* }" "$Q12_LABEL" "$q12_target via $PQ_TOOL_DESC — ${q12_out#*$'\t'}"
    fi
  fi
fi

# --- Q11 (REQUIRED): are the MONITORED DEVICES reporting? --------------------
# Every check above proves the pipeline CAN move data. None of them proves data
# is ARRIVING. On 2026-11-14 the lab gateway went down for 24 hours: no syslog,
# trap, flow or poll result reached the platform from any device, and this gate
# returned QUALIFIED 13/13 several times, because the consumers were joined,
# the Vector tiers were emitting (Correlix's own app logs) and lag was zero.
# The same gap was noted after the 2026-11-01 lab-gateway incident.
#
# THE EXPECTED-ACTIVITY GUARD is the inventory itself: netops_monitored_devices_
# total, the api's own count of devices it is told to watch. Zero devices is a
# fresh install and is an ADVISORY skip — a gate that fails every new appliance
# before its first device is added gets bypassed. One or more devices means
# telemetry is expected, so silence on every lane is a failure.
#
# THE LANES, each read from where the data first enters the platform so that a
# consumer replaying a backlog can never look like fresh device traffic:
#   polling  collector_targets_reachable (the api's SNMP/NETCONF collectors)
#   syslog   vector-aggregator's syslog_in source (fed by syslog-ng)
#   traps    vector-aggregator's trap_in source
#   flows    goflow2's producer offsets on netops.flows.raw (kafka-exporter);
#            without kafka-exporter, vector-router's kafka_flows_raw source
# A lane whose series does not exist at all (an NMS-only install has no SNMP
# collectors) is left out; a lane that could not be READ is named as such and
# never counted as silent or as reporting.
#
# PASS: at least one lane carried device telemetry inside the window.
# FAIL: none did. When every lane that has a history went quiet within ten
#       minutes of each other, the verdict says so: the path to the devices
#       (gateway, route, firewall) is the likely cause, not the pipeline.

# fmt_utc: epoch seconds -> "YYYY-MM-DD HH:MM UTC". GNU date first; BusyBox and
# BSD date do not take -d @epoch, and a timestamp that cannot be pretty-printed
# is still a fact, so the fallback prints the raw epoch instead of failing the
# whole check. The `2>/dev/null` is that inspected, optional formatting step.
# shellcheck disable=SC2329  # reached through probe_q11, which poll_until invokes indirectly
fmt_utc() {
  local s="${1%%.*}"
  date -u -d "@$s" '+%Y-%m-%d %H:%M UTC' 2>/dev/null || printf 'epoch %s' "$s"
}

# ago_text: seconds between two epochs as "3d 2h" / "4h 10m" / "7m".
# shellcheck disable=SC2329  # reached through probe_q11, which poll_until invokes indirectly
ago_text() {  # $1 now, $2 then
  awk -v n="$1" -v t="$2" 'BEGIN {
    d = int(n - t); if (d < 0) d = 0
    if (d >= 86400)     printf "%dd %dh", d / 86400, (d % 86400) / 3600
    else if (d >= 3600) printf "%dh %dm", d / 3600, (d % 3600) / 60
    else                printf "%dm", d / 60
  }'
}

# sources_judge — PURE (tests/test_deploy_qualify.py runs this shipped function).
#   $1 now (epoch)  $2 window (minutes)  $3 monitored-device count (or a reason)
#   $4.. one spec per lane: "name|fresh|last"
#        fresh: 1 reported inside the window · 0 did not · ? could not be read
#        last:  epoch of the newest arrival in the last 48 h, or empty for none
# Prints "VERDICT<TAB>detail" where VERDICT is PASS, FAIL, SKIP (could not
# judge — a required question left unanswered) or NODEV (no devices, nothing is
# expected to report).
# shellcheck disable=SC2329  # reached through probe_q11, which poll_until invokes indirectly
sources_judge() {
  local now="$1" win="$2" dev="$3"; shift 3
  if ! is_num "$dev"; then
    printf 'SKIP\tthe monitored-device count could not be read (%s), so whether any device should be reporting is unknown' "$dev"
    return 0
  fi
  if ! num_gt "$dev" 0; then
    printf 'NODEV\tthe inventory holds no monitored devices, so none is expected to report (a fresh install) — nothing to judge'
    return 0
  fi
  local spec name rest fresh last fresh_l='' silent='' unread='' n_read=0 n_ts=0 lo='' hi=''
  for spec in "$@"; do
    name="${spec%%|*}"; rest="${spec#*|}"
    fresh="${rest%%|*}"; last="${rest#*|}"
    case "$fresh" in
      1) fresh_l="${fresh_l:+$fresh_l, }$name" ;;
      0)
        n_read=$((n_read + 1))
        if is_num "$last" && num_gt "$last" 0; then
          n_ts=$((n_ts + 1))
          silent="${silent:+$silent; }$name silent since $(fmt_utc "$last") ($(ago_text "$now" "$last") ago)"
          if [ -z "$lo" ] || num_gt "$lo" "$last"; then lo="$last"; fi
          if [ -z "$hi" ] || num_gt "$last" "$hi"; then hi="$last"; fi
        else
          silent="${silent:+$silent; }$name: nothing in the last 48 h"
        fi ;;
      *) unread="${unread:+$unread, }$name" ;;
    esac
  done
  if [ -n "$fresh_l" ]; then
    printf 'PASS\t%s monitored device(s); device telemetry arrived within the last %sm on: %s' "$dev" "$win" "$fresh_l"
    [ -n "$silent" ] && printf ' · quiet lanes: %s' "$silent"
    [ -n "$unread" ] && printf ' · could not read: %s' "$unread"
    return 0
  fi
  if [ "$n_read" -eq 0 ]; then
    printf 'SKIP\tno device-telemetry lane could be read (%s), so whether the %s monitored device(s) are reporting is unknown' "${unread:-none present}" "$dev"
    return 0
  fi
  printf 'FAIL\t%s monitored device(s) in the inventory, but NO device telemetry arrived in the last %sm — %s' "$dev" "$win" "$silent"
  [ -n "$unread" ] && printf '; could not read: %s' "$unread"
  if [ "$n_ts" -ge 2 ] && ! num_gt "$(awk -v a="$hi" -v b="$lo" 'BEGIN { print a - b }')" 600; then
    printf ' · every lane stopped at the same time (within 10 minutes, around %s) — the path to the devices (gateway, route, firewall) is the likely cause, not the pipeline: check that this server can still reach the devices' "$(fmt_utc "$hi")"
  fi
  return 0
}

# q11_lane: one lane's spec. $1 name, $2 "fresh" PromQL, $3 "last arrival"
# PromQL. Prints "name|fresh|last", or nothing when the lane's series does not
# exist at all (that lane is not part of this install).
# shellcheck disable=SC2329  # reached through probe_q11, which poll_until invokes indirectly
q11_lane() {
  local name="$1" fexpr="$2" lexpr="$3" f l
  if ! f="$(vm_scalar "$fexpr" 2>&1)"; then
    case "$f" in
      *'empty result set'*) return 0 ;;
      *) printf '%s|?|' "$name"; return 0 ;;
    esac
  fi
  if ! is_num "$f"; then printf '%s|?|' "$name"; return 0; fi
  if num_gt "$f" 0; then f=1; else f=0; fi
  if ! l="$(vm_scalar "$lexpr" 2>&1)" || ! is_num "$l"; then l=''; fi
  printf '%s|%s|%s' "$name" "$f" "$l"
}

# A counter lane: increase inside the window, and the last minute it moved.
# shellcheck disable=SC2329  # reached through probe_q11, which poll_until invokes indirectly
q11_counter_lane() {  # $1 name, $2 counter selector
  q11_lane "$1" \
    "sum(increase($2[${SOURCES_WINDOW_MIN}m]))" \
    "tlast_over_time((sum(increase($2[5m])) > 0)[48h:1m])"
}

Q11_LABEL="Q11 monitored sources reporting"
Q11_VERDICT=''
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q11() {
  local dev lanes=() spec out
  if ! dev="$(vm_scalar 'sum(netops_monitored_devices_total)' 2>&1)"; then
    dev="netops_monitored_devices_total: $(oneline "$dev" 120)"
  fi
  spec="$(q11_lane polling \
    "max(max_over_time(collector_targets_reachable[${SOURCES_WINDOW_MIN}m]))" \
    'tlast_over_time((max(collector_targets_reachable) > 0)[48h:1m])')"
  [ -n "$spec" ] && lanes+=("$spec")
  spec="$(q11_counter_lane syslog "vector_component_received_events_total{component_id=\"syslog_in\",instance=\"$AGG_INSTANCE\"}")"
  [ -n "$spec" ] && lanes+=("$spec")
  spec="$(q11_counter_lane traps "vector_component_received_events_total{component_id=\"trap_in\",instance=\"$AGG_INSTANCE\"}")"
  [ -n "$spec" ] && lanes+=("$spec")
  if [ -n "$EXPORTER_CID" ]; then
    spec="$(q11_counter_lane flows 'kafka_topic_partition_current_offset{topic="netops.flows.raw"}')"
  else
    spec="$(q11_counter_lane flows "vector_component_received_events_total{component_id=\"kafka_flows_raw\",instance=\"$ROUTER_INSTANCE\"}")"
  fi
  [ -n "$spec" ] && lanes+=("$spec")
  out="$(sources_judge "$(date +%s)" "$SOURCES_WINDOW_MIN" "$dev" ${lanes[@]+"${lanes[@]}"})"
  Q11_VERDICT="${out%%$'\t'*}"
  PROBE_DETAIL="${out#*$'\t'}"
  # Keep polling only while the answer is "not yet": a fresh install whose first
  # poll cycle is still running gets the rest of the window to report.
  [ "$Q11_VERDICT" != FAIL ]
}

if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "$Q11_LABEL" "$VICTORIA_SKIP_REASON"
else
  poll_until "Q11" probe_q11 || true  # a FAIL verdict is recorded below, never swallowed
  case "$Q11_VERDICT" in
    PASS)  record PASS REQUIRED "$Q11_LABEL" "$PROBE_DETAIL" ;;
    FAIL)  record FAIL REQUIRED "$Q11_LABEL" "$PROBE_DETAIL" ;;
    NODEV) record SKIP ADVISORY "$Q11_LABEL" "$PROBE_DETAIL" ;;
    *)     record SKIP REQUIRED "$Q11_LABEL" "${PROBE_DETAIL:-the check produced no verdict}" ;;
  esac
fi

# --- Q13 (REQUIRED): can the api read the saved device logins? --------------
# On 2026-12-13 an api build could open none of them. Backup, capture,
# diagnostics and verification could not sign in to any device, and this gate
# said QUALIFIED 15 of 15. The api opens every saved login on each scrape and
# publishes counts only, so nothing here ever sees a login.
#
# The sample must be NEWER than the api's start: right after a deploy
# VictoriaMetrics still answers with the previous api's value.

# logins_judge: $1 api start epoch, $2 epoch of the newest sample, $3 store up,
# $4 logins saved, $5 logins that cannot be opened. Prints "VERDICT<TAB>detail";
# WAIT means no usable answer yet. Pure, so tests/test_deploy_qualify.py runs it.
# shellcheck disable=SC2329  # reached through probe_q13, which poll_until invokes indirectly
logins_judge() {
  local started="$1" sampled="$2" up="$3" saved="$4" bad="$5"
  if ! is_num "$started"; then
    printf 'WAIT\tthe api start time could not be read'
  elif ! is_num "$sampled" || ! num_gt "$sampled" "$started"; then
    printf 'WAIT\tno netops_device_login_store_up sample since the api started'
  elif ! is_num "$up"; then
    printf 'WAIT\tnetops_device_login_store_up could not be read'
  elif ! num_gt "$up" 0; then
    printf 'FAIL\tthe device login store is DOWN: no feature can sign in to a device. See docs/runbooks/device-ssh-credentials.md section 6.'
  elif ! is_num "$saved" || ! is_num "$bad"; then
    printf 'WAIT\tthe store is up but its login counts could not be read'
  elif num_gt "$bad" 0; then
    printf 'FAIL\t%s of %s saved device login(s) cannot be decrypted, so Correlix cannot sign in with them. See docs/runbooks/device-ssh-credentials.md section 6.' "$bad" "$saved"
  elif num_gt "$saved" 0; then
    printf 'PASS\tall %s saved device login(s) can be opened' "$saved"
  else
    printf 'PASS\tthe login store works; no device login is saved yet'
  fi
}

Q13_LABEL="Q13 saved device logins readable"
Q13_VERDICT=''
# shellcheck disable=SC2329  # invoked indirectly by poll_until "$@"
probe_q13() {
  local cid iso started='' sampled up saved bad out
  # Every read below that fails leaves a non-number, which the judge reports as
  # WAIT with the reason: an unread value is never taken for a good one.
  cid="$(svc_cid api)"
  if [ -n "$cid" ] && iso="$(dkr inspect -f '{{.State.StartedAt}}' "$cid" 2>&1)"; then
    started="$(date -u -d "$iso" +%s 2>&1)" || started=''
  fi
  sampled="$(vm_scalar 'max(tlast_over_time(netops_device_login_store_up[10m]))' 2>&1)" || sampled=''
  up="$(vm_scalar 'min(netops_device_login_store_up)' 2>&1)" || up=''
  saved="$(vm_scalar 'max(netops_device_logins_saved)' 2>&1)" || saved=''
  bad="$(vm_scalar 'max(netops_device_logins_unreadable)' 2>&1)" || bad=''
  out="$(logins_judge "$started" "$sampled" "$up" "$saved" "$bad")"
  Q13_VERDICT="${out%%$'\t'*}"
  PROBE_DETAIL="${out#*$'\t'}"
  [ "$Q13_VERDICT" != WAIT ]
}

if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP REQUIRED "$Q13_LABEL" "$VICTORIA_SKIP_REASON"
else
  poll_until "Q13" probe_q13 || true  # a WAIT verdict is recorded below, never swallowed
  case "$Q13_VERDICT" in
    PASS) record PASS REQUIRED "$Q13_LABEL" "$PROBE_DETAIL" ;;
    FAIL) record FAIL REQUIRED "$Q13_LABEL" "$PROBE_DETAIL" ;;
    *)    record SKIP REQUIRED "$Q13_LABEL" "${PROBE_DETAIL:-the check produced no verdict}" ;;
  esac
fi

# --- Q8 (ADVISORY): the alert DELIVERY chain is alive -----------------------
# netops_alert_webhook_heartbeat_timestamp_seconds is exposed by the api and
# scraped as job 'netops-api'. A fresh value proves vmalert evaluated a rule AND
# delivered it to the api webhook — the whole chain, not just the evaluator.
# The endpoint is landing concurrently, so ABSENT is reported as absent and
# never fails the run.
# The gauge is 0 when no heartbeat has EVER been received (alertwebhook/
# metrics.go: "0 = never"), so the raw value is read first — `time() - 0` would
# otherwise be rendered as a 56-year-old delivery, which is noise, not a fact.
Q8_TS_EXPR='max(netops_alert_webhook_heartbeat_timestamp_seconds)'
Q8_AGE_EXPR='time() - max(netops_alert_webhook_heartbeat_timestamp_seconds)'
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP ADVISORY "Q8 alert delivery heartbeat" "$VICTORIA_SKIP_REASON"
elif ! q8_ts="$(vm_scalar "$Q8_TS_EXPR" 2>&1)" || ! is_num "$q8_ts"; then
  record ADVISORY ADVISORY "Q8 alert delivery heartbeat" \
    "metric netops_alert_webhook_heartbeat_timestamp_seconds is ABSENT (${q8_ts:-no series}). The api endpoint that exposes it is being landed concurrently; on a build that predates it this is expected and is NOT a failure."
elif ! num_gt "$q8_ts" 0; then
  record ADVISORY ADVISORY "Q8 alert delivery heartbeat" \
    "the metric exists but reads 0 — NO heartbeat has ever reached the api webhook. vmalert may be evaluating rules that are never delivered. Advisory only."
elif ! q8_age="$(vm_scalar "$Q8_AGE_EXPR" 2>&1)" || ! is_num "$q8_age"; then
  record ADVISORY ADVISORY "Q8 alert delivery heartbeat" \
    "heartbeat timestamp is present but its age could not be computed (${q8_age:-no diagnostic}). Advisory only."
else
  q8_int="${q8_age%%.*}"
  case "$q8_int" in ''|*[!0-9-]*) q8_int=0 ;; esac
  if num_ge "$HEARTBEAT_MAX_AGE" "$q8_age"; then
    record ADVISORY ADVISORY "Q8 alert delivery heartbeat" \
      "fresh — last webhook delivery ${q8_int}s ago (bound ${HEARTBEAT_MAX_AGE}s): vmalert evaluated a rule and the api received it"
  else
    record ADVISORY ADVISORY "Q8 alert delivery heartbeat" \
      "STALE — last webhook delivery ${q8_int}s ago, older than the ${HEARTBEAT_MAX_AGE}s bound. Alert DELIVERY (not just evaluation) may be broken. Advisory only."
  fi
fi

# --- Q9 (ADVISORY unless RED): OpenSearch cluster status --------------------
# Published by the vector-aggregator's cluster-health scrape. 0 green, 1 yellow,
# 2 red. Red is a real failure; absent is advisory.
if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP ADVISORY "Q9 opensearch cluster status" "$VICTORIA_SKIP_REASON"
elif q9="$(vm_scalar 'max(opensearch_cluster_status)' 2>&1)" && is_num "$q9"; then
  if num_ge "$q9" 2; then
    record FAIL REQUIRED "Q9 opensearch cluster status" \
      "opensearch_cluster_status = $q9 (RED) — unassigned primaries; the search tier is losing or refusing writes."
  elif num_ge "$q9" 1; then
    record ADVISORY ADVISORY "Q9 opensearch cluster status" \
      "opensearch_cluster_status = $q9 (YELLOW) — replicas unassigned. Expected on a single-node appliance with OPENSEARCH_REPLICAS>0; investigate otherwise."
  else
    record ADVISORY ADVISORY "Q9 opensearch cluster status" "opensearch_cluster_status = $q9 (GREEN)"
  fi
else
  record ADVISORY ADVISORY "Q9 opensearch cluster status" \
    "metric opensearch_cluster_status is ABSENT (${q9:-no series}) — cluster health is UNKNOWN, not green. Advisory only."
fi

# --- Q10 (ADVISORY): is each lane being understood? --------------------------
# Tracker 387 PR 14. Reads the VALUE of parser_status: it is present on 100 % of
# records including when it says `unparsed`, which is how a lane sat 100 % unparsed
# with every check green. Advisory on purpose, because the records are stored either
# way and a new vendor with no pack must not fail a deploy. The vmalert rule
# ParseLaneStuckUnparsed is what watches it afterwards.
#
# Prints one line for one lane. Pure, so tests/test_deploy_qualify.py runs the shipped
# function. Absent never reads as 0 % or as healthy.
parse_ratio_detail() {  # $1 lane, $2 total, $3 unparsed
  local lane="$1" total="$2" stuck="$3"
  if ! num_gt "$total" 0; then
    printf '%s: no records in the last hour, so nothing to judge' "$lane"
    return 0
  fi
  awk -v lane="$lane" -v t="$total" -v s="$stuck" 'BEGIN {
    u = (s + 0) / (t + 0)
    if (u > 1) u = 1
    printf "%s: %.1f%% parsed of %d records in the last hour", lane, (1 - u) * 100, t
    if (u >= 0.99) printf " — almost nothing on this lane is being understood; see docs/runbooks/parse-coverage.md"
  }'
}

if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP ADVISORY "Q10 parse ratio per lane" "$VICTORIA_SKIP_REASON"
else
  for q10_lane in syslog snmptrap; do
    q10_total_expr="sum(increase(netops_parse_status_events{lane=\"$q10_lane\"}[1h]))"
    q10_stuck_expr="sum(increase(netops_parse_status_events{lane=\"$q10_lane\",parser_status=~\"unparsed|raw_only\"}[1h]))"
    if ! q10_total="$(vm_scalar "$q10_total_expr" 2>&1)" || ! is_num "$q10_total"; then
      record ADVISORY ADVISORY "Q10 parse ratio ($q10_lane)" \
        "metric netops_parse_status_events is ABSENT for this lane (${q10_total:-no series}) — the ratio is UNKNOWN, not healthy. Expected on a build that predates it, or a lane with no traffic since the last router restart. Advisory only."
      continue
    fi
    # An EMPTY result is the good answer: no unparsed series exists, which is the
    # normal state of a healthy lane. Any other failure means we could not look, and
    # reading that as zero would report a lane as fully parsed on no evidence (§16.1).
    if ! q10_stuck="$(vm_scalar "$q10_stuck_expr" 2>&1)"; then
      case "$q10_stuck" in
        *'empty result set'*) q10_stuck=0 ;;
        *)
          record ADVISORY ADVISORY "Q10 parse ratio ($q10_lane)" \
            "could not read the unparsed count (${q10_stuck:-no diagnostic}) — the ratio is UNKNOWN, not healthy. Advisory only."
          continue ;;
      esac
    fi
    if ! is_num "$q10_stuck"; then
      record ADVISORY ADVISORY "Q10 parse ratio ($q10_lane)" \
        "the unparsed count is not a number ('$q10_stuck') — the ratio is UNKNOWN, not healthy. Advisory only."
      continue
    fi
    record ADVISORY ADVISORY "Q10 parse ratio ($q10_lane)" \
      "$(parse_ratio_detail "$q10_lane" "$q10_total" "$q10_stuck")"
  done
fi

# --- Q14 (ADVISORY) -----------------------------------------------------------
# Which optional engine policies are in force, read from the running engine and not from a
# file. On 2026-12-20 a deploy without a local override switched the noise rule off, and
# nothing said so. The deploy cannot know which state is wanted, so this never fails; it
# does say when a policy that was on in the last 7 days is off now.
engine_policy_detail() {  # $1 = policy in words, $2 = now (0/1), $3 = highest of 7 days ('' = unread)
  if num_ge "$2" 1; then printf '%s: ON' "$1"; return 0; fi
  if [ -z "$3" ]; then printf '%s: off (its state in the last 7 days could not be read)' "$1"; return 0; fi
  if num_ge "$3" 1; then
    printf '%s: OFF NOW, but it was ON in the last 7 days. If this deploy was not meant to change it, a setting was lost: check the engine variables in .env and any compose override' "$1"
    return 0
  fi
  printf '%s: off' "$1"
}

if [ "$METRICS_OK" -eq 0 ]; then
  record SKIP ADVISORY "Q14 engine policies in force" "$VICTORIA_SKIP_REASON"
else
  while IFS='|' read -r q14_metric q14_words; do
    if ! q14_now="$(vm_scalar "max($q14_metric)" 2>&1)" || ! is_num "$q14_now"; then
      record ADVISORY ADVISORY "Q14 engine policies ($q14_words)" \
        "state UNKNOWN: ${q14_now:-no diagnostic}. Advisory only."
      continue
    fi
    if ! q14_week="$(vm_scalar "max(max_over_time(${q14_metric}[7d]))" 2>&1)" || ! is_num "$q14_week"; then q14_week=''; fi
    record ADVISORY ADVISORY "Q14 engine policies ($q14_words)" "$(engine_policy_detail "$q14_words" "$q14_now" "$q14_week")"
  done <<'Q14'
corr_significance_enabled|noise rule, always on since 2026-12-27
corr_identity_canon_enabled|joining device names, CORR_IDENTITY_CANON
Q14
fi

# ===========================================================================
# FINAL BLOCK — every check, with its verdict. A degraded run must be at least
# as visible as the condition it checks for (§16.1).
# ===========================================================================
say ""
say "${C_BOLD}================ deploy-qualify SUMMARY ================${C_OFF}"
say "  project '$PROJECT' · window ${TIMEOUT_SEC}s · $(date -Is)"
say ""
for row in ${RESULTS[@]+"${RESULTS[@]}"}; do
  verdict="${row%%$'\t'*}"; rest="${row#*$'\t'}"
  class="${rest%%$'\t'*}";  rest="${rest#*$'\t'}"
  label="${rest%%$'\t'*}";  detail="${rest#*$'\t'}"
  case "$verdict" in
    PASS)     printf '  %s✓ PASS%s      [%s] %s\n' "$C_OK"   "$C_OFF" "$class" "$label" ;;
    FAIL)     printf '  %s✗ FAIL%s      [%s] %s\n' "$C_BAD"  "$C_OFF" "$class" "$label" ;;
    SKIP)     printf '  %s— SKIPPED%s   [%s] %s\n' "$C_SKIP" "$C_OFF" "$class" "$label" ;;
    ADVISORY) printf '  %s· ADVISORY%s  [%s] %s\n' "$C_ADV"  "$C_OFF" "$class" "$label" ;;
  esac
  printf '                  %s\n' "$(printf '%s' "$detail" | cut -c1-300)"
done
say ""
say "  passed: $N_PASS · failed: $N_FAIL · skipped(required): $N_SKIP_REQ · skipped(advisory): $N_SKIP_ADV · advisory: $N_ADV"
say ""

if [ "$N_FAIL" -gt 0 ]; then
  printf '%s  RESULT: NOT QUALIFIED — %d required check(s) FAILED.%s\n' "$C_BAD" "$N_FAIL" "$C_OFF" >&2
  printf '%s  The stack may report every container healthy and still be doing no work.%s\n' "$C_BAD" "$C_OFF" >&2
  printf '%s  Do not treat this deploy as complete.%s\n' "$C_BAD" "$C_OFF" >&2
  exit 1
fi
if [ "$N_SKIP_REQ" -gt 0 ]; then
  printf '%s  RESULT: INCOMPLETE — %d required check(s) could not be evaluated.%s\n' "$C_SKIP" "$N_SKIP_REQ" "$C_OFF" >&2
  printf '%s  Nothing failed, but "we could not check" is not "it passed" — that%s\n' "$C_SKIP" "$C_OFF" >&2
  printf '%s  conflation is precisely what made both incidents invisible. See each%s\n' "$C_SKIP" "$C_OFF" >&2
  printf '%s  SKIPPED line above for the reason and its remedy.%s\n' "$C_SKIP" "$C_OFF" >&2
  exit 2
fi
printf '%s  RESULT: QUALIFIED — every required check passed. The engines are%s\n' "$C_OK" "$C_OFF"
printf '%s  consuming and producing, not merely running.%s\n' "$C_OK" "$C_OFF"
exit 0
