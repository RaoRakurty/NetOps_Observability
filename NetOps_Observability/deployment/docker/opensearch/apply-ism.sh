#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

# apply-ism.sh — install an OpenSearch ISM (Index State Management) retention
# policy that deletes the netops time-series indices once they age past the
# retention window. Without this, daily log/flow indices grow until they fill
# the disk and trip OpenSearch's flood watermark (read-only) — the #1 thing that
# ends a multi-day run. Run once by the opensearch-init container after the
# cluster is healthy. Idempotent (PUT replaces; add is best-effort).
set -eu

OS="${OPENSEARCH_URL:-http://opensearch:9200}"
DAYS="${OPENSEARCH_LOG_RETENTION_DAYS:-14}"
REPLICAS="${OPENSEARCH_REPLICAS:-0}"
SNAP_KEEP="${OPENSEARCH_SNAPSHOT_KEEP:-14}"
# F-53 (2026-07-21): this list covered 3 of the 6 log lanes. netops-snmptrap-*
# and netops-cloudlogs-* matched NO ism_template, so `_ism/explain` reported
# policy None and those indices were NEVER DELETED — unbounded growth on the
# lane with the widest, most vendor-controlled schema, on a filesystem that has
# already hit NOT_ENOUGH_SPACE once (F-55). Dead-letter is included too: it is
# tiny by construction but "tiny by construction" is exactly the assumption that
# stops being true during the incident you wrote it for.
# netops-secfindings-*: the P3-L1 security findings lane (per-tenant, daily,
# same shape as every lane above). It rides the SHARED netops-retention policy
# and therefore the same OPENSEARCH_LOG_RETENTION_DAYS window on purpose — a
# lane with no ism_template is a lane that grows forever (F-53), and findings
# volume is bounded (a scan emits per-device, not per-packet), so it needs no
# window of its own. Give it a dedicated policy the day compliance-trend
# retention has to outlive telemetry retention, not before.
# security-auditlog-*: the security plugin's own audit trail (SEC-008.1) rolls
# a DAILY index like every lane above and is managed by no other policy —
# without retention it is unbounded growth on the disk-fill path (F-53 class).
# netops-syslogrollup-*: tracker 410 (owner 2026-11-19) — the per-minute
# roll-ups of routine management-session syslog keep the FULL telemetry window,
# so the count and the identity (D2 rule 2, D7) outlive the originals. The
# originals (netops-syslogroutine-*) are deliberately NOT here: they have their
# own, shorter policy below (netops-syslogroutine-retention).
PATTERNS='["netops-applogs-*","netops-platformlogs-*","netops-syslog-*","netops-syslogrollup-*","netops-flows-*","netops-snmptrap-*","netops-cloudlogs-*","netops-secfindings-*","netops-deadletter-*","security-auditlog-*"]'
ADD_PATTERNS='netops-applogs-*,netops-platformlogs-*,netops-syslog-*,netops-syslogrollup-*,netops-flows-*,netops-snmptrap-*,netops-cloudlogs-*,netops-secfindings-*,netops-deadletter-*,security-auditlog-*'

# Tracker 410: the routine-session ORIGINALS' window, in HOURS. The owner's
# decision is "raw routine records are kept 72 h". ISM's min_index_age counts
# from the DAILY index's creation (its first write, ~00:00 UTC), so a 72 h age
# keeps a record written at 23:59 for only ~48 h. 96 h is the smallest whole
# value that keeps EVERY record at least 72 h on a daily index — the default.
# A value under 72 would break the decision, so it is refused (loudly) and the
# default used instead; a non-integer likewise.
ROUTINE_HOURS="${OPENSEARCH_ROUTINE_SYSLOG_RETENTION_HOURS:-96}"
case "$ROUTINE_HOURS" in
  ''|*[!0-9]*)
    echo "ism: WARNING OPENSEARCH_ROUTINE_SYSLOG_RETENTION_HOURS=${ROUTINE_HOURS} is not a whole number of hours — using 96" >&2
    ROUTINE_HOURS=96 ;;
esac
if [ "$ROUTINE_HOURS" -lt 72 ]; then
  echo "ism: WARNING OPENSEARCH_ROUTINE_SYSLOG_RETENTION_HOURS=${ROUTINE_HOURS} is under the 72 h the owner decided for routine originals — using 96" >&2
  ROUTINE_HOURS=96
fi

# §8: OPENSEARCH_URL may still carry the bootstrap credential as URL userinfo
# (the legacy form, honoured for one release — see the file-backed block
# below) — strip it before logging (this line used to echo the password into
# the container log on every init run; found 2026-08-05).
OS_REDACTED=$(printf '%s' "$OS" | sed 's#//[^@/]*@#//<redacted>@#')

# ---------------------------------------------------------------------------
# File-backed credential (tracker 367 layer 1).
#
# The TLS variant no longer puts the bootstrap password in OPENSEARCH_URL. It
# mounts it as a file and names it here:
#   OPENSEARCH_AUTH_USER=svc_bootstrap
#   OPENSEARCH_AUTH_PASSWORD_FILE=/run/secrets/opensearch/bootstrap/password
# The value becomes an `Authorization:` header in a file created under umask
# 077 inside a private mktemp dir on the /tmp tmpfs, and EVERY curl in this
# script reads it with `-H @file` (the `curl` function below) — so the secret
# is never in a URL, a curl argv (`ps`), or this container's declared env.
# The header file is removed on exit.
#
# Back-compat: userinfo in OPENSEARCH_URL still works for one release (with a
# warning naming the variable); if both are set, the file wins and the
# userinfo is stripped. Neither set = the plaintext baseline (no auth).
# Validation mirrors internal/credfile: one trailing newline trimmed; empty,
# > 1 KiB or non-printable ASCII refused — exit 78 (configuration).
# ---------------------------------------------------------------------------
CX_AUTH_DIR=""
cx_auth_cleanup() {
  if [ -n "$CX_AUTH_DIR" ]; then
    rm -rf "$CX_AUTH_DIR"
  fi
}
trap cx_auth_cleanup EXIT
trap 'cx_auth_cleanup; exit 130' INT TERM

if [ -n "${OPENSEARCH_AUTH_PASSWORD_FILE:-}" ] || [ -n "${OPENSEARCH_AUTH_USER:-}" ]; then
  if [ -z "${OPENSEARCH_AUTH_PASSWORD_FILE:-}" ] || [ -z "${OPENSEARCH_AUTH_USER:-}" ]; then
    echo "ism: ERROR OPENSEARCH_AUTH_USER and OPENSEARCH_AUTH_PASSWORD_FILE must be set together" >&2
    exit 78
  fi
  _pf="$OPENSEARCH_AUTH_PASSWORD_FILE"
  if [ ! -f "$_pf" ] || [ ! -r "$_pf" ]; then
    echo "ism: ERROR the OpenSearch credential file $_pf is missing or unreadable (scripts/install.py renders it; is the data/secrets mount present?)" >&2
    exit 78
  fi
  _psize=$(wc -c < "$_pf" | tr -d ' ')
  case "$_psize" in
    ''|*[!0-9]*) echo "ism: ERROR cannot read the size of $_pf" >&2; exit 78 ;;
  esac
  if [ "$_psize" -gt 1025 ]; then
    echo "ism: ERROR the OpenSearch credential file $_pf is larger than 1024 bytes" >&2
    exit 78
  fi
  # The sentinel keeps trailing newlines so exactly one can be trimmed.
  _pw=$(cat "$_pf"; printf x)
  _pw=${_pw%x}
  _pw=${_pw%"
"}
  if [ -z "$_pw" ]; then
    echo "ism: ERROR the OpenSearch credential file $_pf is empty" >&2
    exit 78
  fi
  case "$_pw$OPENSEARCH_AUTH_USER" in
    *[!\ -~]*) echo "ism: ERROR the OpenSearch credential or username contains non-printable characters" >&2; exit 78 ;;
  esac
  case "$OPENSEARCH_AUTH_USER" in
    *:*) echo "ism: ERROR OPENSEARCH_AUTH_USER must not contain ':'" >&2; exit 78 ;;
  esac
  case "$OS" in
    *://*@*) echo "ism: WARNING OPENSEARCH_URL carries a credential in its userinfo AND OPENSEARCH_AUTH_PASSWORD_FILE is set — the file wins; the userinfo is stripped (remove it from OPENSEARCH_URL)" >&2
             OS=$(printf '%s' "$OS" | sed 's#//[^@/]*@#//#')
             OS_REDACTED="$OS" ;;
  esac
  CX_AUTH_DIR=$(umask 077 && mktemp -d "${TMPDIR:-/tmp}/cx-ism-auth.XXXXXX") || {
    echo "ism: ERROR cannot create a private directory for the auth header" >&2
    exit 78
  }
  # printf and base64 read from a pipe: the value never appears in an argv.
  _b64=$(printf '%s:%s' "$OPENSEARCH_AUTH_USER" "$_pw" | base64 | tr -d '\n')
  (umask 077 && printf 'Authorization: Basic %s\n' "$_b64" > "$CX_AUTH_DIR/header")
  unset _pw _b64
  CX_AUTH_HEADER="$CX_AUTH_DIR/header"
  # Every curl below — direct or through os_curl — now authenticates.
  curl() { command curl -H "@$CX_AUTH_HEADER" "$@"; }
  echo "ism: authenticating as $OPENSEARCH_AUTH_USER with the credential from $_pf"
else
  case "$OS" in
    *://*@*) echo "ism: WARNING OPENSEARCH_URL carries a credential in its URL userinfo — still honoured for one release; move it to OPENSEARCH_AUTH_USER + OPENSEARCH_AUTH_PASSWORD_FILE (tracker 367)" >&2 ;;
  esac
fi

# ---------------------------------------------------------------------------
# Bounded readiness wait (installer FMEA 2026-09-15, row 9 / O1).
#
# This used to be `until curl -sf …/_cluster/health; do sleep 5; done`: no
# budget, and every reason for looping thrown away. Under TLS a rejected
# bootstrap credential answers 401 forever while the node's own healthcheck
# counts 401 as healthy — so this one-shot hung silently and nothing named the
# cause. Now: a wall-clock budget (OPENSEARCH_WAIT_BUDGET_S, default 900 s,
# clamped to 1..3600), exponential backoff capped at 30 s with jitter, each
# failure class named once as it changes, and budget exhaustion exits non-zero
# (78 = configuration: credential / permission / TLS; 69 = unavailable) so the
# installer's stability gate names this one-shot instead of reporting success.
# ---------------------------------------------------------------------------
WAIT_BUDGET="${OPENSEARCH_WAIT_BUDGET_S:-900}"
case "$WAIT_BUDGET" in
  ''|*[!0-9]*)
    echo "ism: WARNING OPENSEARCH_WAIT_BUDGET_S is not a whole number of seconds; using 900" >&2
    WAIT_BUDGET=900 ;;
esac
if [ "$WAIT_BUDGET" -lt 1 ]; then WAIT_BUDGET=1; fi
if [ "$WAIT_BUDGET" -gt 3600 ]; then
  echo "ism: WARNING OPENSEARCH_WAIT_BUDGET_S=$WAIT_BUDGET is capped at 3600" >&2
  WAIT_BUDGET=3600
fi

# os_health_probe — one bounded look at _cluster/health. Sets PROBE_CLASS
# (ok|refused|dns|timeout|tls|reset|transport|auth|forbidden|server|http) and a
# plain-language PROBE_DETAIL. curl's own stderr is not shown: its exit code is
# classified and named below, and its message could echo the credential-bearing
# URL.
os_health_probe() {
  _hp_rc=0
  _hp_url="$OS/_cluster/health"
  # One physical line: the transport fault is captured (`|| _hp_rc=$?`) where
  # the capture is, which is what the bare-assignment guard checks for.
  _hp_code=$(curl -s -o /dev/null -w '%{http_code}' -m 10 --connect-timeout 5 "$_hp_url" 2>/dev/null) || _hp_rc=$?
  case "$_hp_rc" in
    0) ;;
    7)  PROBE_CLASS=refused
        PROBE_DETAIL="connection refused (curl exit 7): nothing is listening at $OS_REDACTED yet"
        return 0 ;;
    6)  PROBE_CLASS=dns
        PROBE_DETAIL="cannot resolve the OpenSearch host in $OS_REDACTED (curl exit 6)"
        return 0 ;;
    28) PROBE_CLASS=timeout
        PROBE_DETAIL="no answer within 10 s (curl exit 28): the node accepts connections but does not respond"
        return 0 ;;
    35|51|53|54|58|59|60|64|66|77|80|82|83|90|91)
        PROBE_CLASS=tls
        PROBE_DETAIL="TLS handshake or certificate verification failed (curl exit $_hp_rc): check CURL_CA_BUNDLE and the node certificate"
        return 0 ;;
    52|56)
        PROBE_CLASS=reset
        PROBE_DETAIL="the connection closed without a reply (curl exit $_hp_rc): plaintext/TLS mismatch, or the node is restarting"
        return 0 ;;
    *)  PROBE_CLASS=transport
        PROBE_DETAIL="transport failure talking to $OS_REDACTED (curl exit $_hp_rc)"
        return 0 ;;
  esac
  case "$_hp_code" in
    2??) PROBE_CLASS=ok; PROBE_DETAIL="HTTP $_hp_code" ;;
    401) PROBE_CLASS=auth
         PROBE_DETAIL="HTTP 401 Unauthorized: the bootstrap credential in OPENSEARCH_URL was rejected (security plugin not initialised yet, or OS_BOOTSTRAP_PASSWORD no longer matches)" ;;
    403) PROBE_CLASS=forbidden
         PROBE_DETAIL="HTTP 403 Forbidden: the bootstrap user authenticated but may not read cluster health (check its role mapping)" ;;
    5??) PROBE_CLASS=server
         PROBE_DETAIL="HTTP $_hp_code: OpenSearch is up but not serving yet (cluster still forming, or the security index not initialised)" ;;
    *)   PROBE_CLASS=http
         PROBE_DETAIL="unexpected HTTP ${_hp_code:-none} from _cluster/health" ;;
  esac
  return 0
}

echo "ism: waiting for OpenSearch at $OS_REDACTED (budget ${WAIT_BUDGET}s) ..."
_w_start=$(date +%s)
_w_delay=2
_w_last=""
_w_attempts=0
while :; do
  _w_attempts=$((_w_attempts + 1))
  os_health_probe
  if [ "$PROBE_CLASS" = ok ]; then
    break
  fi
  if [ "$PROBE_CLASS" != "$_w_last" ]; then
    echo "ism: not ready yet: $PROBE_DETAIL"
    _w_last=$PROBE_CLASS
  fi
  _w_elapsed=$(( $(date +%s) - _w_start ))
  if [ "$_w_elapsed" -ge "$WAIT_BUDGET" ]; then
    echo "ism: ERROR gave up waiting for OpenSearch after ${_w_elapsed}s (budget ${WAIT_BUDGET}s, ${_w_attempts} attempts)." >&2
    echo "ism:       last answer: $PROBE_DETAIL" >&2
    echo "ism:       nothing was applied. Fix the cause above, then re-run this step:" >&2
    echo "ism:         docker compose up opensearch-init" >&2
    case "$PROBE_CLASS" in
      auth|forbidden|tls) exit 78 ;;
      *) exit 69 ;;
    esac
  fi
  # Jitter 0-2 s so several one-shots do not probe in lock-step. od is in
  # busybox and coreutils; an empty read just means no jitter.
  _w_rand=$(od -An -N1 -tu1 /dev/urandom 2>/dev/null | tr -dc '0-9')
  _w_sleep=$((_w_delay + ${_w_rand:-0} % 3))
  _w_left=$((WAIT_BUDGET - _w_elapsed))
  if [ "$_w_sleep" -gt "$_w_left" ]; then _w_sleep=$_w_left; fi
  sleep "$_w_sleep"
  _w_delay=$((_w_delay * 2))
  if [ "$_w_delay" -gt 30 ]; then _w_delay=30; fi
done
echo "ism: OpenSearch is answering ($PROBE_DETAIL)"

# ---------------------------------------------------------------------------
# os_curl — every CAPTURED curl call in this file goes through this (H-3.8-09).
#
# `set -e` plus a BARE `VAR=$(curl ...)` is a trap. On a TRANSPORT fault
# (connection refused, DNS failure, timeout — curl exits 6/7/28, not 0) the
# assignment inherits curl's non-zero status and `set -e` ABORTS THE SCRIPT
# right there. The `case "$VAR" in ... *) echo WARNING ...` block written
# directly beneath each of those assignments IS the error handling, and it can
# never run: the author wrote a fallback and `set -e` deleted it. Everything
# after the first unreachable call — quarantine retention, the snapshot
# repository, the SM policy, the coverage report — is skipped as well.
#
# This does NOT swallow the error (§16.1, the cardinal rule). The transport
# failure is NAMED on stderr with curl's exit code and curl's own message, and
# the caller is handed an EMPTY body, which is exactly what its existing
# fallback arm is written to report. The URL is redacted the same way
# OS_REDACTED is: OPENSEARCH_URL carries the bootstrap credential as userinfo.
# ---------------------------------------------------------------------------
os_curl() {  # os_curl <curl args...> — reply on stdout; never aborts the script
  _oc_rc=0
  _oc_out=$(curl "$@" 2>&1) || _oc_rc=$?
  if [ "$_oc_rc" -ne 0 ]; then
    _oc_what=$(printf '%s' "$*" | sed 's#//[^@/ ]*@#//<redacted>@#g')
    echo "ism: ERROR curl exited $_oc_rc (transport failure, no reply) for: curl $_oc_what" >&2
    if [ -n "$_oc_out" ]; then
      echo "ism:       curl said: $(printf '%s' "$_oc_out" | tr '\n' ' ')" >&2
    fi
    echo "ism:       -> continuing so the remaining bootstrap steps still run; the step" >&2
    echo "ism:       that made this call reports its own failure below." >&2
    return 0
  fi
  printf '%s' "$_oc_out"
}

# norm_path — compare filesystem locations as PATHS, not as strings.
# `/usr/share/opensearch/snapshots/` and `/usr/share/opensearch//snapshots`
# name the SAME blob tree, and OpenSearch resolves them to the same tree, so a
# plain string compare lets a second repository name in through a trailing
# slash. Collapses repeated slashes and `/./`, drops trailing slashes.
norm_path() {
  _np=$(printf '%s' "${1:-}" | sed -e 's#/\./#/#g' -e 's#//*#/#g' -e 's#/*$##')
  case "${1:-}" in
    /*) [ -n "$_np" ] || _np=/ ;;
  esac
  printf '%s' "$_np"
}

# repos_at_location <all-repos-json> <location> <own-name>
#
# The repository NAMES in `GET _snapshot/_all` whose location resolves to the
# SAME blob tree as <location>, excluding <own-name>. Two names over one tree
# is the documented OpenSearch corruption hazard (two independent deleters,
# one set of blobs), so this is the guard both registrations below consult.
#
# Locations are compared as normalised PATHS, never as raw strings: OpenSearch
# resolves `/usr/share/opensearch/snapshots/` and `/usr/share/opensearch/
# snapshots` to one tree, so a trailing slash walked straight past the old
# exact-string compare and handed the snapshot store a second writer.
#
# No jq/python in this image (curlimages/curl): split the flat object into one
# line per repository (`}},"` is the entry boundary in OpenSearch's compact
# reply), then read name + location off each line.
repos_at_location() {
  _rl_want=$(norm_path "$2")
  _rl_self="$3"
  _rl_tab=$(printf '\t')
  printf '%s' "${1:-}" |
    sed -e 's/^{//' -e 's/}},"/}}\
"/g' |
    sed -n "s/^\"\([^\"]*\)\".*\"location\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1${_rl_tab}\2/p" |
    # `|| [ -n ... ]`: OpenSearch's reply has no trailing newline, so the LAST
    # repository arrives as a partial line that plain `read` reports as EOF —
    # which silently dropped the very entry a conflict is most likely to be in.
    while IFS="$_rl_tab" read -r _rl_name _rl_loc || [ -n "${_rl_name:-}" ]; do
      if [ -z "$_rl_name" ] || [ "$_rl_name" = "$_rl_self" ]; then
        continue
      fi
      if [ "$(norm_path "$_rl_loc")" = "$_rl_want" ]; then
        printf '%s ' "$_rl_name"
      fi
    done
}

# ---------------------------------------------------------------------------
# F-54: single-node shard hygiene, applied BEFORE the retention policy so the
# history indices this very plugin creates are born with 0 replicas.
#
# The cluster ran permanently YELLOW with 35 UNASSIGNED shards — 33 of them the
# ISM plugin's OWN audit-history indices (.opendistro-ism-managed-index-history-*),
# which roll daily, default to 1 replica, and are managed by no policy. On a
# single-node cluster a replica can never be assigned, so every one of those
# indices is born yellow. Yellow then stops meaning anything, and the real
# yellow (F-53's snmptrap) hid inside the noise for weeks.
#
# These are DYNAMIC cluster settings — no restart, no data movement. Note the
# setting is rollover_RETENTION_period (default 30d, which is why 33 daily
# history indices had accumulated); `retention_period` is not a real setting and
# a typo here 400s the WHOLE request, so keep this list verified against
# GET _cluster/settings?include_defaults=true.
#
# F-07 (2026-07-22): the replica count is now a POSTURE (OPENSEARCH_REPLICAS),
# not a hardcoded 0. This block used to force 0 unconditionally, which meant an
# operator who set replicas > 1 in the index templates got them silently reset
# on every boot — the template said one thing and the running cluster another.
# The plugin's OWN history indices stay at 0 regardless: they are disposable
# audit trails, and they are what created the 33 permanently-unassigned shards.
echo "ism: pinning ISM history shard settings (replicas 0, 7d retention) ..."
curl -s -X PUT "$OS/_cluster/settings" -H 'Content-Type: application/json' -d '{
  "persistent": {
    "plugins.index_state_management.history.number_of_replicas": "0",
    "plugins.index_state_management.history.number_of_shards": "1",
    "plugins.index_state_management.history.rollover_check_period": "12h",
    "plugins.index_state_management.history.rollover_retention_period": "7d"
  }
}' | grep -q '"acknowledged":true' || echo "ism: WARNING cluster-settings PUT was rejected"

# Guard the posture against the cluster it is applied to: asking a single-node
# cluster for replicas is how F-53 happened (an UNASSIGNED replica that can
# never be assigned, a permanently yellow cluster, and "yellow" destroyed as an
# alarm signal). Refuse the impossible value LOUDLY instead of half-applying it.
DATA_NODES=$(os_curl -s "$OS/_cluster/health" |
  sed -n 's/.*"number_of_data_nodes"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
DATA_NODES="${DATA_NODES:-1}"
if [ "$REPLICAS" -gt 0 ] && [ "$REPLICAS" -ge "$DATA_NODES" ]; then
  echo "ism: WARNING OPENSEARCH_REPLICAS=$REPLICAS but the cluster has $DATA_NODES data node(s)." >&2
  echo "ism:         Every replica would sit UNASSIGNED and pin the cluster YELLOW forever." >&2
  echo "ism:         Clamping to $((DATA_NODES - 1)). Fix OPENSEARCH_REPLICAS or add nodes." >&2
  REPLICAS=$((DATA_NODES - 1))
fi

# Apply the posture to the indices that ALREADY exist. Template changes only
# affect indices created afterwards, so without this an operator who raises
# OPENSEARCH_REPLICAS sees nothing change for a full retention window and
# reasonably concludes the setting works. Idempotent; a no-match is fine.
echo "ism: applying number_of_replicas=$REPLICAS to existing netops-* indices ..."
curl -sf -X PUT "$OS/netops-*/_settings" \
  -H 'Content-Type: application/json' \
  -d "{\"index\":{\"number_of_replicas\":$REPLICAS}}" >/dev/null 2>&1 ||
  echo "ism: (no netops-* indices yet — nothing to re-settle)"

# The plugin-owned bookkeeping indices (ism-config, the ISM history, the
# job-scheduler lock) default to 1 replica and are permanently yellow on a
# single-node cluster for the same reason. They hold no customer data, so they
# are pinned to 0 independently of the posture above.
#
# 2026-11-29: this used to be ONE wildcard PUT on '.opendistro-*' ending in
# `>/dev/null 2>&1 || true`. svc_bootstrap holds no grant on most of what that
# wildcard expands to (the alerting config is a protected system index; the
# job-scheduler lock had no grant at all), so the security plugin refused the
# WHOLE request, nothing was pinned, the cluster sat yellow for days and the
# 403 went nowhere. Each index the role covers is now named (roles.yml
# netops_bootstrap), and anything but "acknowledged" or "no such index yet" is
# reported.
# (.opendistro-job-scheduler-lock is a plugin-registered SYSTEM index no role
# may change, grant or not; opensearch-security-init pins it with the admin
# certificate — security/apply-security.sh.)
for idx in '.opendistro-ism-config' '.opendistro-ism-managed-index-history-*'; do
  PIN_RESP=$(os_curl -s -X PUT "$OS/$idx/_settings?expand_wildcards=all&ignore_unavailable=true&allow_no_indices=true" \
    -H 'Content-Type: application/json' \
    -d '{"index":{"number_of_replicas":0}}')
  case "$PIN_RESP" in
    *'"acknowledged":true'*) ;;
    *index_not_found_exception*) ;;  # the plugin has not created it yet
    *) echo "ism: WARNING could not pin $idx to 0 replicas (it stays YELLOW on a single node): ${PIN_RESP:-no reply}" >&2 ;;
  esac
done

# security-auditlog-* joined the born-yellow class with SEC-008.1: the
# security plugin's audit index rolls daily, matched no template, and pinned
# the cluster yellow the day after the cutover (2026-08-05). Unlike the
# dot-prefixed plugin bookkeeping above it is durable security EVIDENCE, so it
# follows the F-07 replica POSTURE (like the netops lanes), not a hardcoded 0.
# Existing indices first (same shape as the netops-* re-settle above):
curl -sf -X PUT "$OS/security-auditlog-*/_settings" \
  -H 'Content-Type: application/json' \
  -d "{\"index\":{\"number_of_replicas\":$REPLICAS}}" >/dev/null 2>&1 ||
  echo "ism: (no security-auditlog-* indices yet — nothing to re-settle)"

# ...and tomorrow's audit index is born from NO template (it is deliberately
# kept out of index-templates.json — that file declares the LOG-LANE field
# contract, which the plugin's own document shape must not be forced into). A
# settings-only template pins the replica posture at creation so the pin above
# doesn't have to win a daily race against the roll. Checked, not swallowed:
# if this PUT fails, every day re-yellows the cluster and yellow stops meaning
# anything (F-54).
TPL_RESP=$(os_curl -s -X PUT "$OS/_index_template/security-auditlog" \
  -H 'Content-Type: application/json' -d @- <<JSON
{
  "index_patterns": ["security-auditlog-*"],
  "priority": 10,
  "template": { "settings": { "number_of_shards": 1, "number_of_replicas": ${REPLICAS} } }
}
JSON
)
case "$TPL_RESP" in
  *'"acknowledged":true'*) echo "ism: security-auditlog replica template installed." ;;
  *) echo "ism: WARNING security-auditlog template PUT did not take: $TPL_RESP" >&2 ;;
esac

echo "ism: installing retention policy (delete after ${DAYS}d) ..."

# The header comment used to claim "Idempotent (PUT replaces)". It is not:
# once the policy exists, a bare PUT returns 409 version_conflict and the
# policy is left at its OLD definition. That is how the ism_template patterns
# could stay stuck at 3 lanes while this file said 6 — the classic "the fix is
# in the repo but not in the system" shape (cf. F-51). An UPDATE requires the
# current seq_no/primary_term, so read them first and pass them through.
SEQ=$(os_curl -s "$OS/_plugins/_ism/policies/netops-retention" |
      sed -n 's/.*"_seq_no"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
PTERM=$(os_curl -s "$OS/_plugins/_ism/policies/netops-retention" |
      sed -n 's/.*"_primary_term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
if [ -n "${SEQ:-}" ] && [ -n "${PTERM:-}" ]; then
  PUT_URL="$OS/_plugins/_ism/policies/netops-retention?if_seq_no=${SEQ}&if_primary_term=${PTERM}"
  echo "ism: policy exists (seq_no=$SEQ) — updating in place"
else
  PUT_URL="$OS/_plugins/_ism/policies/netops-retention"
fi

POLICY_RESP=$(os_curl -s -X PUT "$PUT_URL" \
  -H 'Content-Type: application/json' -d @- <<JSON
{
  "policy": {
    "description": "Delete netops time-series indices after ${DAYS} days.",
    "default_state": "hot",
    "states": [
      { "name": "hot", "actions": [],
        "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "${DAYS}d" } } ] },
      { "name": "delete", "actions": [ { "delete": {} } ], "transitions": [] }
    ],
    "ism_template": [ { "index_patterns": ${PATTERNS}, "priority": 1 } ]
  }
}
JSON
)
case "$POLICY_RESP" in
  *'"_id":"netops-retention"'*) echo "ism: policy written." ;;
  *) echo "ism: WARNING policy PUT did not take: $POLICY_RESP" >&2 ;;
esac

# Attach to any already-existing matching indices (new ones auto-adopt via the
# ism_template above). Best-effort — a no-match is fine on a fresh stack.
curl -s -X POST "$OS/_plugins/_ism/add/$ADD_PATTERNS" \
  -H 'Content-Type: application/json' -d '{"policy_id":"netops-retention"}' >/dev/null 2>&1 || true

echo "ism: retention policy applied — netops-* indices delete after ${DAYS}d."

# ---------------------------------------------------------------------------
# F-11 seal-or-quarantine: the quarantine index gets its OWN bounded window
# (INV-F11-09 — unattributable payloads must never be retained indefinitely),
# separate from the telemetry window because re-attribution may legitimately
# need longer than the log-retention default. Same seq_no dance as above —
# a bare PUT on an existing policy 409s and silently keeps the OLD window.
QDAYS="${QUARANTINE_RETENTION_DAYS:-30}"
echo "ism: installing quarantine retention policy (delete after ${QDAYS}d) ..."
QSEQ=$(os_curl -s "$OS/_plugins/_ism/policies/netops-quarantine-retention" |
      sed -n 's/.*"_seq_no"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
QPTERM=$(os_curl -s "$OS/_plugins/_ism/policies/netops-quarantine-retention" |
      sed -n 's/.*"_primary_term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
if [ -n "${QSEQ:-}" ] && [ -n "${QPTERM:-}" ]; then
  QPUT_URL="$OS/_plugins/_ism/policies/netops-quarantine-retention?if_seq_no=${QSEQ}&if_primary_term=${QPTERM}"
  echo "ism: quarantine policy exists (seq_no=$QSEQ) — updating in place"
else
  QPUT_URL="$OS/_plugins/_ism/policies/netops-quarantine-retention"
fi
QPOLICY_RESP=$(os_curl -s -X PUT "$QPUT_URL" \
  -H 'Content-Type: application/json' -d @- <<JSON
{
  "policy": {
    "description": "F-11: delete unattributed quarantine envelopes after ${QDAYS} days (bounded retention, INV-F11-09).",
    "default_state": "hot",
    "states": [
      { "name": "hot", "actions": [],
        "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "${QDAYS}d" } } ] },
      { "name": "delete", "actions": [ { "delete": {} } ], "transitions": [] }
    ],
    "ism_template": [ { "index_patterns": ["netops-quarantine-*"], "priority": 5 } ]
  }
}
JSON
)
case "$QPOLICY_RESP" in
  *'"_id":"netops-quarantine-retention"'*) echo "ism: quarantine policy written." ;;
  *) echo "ism: WARNING quarantine policy PUT did not take: $QPOLICY_RESP" >&2 ;;
esac
curl -s -X POST "$OS/_plugins/_ism/add/netops-quarantine-*" \
  -H 'Content-Type: application/json' -d '{"policy_id":"netops-quarantine-retention"}' >/dev/null 2>&1 || true
echo "ism: quarantine retention applied — netops-quarantine-* deletes after ${QDAYS}d."

# ---------------------------------------------------------------------------
# Tracker 410 — routine management-session ORIGINALS (netops-syslogroutine-*)
# get their own, shorter window (ROUTINE_HOURS, validated above). Their counts
# and identities survive in netops-syslogrollup-* under the shared policy, so
# expiring the originals drops no record silently (D2). Same seq_no dance as
# above: a bare PUT on an existing policy 409s and keeps the OLD window.
echo "ism: installing routine-syslog retention policy (delete after ${ROUTINE_HOURS}h) ..."
RSEQ=$(os_curl -s "$OS/_plugins/_ism/policies/netops-syslogroutine-retention" |
      sed -n 's/.*"_seq_no"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
RPTERM=$(os_curl -s "$OS/_plugins/_ism/policies/netops-syslogroutine-retention" |
      sed -n 's/.*"_primary_term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
if [ -n "${RSEQ:-}" ] && [ -n "${RPTERM:-}" ]; then
  RPUT_URL="$OS/_plugins/_ism/policies/netops-syslogroutine-retention?if_seq_no=${RSEQ}&if_primary_term=${RPTERM}"
  echo "ism: routine-syslog policy exists (seq_no=$RSEQ) — updating in place"
else
  RPUT_URL="$OS/_plugins/_ism/policies/netops-syslogroutine-retention"
fi
RPOLICY_RESP=$(os_curl -s -X PUT "$RPUT_URL" \
  -H 'Content-Type: application/json' -d @- <<JSON
{
  "policy": {
    "description": "Tracker 410: delete routine management-session syslog originals after ${ROUTINE_HOURS} hours (their per-minute roll-ups keep the full window).",
    "default_state": "hot",
    "states": [
      { "name": "hot", "actions": [],
        "transitions": [ { "state_name": "delete", "conditions": { "min_index_age": "${ROUTINE_HOURS}h" } } ] },
      { "name": "delete", "actions": [ { "delete": {} } ], "transitions": [] }
    ],
    "ism_template": [ { "index_patterns": ["netops-syslogroutine-*"], "priority": 5 } ]
  }
}
JSON
)
case "$RPOLICY_RESP" in
  *'"_id":"netops-syslogroutine-retention"'*) echo "ism: routine-syslog policy written." ;;
  *) echo "ism: WARNING routine-syslog policy PUT did not take: $RPOLICY_RESP" >&2 ;;
esac
# Best-effort, like the attach calls above: on a fresh stack there is no
# matching index yet, and new ones adopt the policy via its ism_template.
curl -s -X POST "$OS/_plugins/_ism/add/netops-syslogroutine-*" \
  -H 'Content-Type: application/json' -d '{"policy_id":"netops-syslogroutine-retention"}' >/dev/null 2>&1 || true
echo "ism: routine-syslog retention applied — netops-syslogroutine-* deletes after ${ROUTINE_HOURS}h."

# ---------------------------------------------------------------------------
# F-59 — SNAPSHOTS. `GET _snapshot` returned `{}` on the live stack: no
# repository was registered, so there was NO backup of any search index, ever.
# Together with F-07's zero replicas that is no redundancy at either layer —
# a single corrupt shard, or a lost data/ directory, is permanent loss of every
# log, trap and flow the platform has ever indexed.
#
# rsync-ing data/opensearch while the cluster is running (what backup.sh did)
# produces a TORN copy: Lucene segment files are being written underneath it.
# A snapshot is the only consistent backup OpenSearch has, and it is
# incremental, so a daily one costs roughly the day's new segments.
#
# The repository is `fs` at path.repo (declared on the opensearch service in
# docker-compose.yml — a repo cannot be registered without it). Its directory
# lives OUTSIDE data/opensearch on purpose: a backup stored inside the thing it
# backs up is not a backup. Ship data/opensearch-snapshots off-host to finish
# the job — see docs/runbooks/backup-restore.md.
# ---------------------------------------------------------------------------
if [ "${SNAP_KEEP:-14}" -gt 0 ]; then
  REPO_LOCATION="/usr/share/opensearch/snapshots"

  # -------------------------------------------------------------------------
  # SINGLE-WRITER GUARD (2026-09-03).
  #
  # Two repository NAMES pointing at ONE filesystem location is the documented
  # OpenSearch corruption hazard: each repository believes it owns the blob
  # tree, each runs its own retention/delete pass, and each writes its own
  # root index-N generation. Two deleters over one tree means one of them
  # removes segment blobs the other's index still references — the repository
  # then reads as "registered and healthy" while every restore fails with
  # NoSuchFileException out of BlobStoreRepository.buildBlobStoreIndexShardSnapshots.
  # That is exactly the failure shape that made netops-fs silently
  # unrestorable for seven days (2026-08-26 → 2026-09-03); a second registered
  # writer would reproduce it without anyone deleting anything by hand.
  #
  # So: look BEFORE registering. If some other name already claims this
  # location, refuse to register netops-fs and say why. Refusing is loud but
  # NON-FATAL to the rest of the bootstrap — retention/ISM must still be
  # applied, and an operator who sees "no backup" is strictly better off than
  # one who has two writers quietly eating each other's blobs.
  # -------------------------------------------------------------------------
  REPO_GUARD_OK=1
  ALL_REPOS=$(os_curl -s -m 10 "$OS/_snapshot/_all")
  if [ -z "${ALL_REPOS:-}" ]; then
    # §16.1: an unreadable guard is NOT a passed guard — name it. We still
    # register, because refusing on an unproven conflict would leave a fresh
    # stack with no backup at all; the operator gets the ambiguity in the log.
    echo "ism: WARNING could not read GET _snapshot/_all — the single-writer check did NOT run." >&2
    echo "ism:         Registering netops-fs anyway. If another repository name already points at" >&2
    echo "ism:         $REPO_LOCATION, the two will corrupt each other's blob tree." >&2
  else
    REPO_CONFLICT=$(repos_at_location "$ALL_REPOS" "$REPO_LOCATION" netops-fs)
    if [ -n "${REPO_CONFLICT% }" ]; then
      REPO_GUARD_OK=0
      echo "ism: REFUSING to register netops-fs — repository name(s) [ ${REPO_CONFLICT}] already point at" >&2
      echo "ism:         $REPO_LOCATION. Two repository names over ONE filesystem path is the" >&2
      echo "ism:         documented OpenSearch corruption hazard: two independent deleters over one" >&2
      echo "ism:         blob tree, which ends in snapshots that list shards whose blobs are gone" >&2
      echo "ism:         (restore fails with NoSuchFileException) while the repo still reads healthy." >&2
      echo "ism:         Remove the duplicate registration (DELETE _snapshot/<name>) or give it its" >&2
      echo "ism:         own location, then re-run this bootstrap. Until then the search tier's" >&2
      echo "ism:         backup registration is UNCHANGED and this stack may have NO usable backup." >&2
    fi
  fi

  if [ "$REPO_GUARD_OK" = 1 ]; then
  echo "ism: registering snapshot repository netops-fs ..."
  REPO_RESP=$(os_curl -s -X PUT "$OS/_snapshot/netops-fs" \
    -H 'Content-Type: application/json' \
    -d "{\"type\":\"fs\",\"settings\":{\"location\":\"$REPO_LOCATION\",\"compress\":true}}")
  # WHERE THE "DO NOT DELETE" NOTICE LIVES, and why it is not written here.
  # The 2026-08-26 incident had no code root cause: a human ran
  # `rm -rf data/opensearch-snapshots/indices` from a shell to free disk. A
  # notice beside the repository is the only control that addresses that, and
  # SNAPSHOTS-DO-NOT-DELETE-README.txt (this directory, versioned) is its text.
  # It is PLACED by scripts/install.py, not by this script, for a hard reason:
  # opensearch-init mounts only ./opensearch:/opensearch-init:ro and has NO
  # mount of the snapshot repository, so it cannot write anywhere the operator
  # would see — and giving the bootstrap a writable mount of the blob tree
  # would add a new way to damage the blob tree. The installer owns the data/
  # layout on the host and can place the file as a SIBLING of the repository
  # directory, which also keeps a stray file out of the blob tree itself
  # (where `_cleanup` may remove it and a future reader may misread it).
  case "$REPO_RESP" in
    *'"acknowledged":true'*) echo "ism: snapshot repository ready." ;;
    *)
      # Do NOT swallow this. A stack that believes it has backups and does not
      # is strictly worse than one that knows it has none.
      echo "ism: ERROR snapshot repository NOT registered: $REPO_RESP" >&2
      echo "ism:       -> there is currently NO backup of the search tier." >&2
      echo "ism:       Check that path.repo is set on the opensearch service and" >&2
      echo "ism:       that data/opensearch-snapshots is writable by the container." >&2
      ;;
  esac
  fi

  # -------------------------------------------------------------------------
  # SECOND REPOSITORY, OFF THIS DISK (S4, 2026-09-04 — tracker 225a).
  #
  # netops-fs is a filesystem repository on the SAME disk as data/. That is the
  # failure domain docs/audit/BACKUP-FAILURE-DOMAIN.md names, and 2026-08-27 is
  # that domain firing: one `rm -rf` in the wrong directory took every restore
  # point with it. A second `fs` repository on a SEPARATELY MOUNTED path (an NFS
  # export, a second block device, an object-store gateway mount) gives the
  # search tier restore points that survive losing this filesystem.
  #
  # OPTIONAL BY DESIGN, and the shipped default is off. Where the second mount
  # lives is a deployment decision this bootstrap cannot make, and a stack that
  # refused to come up without one would be wrong. Configure BOTH:
  #
  #   OPENSEARCH_SNAPSHOT_REPO2            repository name, e.g. netops-fs-offhost
  #   OPENSEARCH_SNAPSHOT_REPO2_LOCATION   path INSIDE the opensearch container,
  #                                        which must be listed in path.repo and
  #                                        backed by a different device
  #
  # deployment/docker/docker-compose.snapshot-repo2.yml is the ready-made
  # overlay that adds the mount, extends path.repo and passes both names to this
  # bootstrap. See docs/runbooks/storage-and-volume-operations.md.
  #
  # The SAME single-writer guard applies, for the same reason: two repository
  # names over one location is the documented corruption hazard. Here it is
  # cheap to enforce exactly — a second repository pointed at the FIRST one's
  # location is not off-host DR, it is the corruption hazard wearing a new name.
  # -------------------------------------------------------------------------
  REPO2_NAME="${OPENSEARCH_SNAPSHOT_REPO2:-}"
  REPO2_LOCATION="${OPENSEARCH_SNAPSHOT_REPO2_LOCATION:-}"
  if [ -n "$REPO2_NAME" ] && [ -z "$REPO2_LOCATION" ]; then
    echo "ism: WARNING OPENSEARCH_SNAPSHOT_REPO2=$REPO2_NAME is set but" >&2
    echo "ism:         OPENSEARCH_SNAPSHOT_REPO2_LOCATION is not — a repository cannot be" >&2
    echo "ism:         registered without a location. The second repository was NOT created," >&2
    echo "ism:         so every restore point still shares one disk." >&2
  elif [ -n "$REPO2_NAME" ]; then
    # SINGLE-WRITER GUARD, the same one netops-fs gets (H-3.8-11, 2026-09-12).
    #
    # This used to be ONE exact string compare against ONE hard-coded path
    # ($REPO_LOCATION), which meant:
    #   * a trailing slash (or a doubled one) defeated it outright — OpenSearch
    #     resolves `/usr/share/opensearch/snapshots/` and the unslashed form to
    #     ONE blob tree, so the compare said "different" about the same store;
    #   * it never consulted the repository listing it had ALREADY FETCHED, so
    #     a THIRD name (say a hand-registered `legacy-fs`) sitting on the very
    #     path REPO2 is being pointed at sailed straight through.
    # Either one gives the snapshot store two writers: two retention passes
    # deleting each other's blobs, ending in snapshots whose shards are gone
    # while the repository still reads healthy. That is data durability, so the
    # guard now normalises the path and checks it against EVERY repository.
    REPO2_CONFLICT=$(repos_at_location "${ALL_REPOS:-}" "$REPO2_LOCATION" "$REPO2_NAME")
    # netops-fs may have been registered by the block just above and therefore
    # be absent from the listing we read before it — compare it directly too.
    if [ "$(norm_path "$REPO2_LOCATION")" = "$(norm_path "$REPO_LOCATION")" ]; then
      REPO2_CONFLICT="netops-fs $REPO2_CONFLICT"
    fi
    if [ -n "${REPO2_CONFLICT% }" ]; then
    echo "ism: REFUSING to register $REPO2_NAME — repository name(s) [ ${REPO2_CONFLICT}] already" >&2
    echo "ism:         point at the same blob tree ($REPO2_LOCATION). Two repository names over one" >&2
    echo "ism:         tree is the documented OpenSearch corruption hazard, and it is not off-host" >&2
    echo "ism:         DR: point OPENSEARCH_SNAPSHOT_REPO2_LOCATION at a SEPARATELY MOUNTED path." >&2
    echo "ism:         (Paths are compared as resolved paths, so a trailing slash is the same path.)" >&2
    else
    if [ -z "${ALL_REPOS:-}" ]; then
      # §16.1: the listing could not be read, so only the netops-fs comparison
      # above actually ran. Say which half of the guard did not.
      echo "ism: WARNING GET _snapshot/_all was unreadable, so $REPO2_NAME was checked ONLY against" >&2
      echo "ism:         netops-fs, not against every registered repository." >&2
    fi
    echo "ism: registering second snapshot repository $REPO2_NAME at $REPO2_LOCATION ..."
    REPO2_RESP=$(os_curl -s -m 30 -X PUT "$OS/_snapshot/$REPO2_NAME" \
      -H 'Content-Type: application/json' \
      -d "{\"type\":\"fs\",\"settings\":{\"location\":\"$REPO2_LOCATION\",\"compress\":true}}")
    case "$REPO2_RESP" in
      *'"acknowledged":true'*)
        echo "ism: second snapshot repository $REPO2_NAME ready."
        echo "ism:       NOTE: registration is not a copy. Nothing writes to it automatically —"
        echo "ism:       take a snapshot into it (POST _snapshot/$REPO2_NAME/<name>) or add an SM"
        echo "ism:       policy of its own, or it will protect nothing."
        ;;
      *)
        # §16.1: a configured-but-unregistered second repository is worse than
        # none, because the Data Protection page would be reporting an intent
        # somebody reads as a copy. Say it plainly.
        echo "ism: ERROR second snapshot repository $REPO2_NAME NOT registered: $REPO2_RESP" >&2
        echo "ism:       -> the off-host repository does NOT exist; every restore point still" >&2
        echo "ism:       shares the primary data's disk. Check that $REPO2_LOCATION is listed" >&2
        echo "ism:       in path.repo on the opensearch service and is writable by the container." >&2
        ;;
    esac
    fi
  fi

  # Snapshot Management policy: one snapshot a day, keep SNAP_KEEP of them.
  # PUT is create-only (409 if it exists) like the ISM policy above, so read
  # the seq_no first and update in place — the same trap that let the ism
  # patterns stay stuck at three lanes while this file claimed six.
  # ONE read, three facts (_seq_no, _primary_term and — new, 2026-09-03 — the
  # live `enabled` flag). It used to be two separate GETs; a third would have
  # been a third chance for the two halves to disagree mid-flight.
  SM_GET=$(os_curl -s -m 10 "$OS/_plugins/_sm/policies/netops-daily")
  SM_SEQ=$(printf '%s' "$SM_GET" |
        sed -n 's/.*"_seq_no"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
  SM_TERM=$(printf '%s' "$SM_GET" |
        sed -n 's/.*"_primary_term"[[:space:]]*:[[:space:]]*\([0-9]*\).*/\1/p' | head -1)
  # `"enabled"` with the closing quote — never matches `"enabled_time"`.
  SM_ENABLED=$(printf '%s' "$SM_GET" |
        sed -n 's/.*"enabled"[[:space:]]*:[[:space:]]*\(true\|false\).*/\1/p' | head -1)
  # What the Data Protection page saves lives in this same document: when the
  # copy runs, how many are kept and for how long.
  SM_CRON=$(printf '%s' "$SM_GET" |
        sed -n 's/.*"creation"[[:space:]]*:[[:space:]]*{[^}]*"expression"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -1)
  SM_COND=$(printf '%s' "$SM_GET" |
        sed -n 's/.*"condition"[[:space:]]*:[[:space:]]*{\([^}]*\)}.*/\1/p' | head -1)
  SM_COUNT=$(printf '%s' "$SM_COND" |
        sed -n 's/.*"max_count"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | head -1)
  SM_AGE=$(printf '%s' "$SM_COND" |
        sed -n 's/.*"max_age"[[:space:]]*:[[:space:]]*"\([0-9][0-9]*[a-z]*\)".*/\1/p' | head -1)
  # Snapshot Management differs from ISM here: CREATE is POST, UPDATE is PUT with
  # seq_no/primary_term. ISM accepts PUT for both, so the sibling code above uses
  # PUT throughout — but SM rejects a seq_no-less PUT as "must be provided when
  # updating" even for a policy that does not exist (404 on GET). This was the
  # bug that left netops-daily uninstalled: the else branch below PUT-created it
  # and SM 400'd every time. Method + URL now branch together.
  #
  # PRESERVE THE OPERATOR'S INTENT (2026-09-03). The body below carried no
  # `enabled` field, and OpenSearch defaults a missing `enabled` to TRUE. So an
  # operator who deliberately stopped the schedule from the GUI (or via
  # _sm/policies/netops-daily/_stop) had it silently RE-ENABLED by the next
  # `docker compose up` — proven live at 11:47Z on 2026-09-03 by setting
  # enabled=false, replaying this PUT verbatim, and reading enabled=true back.
  # That is why "snapshots were disabled in the GUI" and snapshots kept running.
  #
  # The rule now: an UPDATE never changes the flag, only a CREATE sets it. The
  # authoritative copy of the flag is the one IN OPENSEARCH (read above); the
  # api additionally records the human context of a deliberate stop in
  # data/api/system_backup.json (snapshot_schedule_disabled_at/_by/_reason).
  #
  # THE SAME RULE FOR THE SCHEDULE AND THE RETENTION (2026-12-13). This body
  # used to state them from the environment, so "keep 3" saved on the page went
  # back to 14 at the next `docker compose up`. An UPDATE now repeats what the
  # policy holds; OPENSEARCH_SNAPSHOT_KEEP is the value a CREATE starts with.
  SM_SKIP=0
  if [ -n "${SM_SEQ:-}" ] && [ -n "${SM_TERM:-}" ]; then
    SM_METHOD=PUT
    SM_URL="$OS/_plugins/_sm/policies/netops-daily?if_seq_no=${SM_SEQ}&if_primary_term=${SM_TERM}"
    case "${SM_ENABLED:-}" in
      true) : ;;
      false)
        echo "ism: NOTE snapshot schedule netops-daily is DISABLED by operator intent — leaving it disabled." >&2
        echo "ism:      CONSEQUENCE: no new restore points are being created. Every hour it stays off is an" >&2
        echo "ism:      hour of indexed logs, traps and flows with no backup. Re-enable from Settings →" >&2
        echo "ism:      Data Protection, or POST $OS_REDACTED/_plugins/_sm/policies/netops-daily/_start" >&2
        ;;
      *)
        # §16.1: the policy EXISTS (we parsed its seq_no from the same body) but
        # its enabled flag did not parse. Writing the body without the flag
        # would default it to true and could re-enable a deliberately stopped
        # schedule — the exact defect this block fixes. Preserve by NOT writing.
        SM_SKIP=1
        echo "ism: ERROR snapshot policy netops-daily exists but its 'enabled' flag could not be read." >&2
        echo "ism:       REFUSING to update it: a write without the flag defaults to enabled=true and" >&2
        echo "ism:       would clobber a deliberate operator stop. The policy is left EXACTLY as it is," >&2
        echo "ism:       which also means any change to OPENSEARCH_SNAPSHOT_KEEP or the schedule in this" >&2
        echo "ism:       file has NOT been applied. Inspect: GET _plugins/_sm/policies/netops-daily" >&2
        ;;
    esac
    if [ "$SM_SKIP" = 0 ] && { [ -z "${SM_CRON:-}" ] || [ -z "${SM_COUNT:-}${SM_AGE:-}" ]; }; then
      SM_SKIP=1
      echo "ism: ERROR snapshot policy netops-daily exists but its schedule or retention could not be read." >&2
      echo "ism:       REFUSING to update it: writing the defaults could delete copies the operator" >&2
      echo "ism:       chose to keep. The policy is left EXACTLY as it is and still runs." >&2
      echo "ism:       Inspect: GET _plugins/_sm/policies/netops-daily" >&2
    fi
  else
    # Absent (the GET 404s): this is a CREATE, and enabled=true is the product
    # default. This is the ONLY branch allowed to turn the schedule on.
    SM_METHOD=POST
    SM_URL="$OS/_plugins/_sm/policies/netops-daily"
    SM_ENABLED=true
    SM_CRON='30 1 * * *'
    SM_COUNT="$SNAP_KEEP"
    SM_AGE=
  fi
  SM_CONDITION=
  [ -z "${SM_COUNT:-}" ] || SM_CONDITION="\"max_count\": ${SM_COUNT}"
  [ -z "${SM_AGE:-}" ] || SM_CONDITION="${SM_CONDITION:+$SM_CONDITION, }\"max_age\": \"${SM_AGE}\""
  if [ "$SM_SKIP" = 1 ]; then
    SM_RESP='(skipped: the live policy could not be read — see the ERROR above)'
  else
  SM_RESP=$(os_curl -s -X "$SM_METHOD" "$SM_URL" -H 'Content-Type: application/json' -d @- <<JSON
{
  "description": "Daily snapshot of netops-* to the netops-fs repository (F-59).",
  "enabled": ${SM_ENABLED},
  "creation": {
    "schedule": { "cron": { "expression": "${SM_CRON}", "timezone": "UTC" } },
    "time_limit": "2h"
  },
  "deletion": {
    "schedule": { "cron": { "expression": "0 3 * * *", "timezone": "UTC" } },
    "condition": { ${SM_CONDITION} }
  },
  "snapshot_config": {
    "repository": "netops-fs",
    "indices": "netops-*",
    "ignore_unavailable": true,
    "include_global_state": false
  }
}
JSON
)
  fi
  case "$SM_RESP" in
    *'"netops-daily"'*)
      echo "ism: snapshot policy netops-daily installed (schedule '${SM_CRON}' UTC, keep ${SM_COUNT:-any number}${SM_AGE:+ for at most $SM_AGE}, enabled=${SM_ENABLED})." ;;
    '(skipped'*) : ;;   # already reported as an ERROR above; do not double-report
    *) echo "ism: WARNING snapshot policy NOT installed: $SM_RESP" >&2 ;;
  esac
else
  echo "ism: OPENSEARCH_SNAPSHOT_KEEP=0 — snapshots DISABLED. The search tier has no backup." >&2
fi

# Report coverage instead of asserting it. A lane with no policy here is a lane
# that will grow forever, which on netops-syslog-* means usernames kept past the
# retention limit (owner decision D7), so the boot log has to carry the evidence.
#
# This used to pipe into `python3 -c`, with stderr and the exit code discarded.
# The image is curlimages/curl and has no python (see repos_at_location), so the
# report printed NOTHING on every install while looking like a clean run. Shell
# only now, and a reply it cannot read is said out loud (section 16.1).
echo "ism: coverage check —"
_cov=$(os_curl -s -m 30 --connect-timeout 5 "$OS/_plugins/_ism/explain/netops-*")
case "$_cov" in
  *'"index.plugins.index_state_management.policy_id"'*)
    # One index per line: `},"` is the entry boundary in the compact reply.
    _cov_lines=$(printf '%s' "$_cov" | sed -e 's/},"/}\
"/g')
    # grep -c exits 1 on zero matches, which is a count here and not a failure.
    _cov_all=$(printf '%s\n' "$_cov_lines" | grep -c '"index.plugins.index_state_management.policy_id"') || _cov_all=0
    _cov_none=$(printf '%s\n' "$_cov_lines" | grep -c '"index.plugins.index_state_management.policy_id":[[:space:]]*null') || _cov_none=0
    printf '%s\n' "$_cov_lines" | grep '"index.plugins.index_state_management.policy_id":[[:space:]]*null' |
      sed -n 's/^{*"\([^"]*\)".*/\1/p' |
      while IFS= read -r _cov_idx || [ -n "$_cov_idx" ]; do
        echo "ism: WARNING NO POLICY -> $_cov_idx (it will never be deleted)" >&2
      done
    echo "  ism: $((_cov_all - _cov_none))/$_cov_all netops indices managed"
    ;;
  *)
    echo "ism: WARNING coverage check got no readable answer from _ism/explain, so retention coverage is UNKNOWN on this run" >&2
    ;;
esac
