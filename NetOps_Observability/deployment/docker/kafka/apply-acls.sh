#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

# apply-acls.sh — SEC-007: the per-identity Kafka ACL matrix.
#
# Runs INSIDE the kafka container (the only place kafka-acls.sh lives),
# mounted at /acls/apply-acls.sh by compose.tls.yml:
#   docker compose exec kafka /acls/apply-acls.sh
# Idempotent: kafka-acls --add of an existing ACL is a no-op and --remove
# --force of an absent one is too, so re-running converges (safe after every
# broker rebuild, identity change, or data/kafka wipe).
#
# CONNECTION: on a TLS deployment the broker admin-plane client config
# (/tmp/kafka-tls/admin.properties, staged by tls-entrypoint.sh; the broker
# SVID is the KAFKA_SUPER_USERS principal) is auto-detected and the
# bootstrap defaults to the mTLS listener kafka:9094. Override with
# KAFKA_BOOTSTRAP / KAFKA_COMMAND_CONFIG for non-standard layouts; without
# admin.properties (pre-TLS lab broker) it falls back to localhost:9092.
#
# POSTURE: ENFORCED. SEC-007.2 (2026-08-09) flipped
# allow.everyone.if.no.acl.found to false in compose.tls.yml, so the KRaft
# ACL store IS the authorization state — and it lives in data/kafka. A
# fresh install or a data/kafka wipe therefore boots an EMPTY store: every
# non-super-user principal is denied while every healthcheck stays green
# (live incident 2026-08-16: vector-router + correlation auth-dead ~80 min,
# lag frozen, all containers "healthy"). install.py runs this script
# automatically after TLS phase B; this file stays the manual runbook path
# (docs/runbooks/tls-enforce-wave.md).
#
# PRINCIPALS are full DN strings (no ssl.principal.mapping.rules — see the
# compose override note: the rule value crosses three escaping layers and
# the RULE parser's delimiter is the / the SPIFFE URI is full of).
#
# THE MATRIX (HLD §7 authorization column + owner option-1 for goflow2):
#   vector-aggregator  produce  netops.* (prefixed) — it IS the bus bridge:
#                      the kafka_bus sink multiplexes every HTTP-ingested
#                      lane by __topic, so enumerating lanes here would just
#                      go stale; the HTTP side authenticates producers.
#   vector-router      consume  its lanes (incl. netops.flows.raw — the
#                      scale-P0 re-key hop, and netops.security +
#                      netops.security.audit — the P3-L1 findings lane, split
#                      by owner D2); produce netops.deadletter AND
#                      netops.flows (the tenant-keyed flow feed);
#                      groups netops-router-* (prefixed)
#   correlation        consume  its 15 topics (incl. netops.security — the
#                      P3-L1 findings lane it grounds itself, and whose absence
#                      would have failed its entire subscription — and
#                      netops.bgp, the bgpwatch routing-evidence lane the engine
#                      grounds the same way, plus netops.syslog.control,
#                      the A4 pre-screened syslog lane — granted now so the
#                      engine can be switched onto it by env alone, with no
#                      second ACL-and-restart step in the change window);
#                      group netops-correlation
#   kafka-exporter     describe netops.* topics + netops-* groups (lag math
#                      is ListOffsets/OffsetFetch = Describe on both)
#   ANONYMOUS          produce  netops.flows.raw ONLY — goflow2 on the FLOWS
#                      listener (no client-cert capability; owner decision
#                      2026-08-05; scale P0 moved goflow2 from netops.flows
#                      to the raw topic the router re-keys). NOTE: until the
#                      PLAINTEXT listener dies (SEC-006.3), everything on
#                      :9092 is also ANONYMOUS — the flip to enforce narrows
#                      that blast radius to exactly this one topic.
set -eu

ADMIN_PROPS=/tmp/kafka-tls/admin.properties
BOOTSTRAP="${KAFKA_BOOTSTRAP:-}"
CONFIG="${KAFKA_COMMAND_CONFIG:-}"
if [ -z "$BOOTSTRAP" ]; then
    if [ -f "$ADMIN_PROPS" ]; then
        # TLS broker: authenticate on the mTLS listener as the super-user
        # broker SVID (the plaintext 9092 listener died at SEC-006.3).
        BOOTSTRAP="kafka:9094"
        CONFIG="${CONFIG:-$ADMIN_PROPS}"
    else
        BOOTSTRAP="localhost:9092"
    fi
fi
ACLS="/opt/kafka/bin/kafka-acls.sh --bootstrap-server $BOOTSTRAP"
if [ -n "$CONFIG" ]; then
    ACLS="$ACLS --command-config $CONFIG"
fi

SA="CN=spiffe://netops/ns/default/sa"
AGG="User:$SA/vector-aggregator"
ROUTER="User:$SA/vector-router"
CORR="User:$SA/correlation"
EXPORTER="User:$SA/kafka-exporter"

echo "acls: aggregator — produce on netops.* (prefixed, bus-bridge role)" >&2
$ACLS --add --allow-principal "$AGG" --producer \
    --topic netops. --resource-pattern-type prefixed >/dev/null

echo "acls: router — consume its lanes, produce deadletter+flows, own its groups" >&2
# P3-L1: netops.security joins the router's consume set — the security
# findings lane (kafka_security → opensearch_secfindings). The topic is
# already created by kafka-init in BOTH compose files and produced by the
# backend's secbus producer under the aggregator's prefixed netops. grant;
# only the router's READ was missing, so only the READ is added here.
#
# Tracker 254: netops.experience joins the router's consume set — the DEM
# experience-event lane (kafka_experience -> clickhouse_experience_events /
# clickhouse_business_events). The topic is created by kafka-init in BOTH
# compose files and produced by the api's expbus producer under the
# aggregator's prefixed netops. grant above; only the router's READ is new.
# correlation is deliberately NOT granted Read on it: nothing in the engine
# subscribes to experience events, and granting a topic nothing consumes would
# imply a consumer that does not exist.
#
# Owner D2 (2026-11-11): netops.security.audit joins the router's consume set.
# The security lane sends the engine only finding TRANSITIONS on
# netops.security and puts the verdicts a scan merely re-confirmed on
# netops.security.audit, so the findings store still receives every scan.
# Only the router reads it; correlation is deliberately NOT granted it (the
# engine must not hear unchanged findings again — that is the point).
for t in netops.applogs netops.syslog netops.flows netops.flows.raw \
         netops.snmptrap netops.security netops.security.audit netops.experience \
         netops.cloudlogs netops.cloudcosts netops.deadletter; do
    $ACLS --add --allow-principal "$ROUTER" \
        --operation Read --operation Describe --topic "$t" >/dev/null
done
$ACLS --add --allow-principal "$ROUTER" --producer \
    --topic netops.deadletter >/dev/null
# Scale P0: the router is the flows re-key hop — it consumes goflow2's raw
# feed (netops.flows.raw, Read above) and republishes it tenant-keyed onto
# netops.flows for the co-partitioned correlation consumers.
$ACLS --add --allow-principal "$ROUTER" --producer \
    --topic netops.flows >/dev/null
$ACLS --add --allow-principal "$ROUTER" --operation Read \
    --group netops-router- --resource-pattern-type prefixed >/dev/null

# A4 Phase 1: the aggregator's WRITE on netops.syslog.control needs no grant
# of its own — the bus-bridge `--producer --topic netops. --resource-pattern-type
# prefixed` ACL above already covers every netops.* topic, and adding a
# redundant literal ACL would imply the prefixed one does not apply.
#
# vector-router is deliberately NOT granted Read on netops.syslog.control: it
# indexes the FULL syslog lane from netops.syslog, and a second consumer would
# duplicate every admitted document into OpenSearch.
# 2026-12-03 (owner decision, engine 3.12.0): security is self-contained.
# Nothing produces onto netops.security any more (every security record goes to
# netops.security.audit) and the engine no longer subscribes to it. Its
# correlation Read/Describe grant below is KEPT for one release so an engine
# image from before 3.12.0 still starts cleanly during a rolling upgrade; the
# topic and its grants are removed in a later release (docs/TRACKER.md).
#
# T2b BLOCKER (found 2026-09-02): netops.security was granted to the ROUTER
# only. The engine grounds the same findings lane itself (CORR_EVIDENCE_TOPICS),
# and a kafka-python consumer subscribing to a topic it may not Describe fails
# the WHOLE subscription, not just that lane — under enforced ACLs the engine
# would have been auth-dead across all 13 topics while every healthcheck stayed
# green (the 2026-08-16 incident shape, one lane later).
#
# netops.bgp is the SECOND evidence lane (internal/bgpwatch → the `bgp` class in
# signals.EVIDENCE_CLASSES). It joins this loop for exactly the reason above —
# the engine now subscribes to it, so a missing Read/Describe would take the
# whole subscription down, not just BGP. Since 2026-09-02 an absent/ungranted
# OPTIONAL evidence topic is dropped-and-re-probed rather than fatal, but the
# grant is still required for the lane to ground at all, and
# tests/test_architecture_contract.py asserts the SET (every topic
# correlation subscribes to must appear here).
#
# PRODUCE SIDE — deliberately NOT granted here. bgpwatch publishes through
# `produceJSON`, the same Vector bus-bridge path every other Go producer uses
# (no Kafka client in the backend, §6 allowlist), so the record is written by
# vector-aggregator under its `--producer --topic netops. --resource-pattern-type
# prefixed` grant above — exactly as netops.security's producer is covered.
# Adding a redundant literal ACL would imply the prefixed one does not apply.
# vector-router is NOT granted Read on netops.bgp either: unlike netops.security
# (which it indexes into netops-secfindings-*), nothing routes BGP evidence to
# OpenSearch, and granting a topic nothing consumes would imply a consumer that
# does not exist.
echo "acls: correlation — consume-only on its 15 topics + its one group" >&2
# ONE list, applied AND verified (tracker 309). It used to be an inline literal
# loop whose only proof was the count floor at the bottom of this file — which a
# matrix missing a correlation grant passes easily (the floor is 40 and a healthy
# store holds ~54). So the list is a variable now and the verification block reads
# every entry of it BACK. The defect this closes is not hypothetical: the engine
# logged a TopicAuthorizationFailedError (Error 29) on the controller_events lane
# in the scale-miniladder nightly and had no counter-evidence anywhere, because
# "applied and verified" verified one ROUTER grant and a headcount.
#
# Topic names appear in this block ONLY inside the list below — the contract tests
# in tests/ parse it by whitespace, so prose must not mint look-alike tokens.
#
# The newlines just inside both quotes are deliberate: they keep the FIRST and
# LAST entries bare topic names, so the contract tests that parse this block by
# whitespace get clean tokens instead of `CORR_TOPICS="netops.syslog`.
CORR_TOPICS="
netops.syslog netops.syslog.control
netops.flows netops.metrics netops.probes
netops.snmptrap netops.security netops.bgp
netops.cloud netops.app.identities.v1
netops.controller_events netops.app.edge netops.verification
netops.wireless_sessions netops.wireless_events
"

for t in $CORR_TOPICS; do
    $ACLS --add --allow-principal "$CORR" \
        --operation Read --operation Describe --topic "$t" >/dev/null
done
$ACLS --add --allow-principal "$CORR" --operation Read \
    --group netops-correlation >/dev/null

echo "acls: kafka-exporter — describe-only" >&2
$ACLS --add --allow-principal "$EXPORTER" --operation Describe \
    --topic netops. --resource-pattern-type prefixed >/dev/null
$ACLS --add --allow-principal "$EXPORTER" --operation Describe \
    --group netops- --resource-pattern-type prefixed >/dev/null

echo "acls: ANONYMOUS (goflow2/FLOWS) — produce netops.flows.raw ONLY" >&2
$ACLS --add --allow-principal "User:ANONYMOUS" \
    --operation Write --operation Describe --topic netops.flows.raw >/dev/null
# Scale P0 retirement: goflow2 moved to netops.flows.raw; the keyed
# netops.flows is now written ONLY by the router (and the aggregator's
# prefixed bus-bridge grant). --remove is idempotent (removing an absent ACL
# is a no-op), so this converges like the interim-grant retirements below.
$ACLS --remove --force --allow-principal "User:ANONYMOUS" \
    --operation Write --operation Describe --topic netops.flows >/dev/null

CLOUDINGEST="User:$SA/cloud-ingest"

echo "acls: cloud-ingest — produce its three cloud lanes (client 6/6)" >&2
for t in netops.cloud netops.cloudcosts netops.cloudlogs; do
    $ACLS --add --allow-principal "$CLOUDINGEST" --producer --topic "$t" >/dev/null
done

# RETIREMENT (2026-08-06, task #9): the interim ANONYMOUS grants that bridged
# the two clients the SEC-006.2 list missed are now REMOVED — cloud-ingest
# produces on the mTLS listener with its own SVID (above), and rca-canary
# injects through the aggregator's authenticated bus lane. --remove is
# idempotent (removing an absent ACL is a no-op), so this converges: after
# the grants are gone, re-running neither re-adds nor errors. The 2026-08-05
# lesson stands in the history: allow.everyone.if.no.acl.found is
# per-resource — a topic's first ACL is enforcement against everyone not
# named on it.
echo "acls: RETIRING interim ANONYMOUS grants (cloud lanes + canary topics)" >&2
for t in netops.cloud netops.cloudcosts netops.cloudlogs netops.probes netops.app.edge; do
    $ACLS --remove --force --allow-principal "User:ANONYMOUS" \
        --operation Write --operation Describe --topic "$t" >/dev/null
done

# ---- verification (§16.1: no blind success) --------------------------------
# Every --add above already fails the run via set -e, but read the state BACK:
# an installer that reports success over an empty/partial matrix is exactly
# the auth-dead-bus defect this script exists to prevent. Assert one
# load-bearing principal/topic pair (the router's deadletter grant) plus a
# count floor over the whole store.
VERIFY=$($ACLS --list --topic netops.deadletter) || {
    echo "acls: FATAL: could not list ACLs back after applying — matrix state unknown" >&2
    exit 1
}
case "$VERIFY" in
*"$ROUTER"*) : ;;
*)
    echo "acls: FATAL: router grant missing from netops.deadletter after apply —" >&2
    echo "acls: the matrix did not take; the bus would be auth-dead" >&2
    exit 1
    ;;
esac
# The WHOLE store, read once. Reused twice below (the count floor and the
# per-topic correlation read-back), because every kafka-acls.sh call is a fresh
# JVM: on a loaded host each costs seconds, and a per-topic --list loop added
# ~2 minutes to an install for information this one call already contains.
ALL_ACLS=$($ACLS --list) || {
    echo "acls: FATAL: could not list the ACL store back — matrix state unknown" >&2
    exit 1
}
# grep -c exits 1 on zero matches; a zero count is caught by the floor below,
# not swallowed (§16.1) — the || true only neutralizes that documented exit.
COUNT=$(printf '%s\n' "$ALL_ACLS" | grep -c "principal=" || true)
FLOOR=40
if [ "$COUNT" -lt "$FLOOR" ]; then
    echo "acls: FATAL: only $COUNT ACL entries live (< $FLOOR) — partial matrix" >&2
    exit 1
fi
# PER-TOPIC read-back for the CONSUMER whose subscription is all-or-nothing
# (tracker 309). The count floor above CANNOT see a single missing grant — the
# floor is 40 and a healthy store holds ~54 — and a single missing grant is the
# whole fault: aiokafka's `start()` -> `_wait_topics()` is all-or-nothing over
# the subscription, so ONE ungranted REQUIRED lane leaves the engine consuming
# NOTHING on all fifteen while every container reports healthy (2026-08-16,
# 2026-09-02 — and the controller_events lane in the scale-miniladder nightly).
#
# Verified against OBSERVED state, not against the --add exit codes: this block
# exists so the installer's "applied and verified" line is a claim about the
# broker. The awk slices $ALL_ACLS into the section for one topic — matching the
# header's full `name=<topic>, patternType=LITERAL` so netops.syslog cannot be
# confused with netops.syslog.control — and FAILS CLOSED: a topic whose section
# is absent (or whose header format changed under us) yields an empty slice and
# is therefore reported missing, never passed over.
CORR_MISSING=''
CORR_CHECKED=0
for t in $CORR_TOPICS; do
    CORR_CHECKED=$((CORR_CHECKED + 1))
    tv=$(printf '%s\n' "$ALL_ACLS" | awk -v topic="$t" '
        index($0, "resourceType=TOPIC, name=" topic ", patternType=LITERAL") {
            insection = 1; next }
        /^Current ACLs for resource/ { insection = 0 }
        insection { print }')
    # Both operations matter and are checked SEPARATELY: Describe alone lets the
    # consumer resolve metadata and then fail at fetch, Read alone is refused at
    # metadata resolution. Either half missing is the same outage.
    for op in READ DESCRIBE; do
        printf '%s\n' "$tv" \
            | grep -F "$CORR" \
            | grep -q "operation=$op" \
            || CORR_MISSING="$CORR_MISSING $t:$op"
    done
done
if [ -n "$CORR_MISSING" ]; then
    echo "acls: FATAL: the correlation principal is MISSING grants after apply:$CORR_MISSING" >&2
    echo "acls: principal=$CORR" >&2
    echo "acls: one ungranted REQUIRED lane abandons the ENTIRE correlation" >&2
    echo "acls: subscription (aiokafka _wait_topics is all-or-nothing), so the" >&2
    echo "acls: engine would consume nothing on every lane while reading healthy" >&2
    exit 1
fi
echo "acls: correlation read-back OK — Read+Describe present on all $CORR_CHECKED of its topics" >&2
echo "acls: matrix applied and verified — $COUNT ACL entries live" >&2
echo "acls: (enforce posture: allow.everyone.if.no.acl.found=false since SEC-007.2)" >&2
