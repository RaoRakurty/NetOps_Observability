#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

# cx-docker-watch.sh — self-heal for a docker_logs source that gave up at start.
#
# THE INCIDENT (lab, 2026-12-12): the host rebooted at 22:06Z and every
# container started at once. dockerd took more than two minutes to answer
# Vector's first "list containers" call, Vector logged
#   docker_logs: Listing currently running containers failed. error=Timeout error
# and the source ENDED. Vector 0.40 makes that call once and never again, so no
# container log was collected until someone restarted the container, while it
# read `healthy` and every other lane kept working.
#
# WHAT THIS DOES. Runs beside vector (started by cx-enrichment-reload.sh when
# CX_DOCKER_WATCH=1) and reads vector's OWN Prometheus exporter. The source
# counts each container it starts to follow in vector_containers_watched_total,
# however quiet that container is, so a live source is above zero within seconds
# and a dead one never exports the series at all. Once the count is above zero
# the fault cannot occur any more in this process, and the watch ends.
# Zero for CX_DOCKER_WATCH_STRIKES consecutive polls (5 minutes by default,
# longer than the docker call can take to fail) means the source is gone: vector
# gets SIGTERM, this exits 75, and the wrapper hands 75 to the restart policy.
#
# BOUNDED. Restarting the aggregator interrupts syslog and traps for a moment,
# so it must not repeat forever on a host whose docker never answers. At most
# CX_DOCKER_WATCH_MAX_HEALS restarts per CX_DOCKER_WATCH_WINDOW_SECONDS, counted
# in a file on vector's data volume because the restart ends this process. If
# the count cannot be written there is no restart.
#
# Usage: cx-docker-watch.sh --watch <vector-pid>
#
# Runs under busybox ash in the timberio/vector alpine image. §16: the fetch is
# bounded (wget -T), no failure is swallowed, config is validated.
set -eu

POLL="${CX_DOCKER_WATCH_POLL_SECONDS:-30}"
STRIKES="${CX_DOCKER_WATCH_STRIKES:-10}"
MAX_HEALS="${CX_DOCKER_WATCH_MAX_HEALS:-3}"
WINDOW="${CX_DOCKER_WATCH_WINDOW_SECONDS:-3600}"
FETCH_TIMEOUT="${CX_DOCKER_WATCH_FETCH_TIMEOUT_SECONDS:-10}"
URL="${CX_DOCKER_WATCH_METRICS_URL:-http://127.0.0.1:9598/metrics}"
STATE="${CX_DOCKER_WATCH_STATE:-/var/lib/vector/cx-docker-watch.heals}"

# Exit status that tells the wrapper "I stopped vector on purpose".
HEAL_STATUS=75

say() { echo "cx-docker-watch: $*" >&2; }

is_posint() {
    case "$1" in
        ''|0*|*[!0-9]*) return 1 ;;
        *) return 0 ;;
    esac
}

validate_config() {
    for pair in "CX_DOCKER_WATCH_POLL_SECONDS=$POLL" "CX_DOCKER_WATCH_STRIKES=$STRIKES" \
                "CX_DOCKER_WATCH_MAX_HEALS=$MAX_HEALS" "CX_DOCKER_WATCH_WINDOW_SECONDS=$WINDOW" \
                "CX_DOCKER_WATCH_FETCH_TIMEOUT_SECONDS=$FETCH_TIMEOUT"; do
        if ! is_posint "${pair#*=}"; then
            say "INVALID CONFIG ${pair%%=*}='${pair#*=}' (want a positive integer) — docker watch NOT running; a container-log source that fails at start will not self-heal"
            return 1
        fi
    done
}

# Containers the docker_logs source has followed since vector started; 0 when
# the series is absent. Exporter text on stdin.
watched() {
    awk '/^vector_containers_watched_total\{/ && /component_type="docker_logs"/ { n += $2 }
         END { printf "%.0f\n", n }'
}

# Sets heals and window_start from the state file ("<count> <window start>").
# Anything unreadable, malformed or outside the window counts as no restarts.
read_heals() {
    now="$(date +%s)"
    heals=0
    window_start="$now"
    [ -f "$STATE" ] || return 0
    if ! read -r f_count f_start < "$STATE"; then
        say "cannot read ${STATE} — counting no earlier restarts"
        return 0
    fi
    if is_posint "$f_count" && is_posint "$f_start" \
        && [ "$f_start" -le "$now" ] && [ $((now - f_start)) -lt "$WINDOW" ]; then
        heals="$f_count"
        window_start="$f_start"
    fi
}

watch_loop() {
    vpid="$1"
    validate_config || exit 64
    say "checking that vector pid ${vpid} follows container logs (poll ${POLL}s, restart after ${STRIKES} polls with none, at most ${MAX_HEALS} restarts per ${WINDOW}s)"
    strikes=0
    fetch_failing=0
    gave_up=0
    while kill -0 "$vpid" 2>/dev/null; do
        sleep "$POLL"
        kill -0 "$vpid" 2>/dev/null || break
        if ! body="$(wget -q -T "$FETCH_TIMEOUT" -O - "$URL" 2>&1)"; then
            # Log on the transition only: vector may still be starting.
            if [ "$fetch_failing" -eq 0 ]; then
                say "cannot read ${URL} (${body:-no output}) — check paused until it answers"
                fetch_failing=1
            fi
            continue
        fi
        fetch_failing=0
        count="$(printf '%s\n' "$body" | watched)"
        if [ "$count" -gt 0 ]; then
            say "container logs are being collected (${count} containers followed) — check done"
            exit 0
        fi
        strikes=$((strikes + 1))
        [ "$strikes" -ge "$STRIKES" ] || continue
        read_heals
        if [ "$heals" -ge "$MAX_HEALS" ]; then
            if [ "$gave_up" -eq 0 ]; then
                say "CONTAINER LOGS NOT COLLECTED: still no container followed after ${heals} restarts — not restarting again until ${WINDOW}s after the first one. Check that docker answers on this host and that vector can read its socket. Syslog, traps and metrics are not affected."
                gave_up=1
            fi
            continue
        fi
        if ! printf '%s %s\n' "$((heals + 1))" "$window_start" > "$STATE"; then
            if [ "$gave_up" -eq 0 ]; then
                say "CONTAINER LOGS NOT COLLECTED: cannot write ${STATE}, so restarts could not be bounded — NOT restarting. Restart vector-aggregator by hand."
                gave_up=1
            fi
            continue
        fi
        say "CONTAINER LOGS STOPPED: vector has followed no container for ${strikes} polls (~$((POLL * strikes))s); its docker_logs source ended at start and does not retry. Restarting vector (restart $((heals + 1)) of ${MAX_HEALS})."
        if ! kill -TERM "$vpid" 2>/dev/null; then
            say "vector pid ${vpid} already gone before the heal signal"
        fi
        exit "$HEAL_STATUS"
    done
    exit 0
}

if [ "${1:-}" != "--watch" ] || [ -z "${2:-}" ]; then
    say "usage: $0 --watch <vector-pid>"
    exit 64
fi
watch_loop "$2"
