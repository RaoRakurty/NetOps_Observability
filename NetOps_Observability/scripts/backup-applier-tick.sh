#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

#
# backup-applier-tick.sh — the host-side half of the Data Protection page's
# daily backup, as a standalone every-minute cron.
#
# The api runs in a container: it STORES the operator's backup intent
# (data/api/system_backup.json) but cannot write the host crontab, so a daily
# backup turned on from the page is only an intent until something on the host
# runs scripts/apply-backup-config.sh. The stack watchdog does that when it is
# installed; a fresh install has no watchdog cron, so the schedule silently
# never ran. `install.py --backup-applier=yes` installs THIS script in the
# install user's crontab instead (one marker-tagged line, removed by
# `--backup-applier=no` and by `install-correlix.sh uninstall`).
#
# Each run:
#   1. applies the intent ONCE per change (the intent's mtime is newer than the
#      stamp's — the same stamp discipline as the watchdog, §16.4);
#   2. stamps data/api/backup-applier.heartbeat.json with the time and a state
#      code (ok | failed). The api reads it: a schedule that is on with no fresh
#      heartbeat shows as "on, but nothing on this host runs it".
#
# ONE APPLIER PER HOST. apply-backup-config.sh writes the crontab of whoever
# runs it, so two appliers (this cron as the install user AND the watchdog as
# root) would install the nightly backup twice. Whichever applier stamped the
# heartbeat in the last APPLIER_LEADER_S seconds keeps the role; this script
# steps aside — without touching the heartbeat — while the watchdog holds it.
#
# §16: explicit PATH, set -euo pipefail, every external call bounded, no
# swallowed error, idempotent (a failed apply leaves the stamp alone and is
# retried next minute), quiet when there is nothing to do (cron mails nothing
# and the log grows only on an apply). The applier's own output is NOT echoed
# on success: it names the backup destination, which may carry a credential.
#
# Env (all optional): BACKUP_INTENT_FILE, BACKUP_APPLY_SCRIPT,
# BACKUP_APPLY_STAMP, BACKUP_APPLIER_HEARTBEAT, APPLIER_LEADER_S.
#
# Exit: 0 = applied, unchanged or stepped aside; 1 = the intent could not be
# applied (the heartbeat then says "failed").

set -euo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BACKUP_INTENT="${BACKUP_INTENT_FILE:-$ROOT/data/api/system_backup.json}"
BACKUP_APPLY="${BACKUP_APPLY_SCRIPT:-$SCRIPT_DIR/apply-backup-config.sh}"
BACKUP_STAMP="${BACKUP_APPLY_STAMP:-$SCRIPT_DIR/.backup-config.applied}"
BACKUP_HEARTBEAT="${BACKUP_APPLIER_HEARTBEAT:-$(dirname "$BACKUP_INTENT")/backup-applier.heartbeat.json}"
LEADER_S="${APPLIER_LEADER_S:-180}"
SOURCE="backup-applier-tick"

log() { printf '%s backup-applier-tick: %s\n' "$(date +'%Y-%m-%dT%H:%M:%S%z')" "$*"; }
logerr() { log "$*" >&2; }

case "$LEADER_S" in ''|*[!0-9]*) logerr "APPLIER_LEADER_S must be a whole number of seconds, got '$LEADER_S'"; exit 1 ;; esac

# write_heartbeat STATE — atomic (tmp + rename in the same directory), 0644 so
# the api container can read it. A heartbeat that cannot be written is LOUD:
# without it the page reports the schedule as not running.
write_heartbeat() {
  local state="$1" dir tmp
  dir="$(dirname "$BACKUP_HEARTBEAT")"
  if [ ! -d "$dir" ]; then
    logerr "heartbeat directory $dir does not exist — the Data Protection page cannot see this applier"
    return 1
  fi
  if ! tmp="$(mktemp "$dir/.backup-applier.heartbeat.XXXXXX")"; then
    logerr "cannot create a heartbeat in $dir — the Data Protection page will report the schedule as not running"
    return 1
  fi
  if printf '{"at":"%s","state":"%s","source":"%s"}\n' \
       "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$state" "$SOURCE" > "$tmp" \
     && chmod 0644 "$tmp" && mv -f "$tmp" "$BACKUP_HEARTBEAT"; then
    return 0
  fi
  rm -f "$tmp"
  logerr "cannot write the heartbeat $BACKUP_HEARTBEAT — the Data Protection page will report the schedule as not running"
  return 1
}

# another_leader — true when a DIFFERENT applier stamped the heartbeat within
# LEADER_S seconds (it holds the role; see ONE APPLIER PER HOST above).
another_leader() {
  local mtime now src
  [ -f "$BACKUP_HEARTBEAT" ] || return 1
  mtime="$(stat -c %Y "$BACKUP_HEARTBEAT")" || return 1
  now="$(date +%s)"
  [ $((now - mtime)) -le "$LEADER_S" ] || return 1
  src="$(grep -o '"source":"[^"]*"' "$BACKUP_HEARTBEAT" | head -n 1 | cut -d'"' -f4)" || src=""
  [ -n "$src" ] && [ "$src" != "$SOURCE" ]
}

# Single writer against ourselves: a run still applying (bounded at 120 s)
# must not be overlapped by the next minute's run. No flock on the host is a
# named degradation, never a silent one.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$BACKUP_STAMP.lock"
  if ! flock -n 9; then
    logerr "a previous run still holds $BACKUP_STAMP.lock — skipping this minute"
    exit 0
  fi
else
  logerr "flock is not installed — running without overlap protection"
fi

if another_leader; then
  exit 0   # the watchdog is this host's applier right now; nothing to do
fi

if [ ! -f "$BACKUP_INTENT" ]; then
  # No intent stored yet (the page was never saved): nothing to enforce, and
  # the applier is alive — which is exactly what the heartbeat says.
  write_heartbeat ok
  exit $?
fi
if [ -f "$BACKUP_STAMP" ] && [ ! "$BACKUP_INTENT" -nt "$BACKUP_STAMP" ]; then
  write_heartbeat ok   # unchanged since the last successful apply
  exit $?
fi

if [ ! -x "$BACKUP_APPLY" ]; then
  logerr "applier $BACKUP_APPLY is missing or not executable — the stored backup settings are NOT enforced on this host"
  write_heartbeat failed || true  # the failure above is already loud; exit 1 below carries it
  exit 1
fi
if ! command -v timeout >/dev/null 2>&1; then
  logerr "'timeout' is not on PATH ($PATH) — refusing to run the applier unbounded"
  write_heartbeat failed || true  # the failure above is already loud; exit 1 below carries it
  exit 1
fi

if out="$(timeout 120 "$BACKUP_APPLY" 2>&1)"; then
  # The stamp carries the intent's OWN mtime, so -nt stays false until the api
  # writes a genuinely newer intent (its atomic rename bumps the mtime).
  if ! touch -r "$BACKUP_INTENT" "$BACKUP_STAMP"; then
    logerr "applied, but the stamp $BACKUP_STAMP is unwritable — the apply will repeat every minute"
    write_heartbeat ok || true  # the intent IS in force; the stamp problem is reported above
    exit 1
  fi
  log "backup settings applied from $BACKUP_INTENT"
  write_heartbeat ok
  exit $?
fi

# Prefer the applier's own ERROR line; a timeout kill has none, so fall back to
# its last line (never an empty diagnostic). Bounded to 200 characters.
detail="$(printf '%s\n' "$out" | grep 'ERROR' | tail -n 1 || true)"  # grep exits 1 when there is no ERROR line
[ -n "$detail" ] || detail="$(printf '%s\n' "$out" | tail -n 1)"
logerr "backup settings could NOT be applied: $(printf '%s' "${detail:-no output}" | cut -c1-200)"
write_heartbeat failed || true  # the failure above is already loud; exit 1 below carries it
exit 1
