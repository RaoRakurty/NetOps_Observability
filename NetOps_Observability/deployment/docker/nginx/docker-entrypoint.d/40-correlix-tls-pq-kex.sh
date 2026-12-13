#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix
#
# 40-correlix-tls-pq-kex.sh — chooses the TLS key-exchange groups the HTTPS
# front door (nginx/tls.conf.example) offers, at container start.
#
# DEFAULT: post-quantum HYBRID key exchange is ON. TLS 1.3 clients that support
# ML-KEM (current Chrome, Firefox, Edge, Safari, OpenSSL 3.5+, Go 1.24+) get
# X25519MLKEM768 (or SecP256r1MLKEM768 / SecP384r1MLKEM1024); every other
# client — TLS 1.2, older TLS 1.3 stacks — negotiates X25519 / P-256 / P-384
# exactly as before. Hybrids are PREFERRED, never required (owner decision
# 2026-12-10, D1).
#
# BREAK-GLASS (TAC only, never a customer switch — D3): TLS_PQ_KEX=deferred
# offers the classical groups only, for a client or middlebox that mishandles
# the larger (> 1 KB) hybrid ClientHello. It is the SAME variable the Go
# services read (src/backend/tlsconfig/pqkex.go), with the same parsing:
# trimmed, case-insensitive; unset / "hybrid" -> hybrids ON; "deferred" ->
# classical only; ANY OTHER VALUE is a typo and fails CLOSED to hybrids ON,
# logged at WARN. The knob can only weaken key exchange, so a mistyped value
# must never downgrade it.
#
# HOW IT TAKES EFFECT. The stock nginx image's /docker-entrypoint.sh runs every
# executable /docker-entrypoint.d/*.sh before `nginx` starts. This script writes
# exactly one file, $KEX_DIR/groups.conf, holding one `ssl_ecdh_curve`
# directive; tls.conf pulls it in with a GLOB include
# (`include /etc/nginx/correlix-kex/*.conf;`). The glob is the fail-closed
# property: if this script never ran or could not write, the glob matches
# nothing, nginx keeps its built-in `ssl_ecdh_curve auto`, and OpenSSL 3.5's
# own default list leads with X25519MLKEM768 — hybrid stays ON. The conf files
# themselves are bind-mounted read-only from the repo; nothing here makes them
# customer-editable.
#
# EXIT STATUS. Always 0. The official entrypoint runs under `set -e`, so a
# non-zero exit here would stop nginx from starting — turning a break-glass
# problem into an outage of the whole UI. Every degraded path is logged instead.
#
# Style contract: scripts/CLAUDE.md §16 (POSIX sh — the image's shell is
# BusyBox ash; no bash-isms). Every line it prints is key=value so the
# container log (Vector -> netops-platformlogs-*) is queryable.

set -eu

KEX_DIR="${CORRELIX_KEX_DIR:-/etc/nginx/correlix-kex}"
KEX_FILE="$KEX_DIR/groups.conf"
TLS_CONF="/etc/nginx/conf.d/tls.conf"

# Server preference, as OpenSSL 3.5 group TUPLES: the hybrids form the first
# tuple and the classical groups the second, so a client that supports any
# hybrid is steered to one (a HelloRetryRequest when it sent only a classical
# key share) and a client that supports none falls through to the classical
# tuple with no extra round trip. Same order as the Go services' policy.
GROUPS_HYBRID="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:prime256v1:secp384r1"
GROUPS_CLASSICAL="X25519:prime256v1:secp384r1"

log() {  # $1 = level, rest = key=value fields
  lvl="$1"; shift
  printf 'component=nginx-tls-pq-kex level=%s %s\n' "$lvl" "$*"
}

# Parse exactly like tlsconfig.readPQKexSetting: trim the ends, bound to 32
# characters, compare lower-case. (Control characters are folded to spaces
# first so a multi-line value stays one value — and is then simply invalid.)
raw="$(printf '%s' "${TLS_PQ_KEX:-}" | tr '\n\r\t' '   ' | sed -e 's/^ *//' -e 's/ *$//' | cut -c1-32)"
val="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
# What the log may echo: the value reduced to a safe character set, so an
# operator typo can never inject fields or quotes into the key=value line.
shown="$(printf '%s' "$raw" | tr -cd 'A-Za-z0-9._-')"
invalid=0
case "$val" in
  ''|hybrid) mode=hybrid ;;
  deferred)  mode=deferred ;;
  *)         mode=hybrid; invalid=1 ;;
esac

if [ "$mode" = deferred ]; then
  groups="$GROUPS_CLASSICAL"
else
  groups="$GROUPS_HYBRID"
fi

if [ -f "$TLS_CONF" ]; then front=tls; else front=absent; fi

if [ "$invalid" -eq 1 ]; then
  log warn "event=invalid_value TLS_PQ_KEX=$shown mode=hybrid msg=\"unrecognised value; failing closed to hybrid key exchange (only 'deferred' turns hybrids off)\""
fi

# Could not write the groups file: nginx keeps `ssl_ecdh_curve auto`, i.e.
# OpenSSL 3.5's hybrid-first default. For the default mode that changes nothing
# a client can see (WARN); for the break-glass it means TAC asked for
# classical-only and is about to get hybrid, so it is an ERROR.
write_failed() {  # $1 = path, $2 = captured error text
  if [ "$mode" = deferred ]; then
    log error "event=write_failed path=$1 mode_requested=deferred mode_effective=hybrid front=$front err=\"$2\" msg=\"TLS_PQ_KEX=deferred could NOT be applied; hybrid key exchange stays ON\""
  else
    log warn "event=write_failed path=$1 mode_requested=hybrid mode_effective=hybrid front=$front err=\"$2\" msg=\"nginx keeps ssl_ecdh_curve auto (OpenSSL default, hybrid first)\""
  fi
}

# Write to a temp file and rename, so nginx never reads a half-written file
# (and a re-run on container restart is idempotent).
if ! err="$(mkdir -p "$KEX_DIR" 2>&1)"; then
  write_failed "$KEX_DIR" "$err"
  exit 0
fi
tmp="$KEX_FILE.tmp.$$"
if ! err="$( { printf '# Generated at container start by /docker-entrypoint.d/40-correlix-tls-pq-kex.sh\n# TLS_PQ_KEX mode: %s. Do not edit: rewritten on every start.\nssl_ecdh_curve %s;\n' "$mode" "$groups" > "$tmp" && mv -f "$tmp" "$KEX_FILE"; } 2>&1 )"; then
  rm -f "$tmp" 2>/dev/null || :  # best effort: the temp file may never have been created
  # A groups file left by an EARLIER start would now be read as if it were
  # current — possibly a stale `deferred`. Remove it so the glob matches nothing
  # and nginx falls back to the hybrid-first default; say so if even that fails.
  if [ -e "$KEX_FILE" ] && ! rmerr="$(rm -f "$KEX_FILE" 2>&1)"; then
    err="$err; and the previous $KEX_FILE could not be removed ($rmerr), so nginx will read the OLD groups line"
  fi
  write_failed "$KEX_FILE" "$err"
  exit 0
fi

if [ "$mode" = deferred ]; then
  log warn "event=kex_configured mode=deferred front=$front groups=$groups msg=\"TAC break-glass: post-quantum hybrid key exchange is OFF; classical groups only\""
else
  log info "event=kex_configured mode=hybrid front=$front groups=$groups"
fi
exit 0
