# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Syslog burst episodes: one finding when a device starts logging far more than
it normally does, one when it stops.

The detector behind the "Syslog burst" rows in `netops.findings`. It writes
FINDINGS ONLY: nothing here builds a Signal, so a burst can never become a node,
an object or part of a verdict.

Until 2026-12-12 it fired whenever a host's lines summed to 30 severity points
inside 60 s and then emptied its window, so any device logging one informational
line every two seconds wrote a warning finding for ever (lab: four healthy
vEdges, one finding each every 7 s, about 41,000 a day). Three rules replace it:

1. ROUTINE MANAGEMENT ACTIVITY IS NOT HEALTH (`burst_weight`). A line a vendor
   pack filed as ``event_category=management_audit`` — SNMP, NETCONF and SSH
   sessions opened, closed, given groups — scores 0 at info and notice. Those
   lines measure how often management systems talk to the box. The same category
   at warning or worse keeps its full weight, and every REFUSAL is filed
   ``security_audit`` by the packs (a bad SNMP community, a failed login), which
   is never excluded at any severity: an authentication-failure storm still
   bursts.
2. A BURST IS RELATIVE TO THE DEVICE (`open_level`). A window opens an episode
   at ``max(threshold, OPEN_RATIO × usual)``, where `usual` is that host's own
   BUSIEST window of the last ``PEAK_S``, smoothed. Peaks are compared with
   peaks: many devices log in spikes (a poll every few minutes), and measured
   against a mean such a device crosses the close level every few minutes for
   ever, so its episode never ends (the lab vEdges, 2026-12-13: mean 34 points a
   minute, peaks of 168). An unknown host has no usual level, so the plain
   threshold applies and a real storm is caught from its first seconds.
3. ONE EPISODE, WITH HYSTERESIS. It closes after ``QUIET_S`` below HALF the open
   level. In between, one "still going" row an hour.

The usual level is learned over ``LEARN_TAU_S`` while no episode is open (a
running mean until that much has been seen) and over the slower
``LEARN_OPEN_TAU_S`` while one is, so a burst does not teach the host that a
burst is normal. A level held flat for two to three hours does become the
usual one; the episode then closes and says so (`REASON_USUAL`).

Pure: no IO and no clock of its own; the caller passes `now`. Bounded: at most
``WINDOW_S / BIN_S`` bins a host whatever the line rate, and `main` caps the
number of hosts.
"""
from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Final

WINDOW_S: Final = 60.0
BIN_S: Final = 5.0
OPEN_RATIO: Final = 3.0
CLOSE_FRACTION: Final = 0.5
QUIET_S: Final = 600.0
#: How far back the busiest window is looked for. Equal to QUIET_S on purpose: an
#: episode closes when no window in QUIET_S reached the close level, so the level
#: has to come from the busiest window of an equally long stretch.
PEAK_S: Final = QUIET_S
CONTINUE_EVERY_S: Final = 3600.0
LEARN_TAU_S: Final = 3600.0
LEARN_OPEN_TAU_S: Final = 7200.0
#: Longest silence one learning step may stand for. The sweep visits every host
#: each 30 s, so a longer gap means nobody was looking, not that the host was quiet.
LEARN_STEP_MAX_S: Final = 60.0

ROUTINE_CATEGORY: Final = "management_audit"
#: The weight of `notice`: the most severe level routine activity is written at.
ROUTINE_MAX_WEIGHT: Final = 2

PHASE_OPEN: Final = "open"
PHASE_CONTINUING: Final = "continuing"
PHASE_CLOSED: Final = "closed"
PHASES: Final = (PHASE_OPEN, PHASE_CONTINUING, PHASE_CLOSED)

REASON_QUIET: Final = "quiet"
REASON_USUAL: Final = "usual_level"
REASON_EVICTED: Final = "evicted"

_SEVERITY_WORD: Final = {8: "emergency", 7: "alert", 6: "critical", 5: "error",
                         3: "warning", 2: "notice", 1: "informational"}


def burst_weight(ev: Mapping[str, object], weights: Mapping[str, int]) -> int:
    """The severity points one syslog record adds to its host's window."""
    weight = weights.get(str(ev.get("severity") or "info").lower(), 0)
    if str(ev.get("event_category") or "") != ROUTINE_CATEGORY:
        return weight
    # The parser may have read a worse severity in the text than the PRI states;
    # either one above notice means this is not a routine record.
    stated = weights.get(str(ev.get("normalized_severity") or "").lower(), 0)
    return 0 if max(weight, stated) <= ROUTINE_MAX_WEIGHT else weight


@dataclass(slots=True)
class _Bin:
    start: float
    first: float      # time of the first line in the bin
    points: int = 0
    lines: int = 0
    worst: int = 0


@dataclass(slots=True)
class Episode:
    started: float            # first line of the window that opened it
    reported: float           # last finding written
    elevated: float           # last time the window was at or above the close level
    ended: float              # last line seen while elevated
    lines: int                # every counted line since `started`
    lines_elevated: int       # the same, as of `elevated`
    peak_points: int
    peak_lines: int
    worst: int


@dataclass(slots=True)
class HostState:
    """One (tenant, host): its last minute, its usual level, its open episode."""

    tracked_since: float
    last_line: float = 0.0
    bins: list[_Bin] = field(default_factory=list)
    peaks: list[tuple[int, int]] = field(default_factory=list)  # (minute, busiest window)
    usual: float = 0.0        # smoothed busiest window of the last PEAK_S
    learned_s: float = 0.0    # seconds of evidence behind `usual`
    learned_at: float = 0.0
    episode: Episode | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    """What `main.emit` writes. `phase` and `episode_id` also key its dedup."""

    phase: str
    episode_id: str
    severity: str
    score: float
    summary: str
    description: str
    labels: dict[str, str]


def _window(st: HostState, now: float) -> tuple[int, int, int]:
    """(points, lines, worst weight) over the last WINDOW_S; prunes old bins."""
    if st.bins and (st.bins[0].start <= now - WINDOW_S or st.bins[-1].start > now + WINDOW_S):
        # The upper bound drops bins a backwards clock step left in the future.
        st.bins = [b for b in st.bins if now - WINDOW_S < b.start <= now + WINDOW_S]
    points = lines = worst = 0
    for b in st.bins:
        points += b.points
        lines += b.lines
        worst = max(worst, b.worst)
    return points, lines, worst


def _busiest(st: HostState, now: float, points: int) -> int:
    """The busiest window of the last PEAK_S, counting `points` as the newest one.
    One entry a minute, so at most ``PEAK_S / WINDOW_S + 1`` are held."""
    minute = int(now // WINDOW_S)
    oldest = minute - int(PEAK_S // WINDOW_S)
    # The upper bound drops entries a backwards clock step left in the future.
    st.peaks = [p for p in st.peaks if oldest <= p[0] <= minute]
    if st.peaks and st.peaks[-1][0] == minute:
        st.peaks[-1] = (minute, max(st.peaks[-1][1], points))
    else:
        st.peaks.append((minute, points))
    return max(p[1] for p in st.peaks)


def _learn(st: HostState, now: float, points: int) -> None:
    """Move the usual level towards the busiest recent window, by elapsed time."""
    dt = min(max(now - st.learned_at, 0.0), LEARN_STEP_MAX_S)
    if dt < BIN_S and st.learned_at:
        return
    st.learned_at = now
    if now - st.tracked_since < WINDOW_S:
        return                # the window is still filling: it would read too low
    busiest = _busiest(st, now, points)
    if st.episode is not None:
        alpha = 1.0 - math.exp(-dt / LEARN_OPEN_TAU_S)
    elif st.learned_s == 0:
        # The first sample stands for a whole window of evidence. Counted as one
        # step instead, the next few samples would carry a third of the weight
        # each, and a storm starting now would teach the level faster than it
        # climbs: it would never open.
        st.learned_s, alpha = WINDOW_S, 1.0
    else:
        st.learned_s = min(st.learned_s + dt, LEARN_TAU_S)
        alpha = dt / st.learned_s
    st.usual += alpha * (busiest - st.usual)


def open_level(st: HostState, threshold: float) -> float:
    return max(float(threshold), OPEN_RATIO * st.usual)


def close_level(st: HostState, threshold: float) -> float:
    return CLOSE_FRACTION * open_level(st, threshold)


def _mark_elevated(st: HostState, ep: Episode, now: float, points: int, lines: int) -> None:
    ep.elevated = max(ep.elevated, now)
    ep.ended = st.last_line
    ep.lines_elevated = ep.lines
    ep.peak_points = max(ep.peak_points, points)
    ep.peak_lines = max(ep.peak_lines, lines)


def observe(st: HostState, tenant: str, host: str, now: float, weight: int,
            threshold: float) -> Finding | None:
    """Count one line. Returns the opening finding when it starts an episode.

    Opening is the only transition a line can cause: "still going" and "ended"
    belong to `tick`, which also runs for a host that has gone silent."""
    points, _, _ = _window(st, now)
    _learn(st, now, points)
    if not st.bins or now - st.bins[-1].start >= BIN_S or now < st.bins[-1].start:
        st.bins.append(_Bin(start=math.floor(now / BIN_S) * BIN_S, first=now))
    b = st.bins[-1]
    b.points += weight
    b.lines += 1
    b.worst = max(b.worst, weight)
    st.last_line = now
    points, lines, worst = _window(st, now)
    ep = st.episode
    if ep is not None:
        ep.lines += 1
        ep.worst = max(ep.worst, weight)
        if points >= close_level(st, threshold):
            _mark_elevated(st, ep, now, points, lines)
        return None
    level = open_level(st, threshold)
    if points < level:
        return None
    st.episode = Episode(started=st.bins[0].first, reported=now, elevated=now, ended=now,
                         lines=lines, lines_elevated=lines,
                         peak_points=points, peak_lines=lines, worst=worst)
    return _opened(st, st.episode, tenant, host, points, lines, level)


def tick(st: HostState, tenant: str, host: str, now: float, threshold: float,
         judge_from: float = 0.0) -> Finding | None:
    """Advance a host with no new line: learn, then continue or close its episode.

    `judge_from` is when the lane became readable again after an outage: quiet
    time before it is our silence, not the device's, and never closes anything."""
    points, lines, _ = _window(st, now)
    _learn(st, now, points)
    ep = st.episode
    if ep is None:
        return None
    if points >= close_level(st, threshold):
        _mark_elevated(st, ep, now, points, lines)
        if now - ep.reported < CONTINUE_EVERY_S:
            return None
        ep.reported = now
        return _continuing(ep, tenant, host, now, points, lines)
    if now - max(ep.elevated, judge_from) < QUIET_S:
        return None
    # Still at half the peak or more: the rate did not fall, the usual level rose.
    reason = REASON_USUAL if points >= CLOSE_FRACTION * ep.peak_points else REASON_QUIET
    return close(st, tenant, host, now, reason)


def close(st: HostState, tenant: str, host: str, now: float, reason: str) -> Finding | None:
    """End the open episode (if any) and describe it."""
    ep = st.episode
    if ep is None:
        return None
    st.episode = None
    if reason != REASON_QUIET:
        ep.ended, ep.lines_elevated = now, ep.lines
    return _closed(ep, tenant, host, reason)


def spent(st: HostState, now: float, threshold: float) -> bool:
    """True when dropping the state changes nothing: no episode, an empty window,
    and a usual level too low to raise the open level above the plain threshold."""
    return (st.episode is None and _window(st, now)[0] == 0
            and OPEN_RATIO * st.usual < threshold)


# ── wording ──────────────────────────────────────────────────────────────────

def _plural(n: int, unit: str) -> str:
    return f"{n:,} {unit}{'' if n == 1 else 's'}"


def duration_text(seconds: float) -> str:
    s = max(0, round(seconds))
    if s < 60:
        return _plural(max(1, s), "second")
    minutes = round(s / 60)
    if minutes < 60:
        return _plural(minutes, "minute")
    hours, rest = divmod(minutes, 60)
    return _plural(hours, "hour") + (f" {_plural(rest, 'minute')}" if rest else "")


def _episode_id(ep: Episode, tenant: str, host: str) -> str:
    return hashlib.sha256(f"{tenant}\x1f{host}\x1f{ep.started:.3f}".encode()).hexdigest()[:16]


def _labels(ep: Episode, tenant: str, host: str, phase: str, until: float,
            lines: int) -> dict[str, str]:
    return {
        "host": host,
        "phase": phase,
        "episode_id": _episode_id(ep, tenant, host),
        "started_at": datetime.fromtimestamp(ep.started, timezone.utc).isoformat(timespec="seconds"),
        "duration_s": str(max(0, round(until - ep.started))),
        "message_count": str(lines),
        "peak_per_minute": str(ep.peak_lines),
        "worst_severity": _SEVERITY_WORD.get(ep.worst, "informational"),
    }


_NOT_COUNTED: Final = ("Routine management sessions (SNMP, NETCONF and SSH logins and "
                       "logouts) are not counted.")


def _opened(st: HostState, ep: Episode, tenant: str, host: str, points: int, lines: int,
            level: float) -> Finding:
    labels = _labels(ep, tenant, host, PHASE_OPEN, ep.reported, lines)
    usual = (f"This device usually reaches about {round(st.usual):,} in its busiest minutes"
             if st.usual >= 1.0
             else "Correlix has not yet learned a usual level for this device")
    return Finding(
        phase=PHASE_OPEN, episode_id=labels["episode_id"], severity="warning",
        score=float(points),
        summary=(f"Syslog burst on {host}: {_plural(lines, 'message')} in the last minute, "
                 f"worst severity {labels['worst_severity']}"),
        description=(
            f"The device started logging heavily. Each message scores by severity, from "
            f"1 (informational) to 8 (emergency); the last {int(WINDOW_S)} seconds score "
            f"{points:,}, and a burst opens at {math.ceil(level):,}. {usual}. {_NOT_COUNTED} "
            f"You get one more finding when the burst ends, and one an hour while it lasts."),
        labels=labels)


def _continuing(ep: Episode, tenant: str, host: str, now: float, points: int,
                lines: int) -> Finding:
    labels = _labels(ep, tenant, host, PHASE_CONTINUING, now, ep.lines)
    return Finding(
        phase=PHASE_CONTINUING, episode_id=labels["episode_id"], severity="warning",
        score=float(points),
        summary=(f"Syslog burst on {host} is still going after {duration_text(now - ep.started)}: "
                 f"{_plural(ep.lines, 'message')} so far"),
        description=(
            f"{_plural(lines, 'message')} in the last minute; the busiest minute had "
            f"{ep.peak_lines:,}. Worst severity {labels['worst_severity']}. {_NOT_COUNTED}"),
        labels=labels)


def _closed(ep: Episode, tenant: str, host: str, reason: str) -> Finding:
    labels = _labels(ep, tenant, host, PHASE_CLOSED, ep.ended, ep.lines_elevated)
    labels["close_reason"] = reason
    took = duration_text(ep.ended - ep.started)
    count = _plural(ep.lines_elevated, "message")
    if reason == REASON_USUAL:
        summary = f"Syslog burst on {host} closed after {took}: this rate is now its usual level"
        why = ("The device is still logging at this rate. It has held it long enough that "
               "Correlix now treats it as normal for this device.")
    elif reason == REASON_EVICTED:
        summary = f"Syslog burst on {host} closed early after {took}: too many log sources to track"
        why = ("Correlix reached its limit of tracked log sources and stopped following this one. "
               "The burst may still be going; check the device's logs.")
    else:
        summary = f"Syslog burst on {host} ended after {took}: {count}"
        why = f"The rate stayed low for {duration_text(QUIET_S)}."
    return Finding(
        phase=PHASE_CLOSED, episode_id=labels["episode_id"], severity="info",
        score=float(ep.peak_points), summary=summary,
        description=(f"{why} {count} in total; the busiest minute had {ep.peak_lines:,}. "
                     f"Worst severity {labels['worst_severity']}. {_NOT_COUNTED}"),
        labels=labels)
