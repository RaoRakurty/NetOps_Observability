# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""The numbers a device states in an optics alarm: lane, reading and limit.

"Receive power is low" is a condition. What an engineer needs beside it is how low, against
which limit and on which lane, and most platforms print exactly that:

    %SFF8472-3-THRESHOLD_VIOLATION: Te1/1/1: Rx power low alarm; Operating value: -31.5 dBm,
        Threshold value: -20.0 dBm.                                             (Cisco IOS)
    Ethernet3 lane 2 receive power -14.2 dBm below low alarm threshold -11.9 dBm
    xe-0/0/3 Rx power low alarm, lane 0, power -18.42 dBm                       (Junos style)

A number is taken only with its unit, and a limit only when the text calls it one. Nothing is
worked out: a device that states no number gives none.
"""
from __future__ import annotations

import re

#: event kind -> (attribute of the reading, attribute of the limit, unit pattern, plausible range)
_UNITS: dict[str, tuple[str, str, str, float, float]] = {
    "dom_rx_power_low": ("rx_power_dbm", "threshold_dbm", r"dBm", -60.0, 30.0),
    "dom_temperature_high": ("temperature_c", "threshold_c", r"(?:°\s?C|deg(?:rees)?\.?\s?C|C)", -60.0, 200.0),
    "dom_lane_bias_anomaly": ("bias_ma", "threshold_ma", r"mA", 0.0, 1000.0),
}
_LANE = re.compile(r"\b(?:lane|channel)[ :#=]{1,3}(\d{1,2})\b", re.IGNORECASE)
_LIMIT_BEFORE = re.compile(r"\b(?:threshold|limit)\b[^;,\d-]{0,24}$", re.IGNORECASE)
_NUMBERS = {kind: re.compile(rf"(?<![\w.])([+-]?\d{{1,3}}(?:\.\d{{1,4}})?)\s?{unit}(?![\w/])", re.IGNORECASE)
            for kind, (_, _, unit, _, _) in _UNITS.items()}


def optical_reading(kind: str, text: str) -> dict[str, object]:
    """`lane`, the reading and its limit, each only when `text` states it."""
    if kind not in _UNITS:
        return {}
    text = text[:1024]
    out: dict[str, object] = {}
    if lane := _LANE.search(text):
        out["lane"] = lane.group(1)
    value_key, limit_key, _, low, high = _UNITS[kind]
    for m in _NUMBERS[kind].finditer(text):
        number = float(m.group(1))
        key = limit_key if _LIMIT_BEFORE.search(text[max(0, m.start() - 40):m.start()]) else value_key
        if low <= number <= high:
            out.setdefault(key, number)
    return out
