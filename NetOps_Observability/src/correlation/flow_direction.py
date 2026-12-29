# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Traffic between two known devices, from the flow lane (C7.3).

One flow record becomes (from device, to device, bytes) when BOTH its addresses resolve to
known devices (EntityResolver, C7.1). The pairs feed the path discovery of the engine.

They do not feed the direction between two events any more (3.20.0). Until then the side
that sent most of the bytes counted as "upstream". Which side sends more depends on the
application: a download makes the server's side send most of them. It says nothing about
which device broke the other.
"""
from __future__ import annotations

from entity_resolver import EntityResolver
from producers import _flow_field


def flow_direction_sample(ev: dict, resolver: EntityResolver) -> tuple[str, str, float] | None:
    """One raw flow → (src_device, dst_device, bytes_scaled) when BOTH endpoints
    resolve to KNOWN, DISTINCT devices; else None (abstain). Bytes are scaled by the
    sampling rate (a 1-in-N sampler under-reports N×), matching the C6 lane."""
    src_ip = _flow_field(ev, "src_addr", "SrcAddr", "src_ip")
    dst_ip = _flow_field(ev, "dst_addr", "DstAddr", "dst_ip")
    if not src_ip or not dst_ip:
        return None
    sd = resolver.device_for_ip(src_ip)
    dd = resolver.device_for_ip(dst_ip)
    if not sd or not dd or sd == dd:
        return None
    try:
        nbytes = float(_flow_field(ev, "bytes", "Bytes") or 0)
    except ValueError:
        return None
    if nbytes <= 0:
        return None
    try:
        rate = int(_flow_field(ev, "sampling_rate", "SamplingRate") or 0)
    except ValueError:
        rate = 0
    return sd, dd, nbytes * (rate if rate > 0 else 1)
