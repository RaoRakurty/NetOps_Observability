<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Signatures that claimed more than their events show

Owner decision 2026-12-26. All 150 built-in and 4 flag-on signatures were read for one mistake: a named physical part, or a named
mechanism, that none of the required events shows. Engine 3.18.0. The earlier rules are in
`src/correlation/fixtures/wording/decisions_before_3.18.0.json`.

## Rules that changed

| Signature | Before | Now |
|---|---|---|
| `spdc.optical-receive-degraded` (new) | the same evidence read "dirty multifiber endface" | low receive light + rising bit errors; names the condition only |
| `spdc.mpo-dirty-multifiber` | low light + rising corrected errors | needs an inspection that found contamination, and low light |
| `spdc.mpo-broken-strand` | one dark lane + lanes that differ | needs a fibre test that found a strand fault, and the weak lane |
| `wan-edge.tunnel-mtu-blackhole` | unstable tunnel + any failed web check | needs a failure that depends on packet size |

The last three have no producer yet, so they cannot match. That is intended: they return when an inspection record, a fibre test or a
size-dependent check is collected. `docs/design/signature-coverage-matrix.md` counts them as blocked.

## One reading no longer suggests an explanation

The ranking also lists explanations that still miss a required event. So low receive light alone led to "possibly channel frequency
misalignment", with a step to retune the transceiver, and a dark link alone led to "MPO polarity mismatch". Each of the 24 port signatures now has a
**defining clue**, the event it is named after (`anchor`). Without that event it is not in the ranking at all.

| One reading on a port | Before | Now |
|---|---|---|
| Low receive light | possibly channel frequency misalignment | low receive light; cause not determined |
| Link down, no light | possibly MPO polarity, gender, cassette or patch error | the event; no explanation |
| Rising errors before correction, a PCS local or remote fault | possibly one of several optical faults | the event; no explanation |

**Effect on tickets:** none of the 115 stored and 15 path scenarios changed. A case that holds only a dark-link, pre-correction error or PCS fault event is now
"undetermined", not "suspected", so it opens no ticket even when the event is critical. A link that goes down also reports its state
change, which still forms a suspected link fault.

**Still open:** an optic that is only hot is named "transceiver temperature high while errors rise", with the missing errors listed under it.

## Words that changed, rules that did not

| Signature | It said | It now says |
|---|---|---|
| `middle-mile.physical-degradation` | dirty connector, failing optic or damaged fibre | corrupted frames or too little light; the part is not shown |
| `middle-mile.dx-optics-degrade` | weak optical signal on the cross-connect (also for CRC errors alone) | corrupted frames or too little light |
| `access.local-link-fault` | bad cable, optic or port | the counters do not show which part or setting |
| `middle-mile.lastmile-circuit-flap` | the carrier's link goes down | the port toward the carrier changed state |
| `spdc.qsfpdd-single-lane-failure`, `spdc.pcs-lane-deskew-failure` | failed module lane; light arrives on every lane | what the port reported |
| `spdc.osfp-incompatible-part`, `spdc.high-power-module-thermal-throttle` | the part is wrong; the module throttles | the device reports it as unsupported; it is hot while errors rise |
| `wireless.ap-software-fault` | the access point's uplink is still up | no event came from its switch port, which proves nothing |
| `wireless.rf-co-channel-interference` | other access points share the channel | the channel is busy; by whom is not shown |

## What the report shows for an optical alarm

Device, interface, time, and the lane, the value and the limit **when the device states them**: "Received optical power is low on Et49 of
spine-2 lane 2 (-14.2 dBm, alarm threshold -11.9 dBm)". Nothing is calculated or assumed. The next check compares both ends before
anyone cleans or replaces a part.

## Effect on verdicts

See "Repeated with engine 3.18.0" in `confirmation-validation-2026-12-25.md`.
