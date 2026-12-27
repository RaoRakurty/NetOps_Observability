<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# What opens a case: the changed rule

## Why it changed
The significance rule stops cases for logins and small CPU changes. It also ignored every impairment below severity
"high". The 117 stored scenarios showed that this lost cases. On 27 December the owner amended the policy of 5 December.

## The rule now
| Situation | Result |
|---|---|
| Fault at warning or above; impairment at high or above | Case, as before |
| **New:** warnings that together complete a known fault pattern | Case, "under watch" |
| **New:** one spanning tree change or one gateway takeover, also at high | Event. No case alone. Exception: the device itself rates its message critical, such as root guard |
| Login, small CPU change, both together | No case |
| A setting to switch the rule off | Removed |

A pattern opens a case only when all of this holds:
1. Every required event of the leading signature is present, and nothing contradicts it.
2. The signature is not a background story, and the match does not rest on optional events only.
3. The events are impairments in the significance registry: not activity, context, debug checks or an operator's shutdown.
4. Observed relationships join them. A shared name or closeness in time is not enough.
5. They support each other: two kinds of impairment, or one with impact seen by two observers or for two minutes.

Opening changes no verdict, no severity and no priority, and does not authorize a formal RCA. A signature match is not
a confirmed root cause; "confirmed" here is the engine's verdict on the fault.

## Result on the 117 stored scenarios
The earlier rule opened no case for 41 of them. The full list is in [scenarios-41.csv](scenarios-41.csv).

| Class | Count | Open now |
|---|---|---|
| Genuine missed condition: one slow path seen from two places | 1 | 1 |
| Fixture problem: the test sends "warning" where the real parser sends "high", or uses an old event name | 8 | 5 |
| Expected suppression: one routine transition | 2 | 0 |
| No collector sends the needed events | 30 | 0 |

The other 3 fixture problems open with the severity or event name that the real parsers send. It had been predicted that
39 cases would return. 6 did.

## Other measurements
| Check | Result |
|---|---|
| 50 captured lab cases | Same open or closed result as with the earlier rule. 8 noise cases stay closed |
| Controls: spanning tree reconvergence, gateway failover, login, small CPU change | No case |
| Engine test suite | 6,743 passed, 0 failed. One parser timing test failed in the run before; it also fails at times without this work |
| Processor time, 150 pairs of events | Noise: 52 → 66 ms. Real faults: about the same. Two unrelated warnings: 60 → 290 ms, about 1.5 ms for each pair |
| Test changes | 93 failing tests reviewed one by one: [tests-review.csv](tests-review.csv) |

Processor times vary by up to 30 % between runs on a busy host.

## Known gaps
- Two active gateways (split brain) has no collector. It opens a case only when a related impact is also seen.
- Repeated spanning tree changes with no second symptom stay an event.
- A slow path seen from one place only, at warning, opens no case.
- The lab still runs the earlier rule. Patterns of warnings open no case there; the alarms themselves stay visible.
