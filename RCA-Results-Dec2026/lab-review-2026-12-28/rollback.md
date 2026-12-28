<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Going back to the build that is in the lab now

Checked again on 28 December with `dd27afeb4` against the lab build `e930296c7`. The final candidate `6a2f75a29` has the same engine files, tables and messages; it changes one line of the Go report code.

**Correction.** An earlier version of this note said "192 of 192 cases read". That test only looked for errors. The stricter test counts a case only if the other version really holds it open under the same number. The conclusion (both versions behave the same) stays; the number does not.

**Way back: the earlier build, not a switch.** The rule for what opens a case can no longer be turned off. Each build carries one versioned rule set, and the version is written on every case (`engine_version`, `catalog_version`). To go back you put the earlier build in place.

## What has to go back together

| Part | Lab now | Note |
|---|---|---|
| api, frontend and correlation images | built from `e930296c7`, tagged `latest` | They must get a dated tag BEFORE a new build replaces them. The only dated tags today are `pre-pilot-20261226`, one step older |
| compose file | `e930296c7` | The older file still has the switch `CORR_SIGNIFICANCE`, default OFF. The new one has three switches for joining device names, all default OFF; the lab sets none of them |
| `.env` | has `CORR_SIGNIFICANCE=1` | **Keep this line until the new build is accepted.** Without it the older build comes back with the older rules, which open a case for a login |
| database | no change between the two builds | No migration and no new column, so nothing to undo |
| new setting `latency_profile` on a check, and two new fields in each check result | only in the new build | The older engine ignores both fields (measured: same events and cases with and without them). The older api reads the settings file without error and drops the profile when it next saves (read in the code). The lab sets no profile, so nothing is lost there |

## What happens to cases

| | Result | How known |
|---|---|---|
| Open cases, new build to older build | The older engine takes the case over at start, keeps its number, and writes the next version with its own version text | **Measured offline:** 192 stored cases with 121 different numbers. 112 numbers taken over, 9 not |
| Open cases, older build to new build | Same | **Measured offline:** 192 stored cases with 128 different numbers. 119 taken over, 9 not |
| The 9 that are not taken over | The same 9 in both versions: wireless cases (access point, radio, wireless controller) and cases that name no device. The engine has no entry for these kinds when it reads open cases at start. **This is an older gap, not caused by the candidate.** It applies to every engine restart | Measured offline and read in the code (`_seed_snapshot`). What an operator then sees was not tested |
| An open case that the engine now running would not open | It gets no new version. The stored case is not changed. The sweep in the api closes it after the time in the next row | Read in the code (`_seed_expire`, `corr_current_reconcile.go`), not measured in the lab |
| Time until that sweep | 24 hours without a new version (default) | Read in the code |
| Closed cases and their evidence | Not touched. A report is built from what the case stored | Read in the code; earlier report comparisons agree |
| Replaying a case with another version | The replay says that the version differs. It does not claim an exact repeat | `replay.py`, `engine_pin_match` |
| A cause name the older build does not know (`checking-side`) | The older report titles it "Anomaly observed — cause undetermined" | Read in the code, not looked at on a screen |
| Recent tickets | Ticketing is off in the lab, so none. With ticketing on, each recent ticket gets one update after a change in either direction | Measured offline earlier (3.16 to 3.17) |

## Not tested

A real change back in the lab with open cases. The rollout proposal includes it as a step, because an untested way back is only a plan.
