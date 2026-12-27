<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Correlix -->

# Two tables for network relationships: please review (owner decision 7)

Nothing is built. `architecture-tables.sql` holds the exact text; it was tested in a throwaway database.

| Table | Holds | Example |
|---|---|---|
| `dependency_relations` | A relationship that a person accepted, rejected, or has not decided yet | "Service payroll uses circuit X", proposed from traffic, accepted by a named person on 1 Dec, valid to 1 Jun |
| `dependency_sightings` | When a source saw it, from when to when | A trace saw it from 09:00 to 09:40 |

| Your condition | How the table holds it | Tested |
|---|---|---|
| Explicitly accepted | The engine may read only rows with state "accepted". The database refuses "accepted" without a person and a date | Yes |
| Source | Required: person, configuration, traffic, neighbor or controller, and a reference to the evidence | Yes |
| Validity period | Start and end are both required. After the end the answer is "unknown" | Yes |
| Missing stays unknown | No row, an ended period or an old sighting gives "unknown", never "absent" | Rule for the code, not yet built |
| Tenants | A tenant sees and writes only its own rows; without a tenant nothing is visible | Yes |

Changed since the draft of 26 December: the service table had no source and no acceptance date, and automatic
neighbor and tunnel records would have been used without a person. Both are corrected.

## Questions
1. Neighbors and tunnels that the devices themselves report: accept each one by hand, or accept a source once
   ("tunnels from the SD-WAN controller") and let it add rows? Recommended: accept the source once, with an end date.
   The lab has 80 tunnels.
2. How long is an acceptance valid? Recommended: 180 days, then "check this relationship".
3. How long are ended rows kept? Recommended: 90 days, longer when a kept case refers to them.
