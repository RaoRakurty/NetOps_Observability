---
topic: sec.overview-configuration
question: What does the Configuration section of the Security Overview show?
keywords: overview configuration, drifted from golden, sync check coverage, failing controls, devices affected, hardening assessed
---
On Security Overview, Configuration has two halves. Golden configuration counts
devices whose running configuration differs from their golden copy, since when,
how many are in sync, and how many could not be checked, with the reason. No
golden yet means no baseline has been chosen. Hardening controls counts the
hardening rules failing on at least one device, the devices affected and the
critical rules among them, plus how many devices the last assessment reached.
These are counts, not a compliance score. Config Drift and Compliance have the
detail.
