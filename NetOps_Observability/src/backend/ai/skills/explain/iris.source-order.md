---
topic: iris.source-order
question: What is the source order in Iris Knowledge?
keywords: source order, which source iris believes, source authority order
---
When sources report different values for the same device — the controller,
the device itself over SNMP, an imported source of truth such as NetBox, a
manual entry — Iris uses the highest source in this list, says which one it
used and what the others reported. A workspace administrator may reorder it
for the workspace; "Use the platform default" goes back. Changing it needs the
Postgres platform store.
